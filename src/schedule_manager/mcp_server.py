"""MCP server exposing schedule management tools over Streamable HTTP.

Identity arrives as a bearer token in the ``Authorization`` header.  Two
identity systems are possible, selected by the deployment and never by a
request:

* ``agentplane`` (console) — agentplane's security kernel verifies a Keycloak
  JWT locally against a cached JWKS; the row owner is the token's ``sub``.
* ``local`` (standalone) — the token is opaque and resolves through
  ``rhosocial.user``'s ``AsyncLocalTokenVerifier`` against ``local_tokens`` and
  ``user_infos``; the row owner is the local user id rendered as text.  The
  same process also serves the library's sign-in surface on its own origin.

Either way the SDK publishes the verified subject on a request-scoped ContextVar
before any tool runs, so tools never see a token and never take an identity
argument — ``Schedule``'s query class reads the verified subject through
:func:`schedule_manager.identity.current_user_id`.

The HTTP surface is assembled by agentplane's ``build_mcp_app``: the RFC 9728
protected-resource document, the per-tool 403 with its ``scope=`` challenge
and the request-body cap all come from that one assembly, so this service
cannot drift from the rest of the family on any of them.

No MCP tool may enumerate across users.  ``LocalAccounts`` is management code
for the CLI and is never exposed as a tool — a tool that could list accounts
would be a full user dump.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.context import ServerMiddleware
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from rhosocial.agentplane.security.config import (
    HEALTH_PATH,
    MCP_PATH,
    PRM_PATH,
    ServiceConfig,
)
from rhosocial.agentplane.shell.mcp import auth_settings, build_mcp_app

from .accounts import LocalAccounts
from .auth import MCP_TOOL_SCOPES, SCOPES
from .config import (
    IdentityConfig,
    ServerConfig,
    configure_logging,
    get_identity_config,
    get_login_config,
    get_server_config,
)
from .credentials import CredentialSources
from .db import close_pool, connection, create_pool
from .identity import current_user_id
from .local_login import LocalIdentity
from .manifest import ScheduleManifest
from .models import Schedule
from .permissions_web import (
    ConsoleBrowserIdentity,
    LocalBrowserIdentity,
    PermissionPresenter,
    PermissionsSurface,
)

MANIFEST_PATH = ScheduleManifest.PATH
LIVE_PATH = ScheduleManifest.LIVE_PATH
READY_PATH = ScheduleManifest.READY_PATH
#: ``MCP_PATH``, ``PRM_PATH`` and ``HEALTH_PATH`` come from the agentplane
#: assembly rather than being copied here: they are the paths the framework
#: answers, and a second literal would be a second thing to keep in step.
#: ``/healthz`` is treated by this service as an alias of :data:`READY_PATH`:
#: existing deployments and clients already probe it, and it asks the same
#: question (can this instance serve?).

log = logging.getLogger(__name__)

#: Re-exported because callers (the tests, and any launcher) address these paths
#: by importing them from here rather than from the framework.
__all__ = ["PRM_PATH"]


class _ProcessState:
    """Holds the process's connection pool, set by the lifespan.

    The ASGI wrapper and the middleware are both constructed *before* the
    lifespan runs, so neither can take the pool as a constructor argument. A
    module-level ``_POOL`` with a ``global`` is the other way to solve that, and
    it hides two things: which object owns the pool, and that a reader may see
    it as ``None`` before the lifespan has run. Naming the holder makes both
    explicit at every read.

    The alternative -- reading the pool off the ``MCPServer`` -- does not work
    either, because the wrapper is built by ``_Assembly.app`` and the server by
    ``_Assembly.__init__``, and neither holds a reference to the other.
    """

    __slots__ = ("pool",)

    def __init__(self) -> None:
        self.pool: Any = None


STATE = _ProcessState()


def _schedule_to_dict(s: Schedule) -> dict:
    return {
        "id": s.id,
        "title": s.title,
        "description": s.description,
        "status": s.status,
        "priority": s.priority,
        "start_time": s.start_time.isoformat() if s.start_time else None,
        "due_time": s.due_time.isoformat() if s.due_time else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "location": s.location,
        "tags": s.tags or [],
        "rrule": s.rrule,
        "rdate": s.rdate or [],
        "exdate": s.exdate or [],
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
        "is_overdue": s.is_overdue,
    }


@asynccontextmanager
async def lifespan(server: MCPServer) -> AsyncIterator[dict]:
    configure_logging()
    STATE.pool = await create_pool()
    try:
        # The schema is a deploy step (`schedule-manager-setup-db`, which applies
        # the named migrations through the backend CLI), never a boot step: an
        # application process that is allowed to write DDL turns every restart
        # into a schema change, and several instances booting at once would
        # contend on the same lock.
        log.info("schema provisioning is the deploy step; nothing is created here")
        yield {}
    finally:
        await close_pool(STATE.pool)


class _PooledConnectionMiddleware(ServerMiddleware):
    """Gives every inbound request its own pooled connection.

    A public server handles requests concurrently, so the connection has to be
    scoped to the request rather than to the process: one process-wide
    connection would interleave concurrent tool calls and their transactions.
    Inside this, every model resolves to the same backend for that request.
    """

    async def __call__(self, ctx, call_next):
        if STATE.pool is None:
            return await call_next(ctx)
        async with connection(STATE.pool):
            return await call_next(ctx)


class _ServiceEndpoints:
    """The unauthenticated GETs this service answers itself.

    Everything else — the RFC 9728 protected-resource document, the per-tool
    403 and the request-body cap — is served by the agentplane assembly built
    in :meth:`_Assembly.app`, so there is exactly one implementation of each
    and it is the one the rest of the family runs.

    What is left here is the part that is specific to this application:

    * the ``AppManifest`` the management plane reads
      (``/.well-known/agent-app.json``);
    * ``/livez`` — zero I/O, because a liveness failure means "restart me" and
      must not be caused by something a restart cannot fix;
    * ``/readyz`` — one database round trip, because a process that is running
      but cannot answer a single tool call must be taken out of rotation;
    * ``/healthz`` — an alias of ``/readyz``: existing deployments and clients
      already probe it, and it asks the same question.

    It sits outside the assembly so these answers cannot be acquired by a
    request the assembly would have refused: the probes carry no credential,
    and the manifest names permissions, never a token.
    """

    __slots__ = ("_app", "_health_paths", "_manifest")

    def __init__(self, app: Any, server: ServerConfig, identity: IdentityConfig) -> None:
        self._app = app
        # Built once: the document changes only when the process's settings do.
        self._manifest = ScheduleManifest.build(server.public_url, identity=identity)
        self._health_paths = (READY_PATH, HEALTH_PATH)

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http" or scope.get("method") != "GET":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == MANIFEST_PATH:
            await self._send_json(send, 200, self._manifest.to_document())
            return
        if path == LIVE_PATH:
            # Deliberately zero I/O: no pool, no database, no clock.
            await self._send_json(send, 200, {"status": "ok"})
            return
        if path in self._health_paths:
            await self._send_readiness(send)
            return
        await self._app(scope, receive, send)

    async def _send_readiness(self, send) -> None:
        """Report whether this process can actually serve.

        ``STATE.pool is None`` means the lifespan has not run, which is the
        normal answer while the process is still starting.  Once there is a
        pool, the database is probed with ``ping`` (``SELECT 1``).

        The probe borrows from the same pool the tool calls use, so a saturated
        pool delays it — there is no reserved spare connection, because an idle
        one is exactly what ``<BRAND>_SCHEDULE_POOL_MAX`` exists to bound.  Any
        exception is swallowed: a probe that raised would surface as a 500 from
        uvicorn rather than the 503 a load balancer needs to see.
        """
        healthy = False
        pool = STATE.pool
        if pool is not None:
            try:
                async with connection(pool) as backend:
                    healthy = bool(await backend.ping())
            except Exception as exc:  # noqa: BLE001 - a probe reports, never raises
                log.warning("readiness check failed: %s", exc)
        await self._send_json(
            send,
            200 if healthy else 503,
            {"status": "ok" if healthy else "unavailable"},
        )

    @staticmethod
    async def _send_json(send, status: int, payload: dict) -> None:
        """Emit one complete JSON response.

        These answers are produced here rather than by the SDK because they
        have to happen outside dispatch: a status code is only available at the
        ASGI layer, and the SDK's own error paths would answer 200 with a
        JSON-RPC error body, which is not what a health check or the management
        plane reads.
        """
        raw = json.dumps(payload).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(raw)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": raw})


class _Assembly:
    """Everything the process builds once, for the identity mode it selected.

    One object rather than several module-level names, because these pieces have
    to agree with each other and there must be exactly one of each: two
    credential sources would mean two JWKS fetch schedules for one set of keys,
    and a server built with a different verifier than the scope gate would
    verify the same token twice.

    Nothing here touches the network or the database: the JWKS cache fetches on
    the first request that needs a key, and the pool is created by the lifespan.

    A console deployment constructs **no local identity at all** — no sign-in
    surface, no password seam, no local verifier.  The branch is here, in
    :attr:`local_identity`, rather than at each call site.
    """

    __slots__ = (
        "_local",
        "_permissions",
        "identity",
        "resource",
        "server",
        "server_config",
        "source",
        "verifier",
    )

    def __init__(
        self,
        identity: IdentityConfig | None = None,
        server_config: ServerConfig | None = None,
        *,
        source: Any = None,
    ) -> None:
        self.identity = identity or get_identity_config()
        self.server_config = server_config or get_server_config()
        #: RFC 8707 identifier of the MCP endpoint: what a client dials, and
        #: what the credential verifier stamps on its answers.
        self.resource = self.identity.resource_url(self.server_config.public_url)
        self.source = source or CredentialSources.from_identity(
            self.identity,
            resource=self.resource,
            # The SDK authenticates before the request middleware has bound a
            # connection, so the local verifier needs the pool and a way into a
            # connection scope.  Injected rather than imported: this module
            # imports `credentials`, so importing back would be a cycle.
            pool=lambda: STATE.pool,
            connection=connection,
        )
        #: The one verifier.  Both sources speak the SDK's ``verify_token``
        #: dialect and the gate's ``verify`` dialect, so the server and the
        #: scope gate share this exact object and a request verifies once.
        self.verifier = self.source
        self._local: LocalIdentity | None = None
        self._permissions: PermissionsSurface | None = None
        self.server = MCPServer(
            "schedule-manager",
            instructions=(
                "Schedule management system, scoped to the authenticated user. "
                "Create, read, update, delete, and search schedules with pagination, "
                "filtering, and sorting. Every tool sees only the caller's own "
                "schedules; call whoami to see who you are acting for."
            ),
            lifespan=lifespan,
            middleware=[_PooledConnectionMiddleware()],
            token_verifier=self.verifier,
            auth=auth_settings(
                self.identity.issuer_url(self.server_config.public_url),
                self.resource,
            ),
        )

    @property
    def local_identity(self) -> LocalIdentity | None:
        """The standalone sign-in surface, or ``None`` for a console deployment.

        Built on first use, not in the constructor: ``ASSEMBLY`` is created at
        import time, and a deployment without a configured session secret must
        still be importable (the CLI and a console deployment never construct
        it).  A console deployment returns ``None`` without reading a single
        login setting.
        """
        if self.identity.is_agentplane:
            return None
        if self._local is None:
            self._local = LocalIdentity.from_config(get_login_config())
        return self._local

    @property
    def permissions_surface(self) -> PermissionsSurface:
        """The read-only declaration page for this deployment's identity mode.

        Built on first use for the same reason as ``local_identity``: a console
        process must stay importable without a local session secret.  Only this
        composition root branches on the mode; the page's presenter, template
        and guard use one shape.
        """
        if self._permissions is None:
            identity = self.identity
            server = self.server_config
            if identity.is_agentplane:
                related = tuple(
                    (name, value)
                    for name, value in (
                        ("Issuer", identity.issuer),
                        ("Sign-in", identity.login_url),
                        ("Console", identity.console_url),
                    )
                    if value
                )
                browser: LocalBrowserIdentity | ConsoleBrowserIdentity = ConsoleBrowserIdentity(
                    self.verifier, cookie_name=identity.access_cookie
                )
                locale_cookie = identity.locale_cookie
            else:
                local = self.local_identity
                if local is None:  # pragma: no cover - local mode always builds it
                    raise RuntimeError("local mode must construct a local identity")
                sign_in = f"{server.public_url.rstrip('/')}{local.surface.login_path}"
                related = tuple(
                    (name, value)
                    for name, value in (
                        ("Sign-in", sign_in),
                        ("Console", identity.console_url),
                    )
                    if value
                )
                browser = LocalBrowserIdentity(
                    local.session_verifier,
                    cookie_name=local.config.cookie_name,
                    login_path=local.surface.login_path,
                )
                locale_cookie = local.config.locale_cookie_name
            presenter = PermissionPresenter(
                public_url=server.public_url,
                related=related,
                locale_cookie=locale_cookie,
                cookie_secure=server.scheme == "https",
            )
            self._permissions = PermissionsSurface(presenter, browser)
        return self._permissions

    def service_config(self) -> ServiceConfig:
        """This service's MCP description: vocabulary, tool map, resource.

        ``MCP_TOOL_SCOPES`` includes ``whoami`` spelled as ``NO_SCOPE``:
        agentplane's policy refuses a tool name absent from the map, so the one
        tool that needs no scope still has to be declared.
        """
        return ServiceConfig(
            scopes=SCOPES,
            tool_scopes=MCP_TOOL_SCOPES,
            resource=self.resource,
            service_name="schedule-manager",
        )

    def transport_security(self) -> TransportSecuritySettings:
        """The Host/Origin allowlist the SDK's DNS-rebinding guard checks.

        DNS-rebinding protection is only switched on automatically for a
        loopback bind host, so on a real hostname it has to be passed
        explicitly or the endpoint is left unprotected.
        """
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=self.server_config.effective_allowed_hosts(),
            allowed_origins=self.server_config.effective_allowed_origins(),
        )

    def app(self) -> Any:
        """The ASGI application: this service's endpoints over the assembly."""
        endpoints = _ServiceEndpoints(
            build_mcp_app(
                self.server,
                config=self.service_config(),
                # The same object the server verifies with: the scope gate
                # resolves the credential first, and the SDK then answers from
                # the request-scope memo instead of verifying twice.
                verifier=self.verifier,
                mcp_path=MCP_PATH,
                # This service keeps no per-user projection row: identity is the
                # credential's subject, so there is nothing to resolve or create.
                resolve_projection=False,
                transport_security=self.transport_security(),
            ),
            self.server_config,
            self.identity,
        )
        # The declaration page sits outside the MCP assembly, so it cannot be
        # acquired by a request the gate would refuse; every MCP path is passed
        # through untouched.
        inner = self.permissions_surface.gateway(endpoints)
        local = self.local_identity
        if local is None:
            return inner
        # A human opening a browser on this origin gets the library's sign-in
        # page; every MCP path still goes to the assembly untouched.
        return local.gateway(inner)


ASSEMBLY = _Assembly()

#: The server the tool decorators below register on.  Built from the process's
#: own settings, so a console deployment's tools are served behind the console
#: verifier and a standalone deployment's behind the library's local verifier.
mcp = ASSEMBLY.server


@mcp.tool()
async def whoami() -> dict:
    """Report which identity this session is acting as, and what the token may do.

    ``user_id`` is the row-owner key every user-scoped table shares: the local
    user id rendered as text in a standalone deployment, or the token's ``sub``
    under a central authorization server.  The username is reported only by a
    deployment that owns a local directory; a console deployment has no user
    table of its own and answers ``None`` rather than reading one it does not
    maintain.
    """
    token = get_access_token()
    user_id = current_user_id()
    username = None
    if not ASSEMBLY.identity.is_agentplane:
        username = await LocalAccounts.username_of(user_id)
    return {
        "user_id": user_id,
        "username": username,
        "client_id": token.client_id if token else None,
        "scopes": list(token.scopes) if token else [],
        # The SDK reports ``exp`` as a POSIX timestamp; a client reads it as an
        # instant, so render it with an offset rather than as a bare integer.
        "expires_at": (
            datetime.fromtimestamp(int(token.expires_at), UTC).isoformat()
            if token is not None and token.expires_at
            else None
        ),
    }


@mcp.tool()
async def create_schedule(
    title: str,
    description: str | None = None,
    status: str = "pending",
    priority: int = 3,
    start_time: str | None = None,
    due_time: str | None = None,
    location: str | None = None,
    tags: list | None = None,
    rrule: str | None = None,
) -> dict:
    """Create a new schedule owned by the authenticated user.

    Args:
        title: Schedule title (required, non-empty).
        description: Detailed description of the schedule.
        status: Initial status (pending, in_progress, completed, cancelled). Default: pending.
        priority: Priority level 1 (highest) to 5 (lowest). Default: 3.
        start_time: ISO 8601 datetime for when the schedule starts.
        due_time: ISO 8601 datetime for the deadline.
        location: Physical or virtual location.
        tags: List of tag strings.
        rrule: RFC 5545 recurrence rule string (e.g., "FREQ=WEEKLY;BYDAY=MO").

    Returns:
        The created schedule as a dictionary.
    """
    s = Schedule(title=title, description=description, status=status, priority=priority)
    if start_time:
        s.start_time = datetime.fromisoformat(start_time)
    if due_time:
        s.due_time = datetime.fromisoformat(due_time)
    if location:
        s.location = location
    if tags:
        s.tags = tags
    if rrule:
        s.rrule = rrule
    await s.save()
    return _schedule_to_dict(s)


@mcp.tool()
async def get_schedule(schedule_id: int) -> dict:
    """Get one of the authenticated user's schedules by its ID.

    Args:
        schedule_id: The numeric ID of the schedule.

    Returns:
        The schedule as a dictionary, or an error message if it does not exist
        or belongs to another user.
    """
    s = await Schedule.find_one(schedule_id)
    if s is None:
        return {"error": f"Schedule {schedule_id} not found"}
    return _schedule_to_dict(s)


@mcp.tool()
async def update_schedule(
    schedule_id: int,
    title: str | None = None,
    description: str | None = None,
    status: str | None = None,
    priority: int | None = None,
    start_time: str | None = None,
    due_time: str | None = None,
    location: str | None = None,
    tags: list | None = None,
) -> dict:
    """Update one of the authenticated user's schedules. Only provided fields change.

    Args:
        schedule_id: The numeric ID of the schedule to update.
        title: New title.
        description: New description.
        status: New status (pending, in_progress, completed, cancelled).
        priority: New priority level 1-5.
        start_time: New ISO 8601 start time.
        due_time: New ISO 8601 due time.
        location: New location.
        tags: New list of tags.

    Returns:
        The updated schedule as a dictionary, or an error message if it does not
        exist or belongs to another user.
    """
    s = await Schedule.find_one(schedule_id)
    if s is None:
        return {"error": f"Schedule {schedule_id} not found"}
    if title is not None:
        s.title = title
    if description is not None:
        s.description = description
    if status is not None:
        s.status = status
    if priority is not None:
        s.priority = priority
    if start_time is not None:
        s.start_time = datetime.fromisoformat(start_time)
    if due_time is not None:
        s.due_time = datetime.fromisoformat(due_time)
    if location is not None:
        s.location = location
    if tags is not None:
        s.tags = tags
    await s.save()
    return _schedule_to_dict(s)


@mcp.tool()
async def delete_schedule(schedule_id: int) -> dict:
    """Soft-delete one of the authenticated user's schedules.

    Args:
        schedule_id: The numeric ID of the schedule to delete.

    Returns:
        Confirmation message or error.
    """
    s = await Schedule.find_one(schedule_id)
    if s is None:
        return {"error": f"Schedule {schedule_id} not found"}
    await s.delete()
    return {"message": f"Schedule {schedule_id} deleted"}


@mcp.tool()
async def list_schedules(
    page: int = 1,
    page_size: int = 20,
    status: str | None = None,
    priority: int | None = None,
    keyword: str | None = None,
    sort_by: str = "due_time",
    sort_order: str = "asc",
) -> dict:
    """List the authenticated user's schedules with pagination, filtering, and sorting.

    Args:
        page: Page number (1-based). Default: 1.
        page_size: Number of items per page. Default: 20.
        status: Filter by status (pending, in_progress, completed, cancelled).
        priority: Filter by priority level (1-5).
        keyword: Search keyword (matches title and description).
        sort_by: Field to sort by (due_time, created_at, updated_at, priority,
            title). Default: due_time.
        sort_order: Sort direction (asc or desc). Default: asc.

    Returns:
        Dictionary with items, total count, current page, and page size.
    """
    items, total, page, page_size = await Schedule.list_page(
        page=page,
        page_size=page_size,
        status=status,
        priority=priority,
        keyword=keyword,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return {
        "items": [_schedule_to_dict(s) for s in items],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size if page_size > 0 else 0,
    }


@mcp.tool()
async def complete_schedule(schedule_id: int) -> dict:
    """Mark one of the authenticated user's schedules as completed.

    Args:
        schedule_id: The numeric ID of the schedule to complete.

    Returns:
        The updated schedule, or an error message if it does not exist or
        belongs to another user.
    """
    s = await Schedule.find_one(schedule_id)
    if s is None:
        return {"error": f"Schedule {schedule_id} not found"}
    await s.complete()
    await s.save()
    return _schedule_to_dict(s)


@mcp.tool()
async def search_schedules(keyword: str, page: int = 1, page_size: int = 20) -> dict:
    """Search the authenticated user's schedules by keyword (title and description).

    Results are ordered by most recently updated first.  Paginated: the response
    reports whether more matches exist rather than a total count, so a full page
    never has to be mistaken for the whole result set.

    Args:
        keyword: Search term to match against title and description.
        page: Page number (1-based). Default: 1.
        page_size: Items per page, 1-100. Default: 20.

    Returns:
        Dictionary with items, has_more, page, and page_size.  If has_more is
        true, call again with the next page.
    """
    items, has_more = await Schedule.search(keyword, page=page, page_size=page_size)
    return {
        "items": [_schedule_to_dict(s) for s in items],
        "has_more": has_more,
        "page": page,
        "page_size": page_size,
    }


def build_asgi_app(assembly: _Assembly | None = None):
    """Build the ASGI application.

    Exposed as a module-level factory so uvicorn's multiprocess supervisor can
    re-import it in each worker: with more than one worker, ``uvicorn.run``
    requires an import string rather than a live object, and each worker gets
    its own event loop and its own connection pool.

    The pool is created in the lifespan, not here, because that runs inside the
    worker's event loop.

    ``assembly`` defaults to the process's own; passing one is how a test
    exercises a deployment shape (a console identity with a fake JWKS) without
    rewriting the environment of a process that has already been assembled.
    """
    return (assembly or ASSEMBLY).app()


def run_server() -> None:
    """Serve over Streamable HTTP.

    One worker pins the service to a single core and a single event loop, which
    is the throughput ceiling long before the database becomes one.  Workers
    scale that out; each one opens its own pool, so the connection count the
    server needs is ``workers * pool_max``.
    """
    server_config = get_server_config()
    workers = server_config.workers

    import uvicorn

    if workers > 1:
        # Multiprocess mode re-imports the target per worker, so it has to be an
        # import string; a live app object cannot be shared across processes.
        uvicorn.run(
            f"{__name__}:build_asgi_app",
            factory=True,
            host=server_config.bind_host,
            port=server_config.bind_port,
            workers=workers,
            log_level=server_config.uvicorn_log_level,
        )
    else:
        uvicorn.run(
            build_asgi_app(),
            host=server_config.bind_host,
            port=server_config.bind_port,
        )


def main() -> None:
    configure_logging()
    try:
        run_server()
    except Exception as exc:
        print(f"schedule-manager-mcp failed to start: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
