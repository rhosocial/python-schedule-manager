"""The MCP HTTP surface: 401, per-tool 403, discovery, probes, body limit.

No database and no HTTP server: the application object is driven with a
synthetic ASGI scope, which is enough to see the status code and the challenge
headers.  What matters here is the *response*, not the tool: an under-scoped
call has to be an HTTP 403 with a ``WWW-Authenticate`` header, because that is
the only thing a client can act on.  A tool that raised would produce a
JSON-RPC error under a 200 and the client would report a protocol failure.

The document and the gate come from agentplane's ``build_mcp_app`` 鈥?this
service only adds its own anonymous endpoints (manifest, probes) around it.  So
the assertions below are on the composed application, not on a local
re-implementation: a test that passed against a private copy of the gate would
say nothing about the assembly that actually runs.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager, contextmanager
from typing import Any

import pytest
from rhosocial.agentplane.security import Principal

from schedule_manager.auth import MCP_TOOL_SCOPES, SCOPES, TOOL_SCOPES
from schedule_manager.config import IdentityConfig, ServerConfig
from schedule_manager.manifest import AppManifest, ScheduleManifest
from schedule_manager.mcp_server import (
    HEALTH_PATH,
    LIVE_PATH,
    MANIFEST_PATH,
    MCP_PATH,
    PRM_PATH,
    READY_PATH,
    _Assembly,
    build_asgi_app,
)

READ = "schedule.schedules:read"
WRITE = "schedule.schedules:write"

TOOLS = sorted(set(TOOL_SCOPES) | {"whoami"})

#: A console deployment this service could be given: shared issuer, own audience.
CONSOLE = IdentityConfig(
    system="agentplane",
    issuer="https://id.example.com/realms/rhosocial",
    audience="schedule",
    resource="https://schedule.example.com/mcp",
)
CONSOLE_SERVER = ServerConfig(
    public_url="https://schedule.example.com",
    allowed_hosts=("schedule.example.com:*", "127.0.0.1:*", "localhost:*"),
    allowed_origins=("https://schedule.example.com",),
)


class _Capture:
    """Collects what an ASGI app sends."""

    def __init__(self) -> None:
        self.status = None
        self.headers: dict = {}
        self.body = b""

    async def __call__(self, message) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.headers = {k.decode().lower(): v.decode() for k, v in message["headers"]}
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")

    def json(self):
        return json.loads(self.body) if self.body else None


def _scope(method: str, path: str, body: bytes = b"", token: str | None = None):
    headers = [(b"host", b"127.0.0.1:8000"), (b"content-type", b"application/json")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    return {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers,
        "query_string": b"",
    }


async def _post(payload, token: str | None = None, app=None, scheme: str = "Bearer"):
    capture = _Capture()
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.disconnect"}

    headers = [(b"host", b"127.0.0.1:8000"), (b"content-type", b"application/json")]
    if token:
        headers.append((b"authorization", f"{scheme} {token}".encode()))
    scope = {
        "type": "http",
        "method": "POST",
        "path": MCP_PATH,
        "headers": headers,
        "query_string": b"",
    }
    await (app or build_asgi_app())(scope, receive, capture)
    return capture


def _tools_call(name: str, arguments: dict | None = None) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }


class _FixedSource:
    """A credential source whose answers a test dictates.

    Shaped like ``CredentialSource``: ``verify`` returns the principal for a
    token it was given a principal for, and ``metadata`` is whatever the test
    says.  Used to drive the assembly without a database and without real
    signatures.
    """

    def __init__(self, principals: dict[str, Principal], metadata=None) -> None:
        self._principals = principals
        self._metadata = metadata
        self.calls = 0

    def metadata(self):
        return self._metadata

    async def verify(self, token: str) -> Principal | None:
        self.calls += 1
        return self._principals.get(token)

    async def verify_token(self, token: str):
        """The SDK's dialect, through the shared resolver (a test stand-in)."""
        from rhosocial.agentplane.security.verifier import resolve_for_sdk

        return await resolve_for_sdk(self, token)


def _assembly(
    identity: IdentityConfig | None = None,
    server: ServerConfig | None = None,
    source: Any = None,
):
    return _Assembly(identity, server, source=source)


# 鈹€鈹€ No credential 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€


async def test_no_token_is_401_with_a_challenge():
    response = await _post(_tools_call("get_schedule", {"schedule_id": 1}))
    assert response.status == 401
    challenge = response.headers.get("www-authenticate", "")
    assert "Bearer" in challenge
    assert "resource_metadata" in challenge


async def test_unknown_token_is_401():
    response = await _post(_tools_call("get_schedule", {"schedule_id": 1}), token="sm_nope")
    assert response.status == 401


async def test_a_non_bearer_scheme_is_401_not_403():
    """A scheme this transport does not speak is not a credential, so the SDK
    owns the answer; the gate must not turn it into a scope refusal."""
    app = _assembly(source=_FixedSource({})).app()
    response = await _post(_tools_call("create_schedule"), token="abc", app=app, scheme="Basic")
    assert response.status == 401


async def test_malformed_bodies_do_not_raise_inside_the_auth_path():
    """The envelope is entirely caller-controlled, so nothing about its shape
    can be assumed; a bad body has to reach the SDK for a clean answer instead
    of raising inside the authentication path."""
    app = _assembly(source=_FixedSource({})).app()
    for payload in ([], "text", 42, None, {"method": "tools/call", "params": []}):
        response = await _post(payload, token="sm_x", app=app)
        assert response.status not in (500, 403), payload


# 鈹€鈹€ Scope table 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€


@pytest.mark.parametrize("tool", TOOLS)
def test_every_tool_is_in_the_scope_table(tool):
    if tool == "whoami":
        assert tool not in TOOL_SCOPES
    else:
        assert TOOL_SCOPES[tool] in (READ, WRITE)


@pytest.mark.parametrize(
    "tool, expected",
    [
        ("get_schedule", READ),
        ("list_schedules", READ),
        ("search_schedules", READ),
        ("create_schedule", WRITE),
        ("update_schedule", WRITE),
        ("delete_schedule", WRITE),
        ("complete_schedule", WRITE),
    ],
)
def test_tool_to_scope_mapping(tool, expected):
    assert TOOL_SCOPES[tool] == expected


def test_the_assembly_declares_every_tool_including_whoami():
    """agentplane refuses a ``tools/call`` whose name is absent from the map, so
    the one tool that needs no scope has to be declared as needing none."""
    config = _assembly(CONSOLE, CONSOLE_SERVER).service_config()
    assert set(config.policy.tools) == set(TOOLS)
    assert config.policy.requires_scope("whoami") is False
    assert config.policy.requires_scope("create_schedule") is True
    assert config.require_scope_for("get_schedule") == READ
    assert set(MCP_TOOL_SCOPES) == set(TOOLS)
    assert set(config.scopes_supported) <= set(SCOPES)


# 鈹€鈹€ The gate comes from the assembly 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€


class _Recorder:
    """An inner app that records being reached and answers 204."""

    def __init__(self) -> None:
        self.called = 0

    async def __call__(self, scope, receive, send) -> None:
        self.called += 1
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})


def _gate(assembly):
    """The scope gate exactly as the assembly composes it, over a recorder.

    The 403 path is answerable without dispatch, but the *allowed* path is not:
    below the gate sits the SDK's session manager, which needs a running
    lifespan.  Driving the gate over a recorder is what lets the positive case
    be asserted 鈥?"delegated" is the observable, and it is the gate's job.
    """
    from rhosocial.agentplane.shell.mcp.middleware import ScopeEnforcement

    recorder = _Recorder()
    return (
        ScopeEnforcement(
            recorder,
            config=assembly.service_config(),
            verifier=assembly.verifier,
            mcp_path=MCP_PATH,
        ),
        recorder,
    )


async def test_an_under_scoped_tool_call_is_403_with_the_scope_challenge():
    """A read-only credential may read and must be refused a write, with a 403
    naming the scope 鈥?not an all-or-nothing refusal of every tool."""
    source = _FixedSource({"tok-read": Principal(subject="sub-a", scopes=frozenset({READ}))})
    app = _assembly(CONSOLE, CONSOLE_SERVER, source=source).app()

    refused = await _post(
        _tools_call("create_schedule", {"title": "x"}), token="tok-read", app=app
    )
    assert refused.status == 403
    assert refused.json()["error"] == "insufficient_scope"
    challenge = refused.headers.get("www-authenticate", "")
    assert 'error="insufficient_scope"' in challenge
    assert f'scope="{WRITE}"' in challenge
    assert "resource_metadata=" in challenge


async def test_the_same_read_only_credential_is_not_refused_a_read():
    """The gate is per tool: a read-only token is what an agent normally holds,
    so an all-or-nothing requirement would make every read unusable."""
    assembly = _assembly(
        CONSOLE,
        CONSOLE_SERVER,
        source=_FixedSource({"tok-read": Principal(subject="sub-a", scopes=frozenset({READ}))}),
    )
    gate, recorder = _gate(assembly)
    response = await _post(
        _tools_call("get_schedule", {"schedule_id": 1}), token="tok-read", app=gate
    )
    assert response.status != 403
    assert recorder.called == 1


async def test_whoami_needs_no_scope():
    """A credential with no grants must still be able to find out who it is."""
    assembly = _assembly(
        CONSOLE, CONSOLE_SERVER, source=_FixedSource({"tok-none": Principal(subject="sub-a")})
    )
    gate, recorder = _gate(assembly)
    response = await _post(_tools_call("whoami"), token="tok-none", app=gate)
    assert response.status != 403
    assert recorder.called == 1


async def test_an_unknown_tool_name_is_403_not_deferred():
    """An unlisted name means the client and the server disagree about what
    exists; deferring would let the SDK dispatch a tool with no declared scope."""
    source = _FixedSource({"tok-read": Principal(subject="sub-a", scopes=frozenset({READ}))})
    app = _assembly(CONSOLE, CONSOLE_SERVER, source=source).app()
    response = await _post(_tools_call("no_such_tool"), token="tok-read", app=app)
    assert response.status == 403


# 鈹€鈹€ The credential hand-off 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€


async def test_the_sdk_verifier_consumes_the_gates_resolution():
    """The gate resolves the token, then the SDK asks about the same one.
    Without the hand-off that is two self-checks per request; with it, one.

    Keyed on the exact credential, so a request presenting a different token
    can never pick up someone else's resolution.
    """
    from mcp.server.auth.provider import AccessToken
    from rhosocial.agentplane.security.verifier import (
        clear_verified,
        publish_verified,
        take_verified,
    )

    from schedule_manager.credentials import PooledSource

    source = _FixedSource({})
    verifier = PooledSource(source, pool=lambda: None, connection=lambda _p: None)

    assert take_verified("sm_a") is None
    record = AccessToken(
        token="sm_a", client_id="schedule-manager", scopes=[READ], subject="sub-a"
    )
    reset = publish_verified("sm_a", record)
    try:
        token = await verifier.verify_token("sm_a")
        assert token is record
        assert source.calls == 0, "a published resolution must not be re-resolved"
        # Consumed: a second take falls through to a real lookup rather than
        # handing out a stale resolution.
        assert await verifier.verify_token("sm_a") is None
        assert source.calls == 1
    finally:
        clear_verified(reset)


# 鈹€鈹€ Unauthenticated endpoints 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€


async def _get(path: str, app=None):
    """Drive one unauthenticated GET through the ASGI app."""
    capture = _Capture()

    async def receive():  # pragma: no cover - never called
        return {"type": "http.disconnect"}

    await (app or build_asgi_app())(_scope("GET", path), receive, capture)
    return capture


async def test_local_mode_publishes_no_protected_resource_metadata():
    """A standalone deployment issues its own tokens, so there is no
    authorization server to advertise.  A 404 is the honest answer: a document
    naming one would send a client to a host that cannot issue for it."""
    capture = await _get(PRM_PATH)
    assert capture.status == 404


async def test_console_mode_promises_the_shared_issuer_and_full_vocabulary():
    """PRM answering in console mode: the issuer a client must authenticate at,
    the key location, and the vocabulary the gate enforces."""
    from rhosocial.agentplane.security import AsyncJwksCache

    from schedule_manager.credentials import CredentialSources

    async def _unreachable(_uri: str):
        raise AssertionError("discovery must not fetch the JWKS")

    cache = AsyncJwksCache(CONSOLE.jwks_uri, fetch=_unreachable)
    source = CredentialSources.from_identity(
        CONSOLE,
        resource=CONSOLE.resource,
        pool=lambda: None,
        connection=lambda _p: None,
        jwks=cache,
    )
    capture = await _get(
        PRM_PATH, app=_assembly(CONSOLE, CONSOLE_SERVER, source=source).app()
    )

    assert capture.status == 200
    document = capture.json()
    assert document["resource"] == CONSOLE.resource
    assert document["authorization_servers"] == [CONSOLE.issuer]
    assert document["jwks_uri"] == CONSOLE.jwks_uri
    assert document["bearer_methods_supported"] == ["header"]
    assert sorted(document["scopes_supported"]) == sorted([READ, WRITE])


async def test_manifest_needs_no_token_and_matches_the_contract():
    """The management plane holds no user credential, so this GET is anonymous;
    the document it reads has to validate against the platform contract."""
    capture = await _get(MANIFEST_PATH)
    assert capture.status == 200
    document = AppManifest.model_validate(capture.json())
    assert document.app_id == "schedule"
    assert document.default_language in document.languages
    assert {permission.name for permission in document.permissions} == {READ, WRITE}
    assert all(
        permission.name.startswith("schedule.") for permission in document.permissions
    )
    assert document.entry_points["mcp"].endswith("/mcp")
    assert set(document.health) == {"live", "ready"}
    assert document.identity["binding"] == "self_issued_token"


async def test_the_manifest_reports_the_console_binding():
    """A console deployment's tokens are JWTs; publishing the opaque-token
    binding would tell the management plane to look for a token table this app
    does not use."""
    capture = await _get(MANIFEST_PATH, app=_assembly(CONSOLE, CONSOLE_SERVER).app())
    assert capture.status == 200
    document = AppManifest.model_validate(capture.json())
    assert document.identity["binding"] == "token_claims"
    assert document.identity["audience"] == CONSOLE.audience


def test_manifest_path_is_served_by_the_app():
    assert MANIFEST_PATH == ScheduleManifest.PATH
    assert MANIFEST_PATH == "/.well-known/agent-app.json"


class _PingBackend:
    """The one backend method the readiness probe uses."""

    def __init__(self, healthy: bool) -> None:
        self._healthy = healthy

    async def ping(self) -> bool:
        if not self._healthy:
            raise RuntimeError("database is gone")
        return True


class _PingPool:
    """A pool stand-in: readiness must not need a real PostgreSQL."""

    def __init__(self, healthy: bool = True) -> None:
        self._healthy = healthy

    @asynccontextmanager
    async def connection(self):
        yield _PingBackend(self._healthy)


class _ExplodingPool:
    """Any use of the pool fails loudly -- that is the point for ``/livez``."""

    def connection(self):
        raise AssertionError("/livez must not touch the database")


@contextmanager
def _pool(value):
    """Swap the process pool for one request, then restore it."""
    from schedule_manager import mcp_server

    saved = mcp_server.STATE.pool
    mcp_server.STATE.pool = value
    try:
        yield
    finally:
        mcp_server.STATE.pool = saved


async def test_livez_never_touches_the_database():
    """A liveness failure means "restart me", so it must not depend on anything
    a restart cannot fix -- a pool that raised on use is the proof."""
    with _pool(_ExplodingPool()):
        capture = await _get(LIVE_PATH)
    assert capture.status == 200
    assert capture.json() == {"status": "ok"}


async def test_readyz_without_a_pool_is_503():
    """The normal answer while the lifespan has not run -- and never a 401."""
    with _pool(None):
        capture = await _get(READY_PATH)
    assert capture.status == 503
    assert capture.json() == {"status": "unavailable"}


@pytest.mark.parametrize("healthy, expected", [(True, 200), (False, 503)])
async def test_readyz_reports_the_database_round_trip(healthy, expected):
    with _pool(_PingPool(healthy)):
        capture = await _get(READY_PATH)
    assert capture.status == expected


async def test_healthz_stays_an_alias_of_readyz():
    with _pool(_PingPool(True)):
        capture = await _get(HEALTH_PATH)
    assert capture.status == 200
    assert capture.json()["status"] == "ok"


# 鈹€鈹€ Body limits 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€


async def test_oversized_body_is_refused_with_413():
    """The cap is re-imposed above the SDK's own 4 MiB limit, so an
    unauthenticated caller cannot make the process buffer an arbitrary amount.
    It is checked at the app level, before any credential or pool is consulted."""
    from rhosocial.agentplane.shell.mcp.middleware import MAX_BODY_BYTES

    raw = b'{"jsonrpc": "2.0", "method": "tools/call"}' + b" " * (MAX_BODY_BYTES + 1)
    capture = _Capture()
    queue = [
        {"type": "http.request", "body": raw, "more_body": True},
        {"type": "http.request", "body": b"", "more_body": False},
    ]

    async def receive():
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    await build_asgi_app()(_scope("POST", MCP_PATH, raw), receive, capture)
    assert capture.status == 413
    assert capture.json() == {"error": "payload_too_large"}


async def test_without_a_pool_the_assembly_defers_entirely():
    """Documented pass-through: the lifespan has not run, so a database-backed
    credential cannot be resolved here and the SDK must answer."""
    capture = _Capture()
    raw = json.dumps(_tools_call("create_schedule", {"title": "x"})).encode()

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    with _pool(None):
        await build_asgi_app()(_scope("POST", MCP_PATH, raw, "sm_x"), receive, capture)
    # The SDK answers, and it answers 401 because the credential is unknown.
    assert capture.status in (401, 403, 500)
    assert capture.status != 413

