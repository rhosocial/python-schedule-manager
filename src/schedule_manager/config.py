"""Runtime configuration, loaded from environment variables with .env fallback.

Four groups:

* database connection — ``SCHEDULE_DB_*``
* identity system — ``SCHEDULE_IDENTITY_*``, see :class:`IdentityConfig`
* bearer token for local callers — ``SCHEDULE_TOKEN`` / ``SCHEDULE_TOKEN_FILE``
* remote server — ``SCHEDULE_BIND_*``, ``SCHEDULE_PUBLIC_URL``
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from rhosocial.activerecord.backend.errors import DatabaseError
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig

DB_ENV_VARS = (
    "SCHEDULE_DB_HOST",
    "SCHEDULE_DB_PORT",
    "SCHEDULE_DB_NAME",
    "SCHEDULE_DB_USER",
    "SCHEDULE_DB_PASSWORD",
)

TOKEN_ENV_VARS = ("SCHEDULE_TOKEN", "SCHEDULE_TOKEN_FILE")

SERVER_ENV_VARS = (
    "SCHEDULE_BIND_HOST",
    "SCHEDULE_BIND_PORT",
    "SCHEDULE_PUBLIC_URL",
    "SCHEDULE_ALLOWED_HOSTS",
    "SCHEDULE_ALLOWED_ORIGINS",
    "SCHEDULE_WORKERS",
    "SCHEDULE_UVICORN_LOG_LEVEL",
)


@lru_cache(maxsize=1)
def _ensure_env_loaded() -> None:
    """Load ``.env`` once per process.

    ``lru_cache`` rather than a boolean and a ``global``: a flag is a
    rebindable module name, so setting it needs ``global`` and the answer to
    "has this run?" lives in a variable whose value depends on which code path
    happened to assign it last.  The cache holds the fact in one place and has
    no assignment at all.

    ``override=False`` throughout: a variable already in the environment came
    from the operator, and a file on disk does not get to overrule that.
    """
    env_path = Path(__file__).resolve().parent.parent.parent / ".env"
    if env_path.exists():
        load_dotenv(env_path, override=False)


class _QuietOrm(logging.Filter):
    """Drop low-severity records from the ORM, whatever level it sets for itself.

    Filtering on the root logger is deliberate: the backend resets its own
    logger level during ``configure()``, so setting that level is not enough.
    Records still reach here because the check happens at the handler stage.
    """

    def __init__(self, level: int) -> None:
        super().__init__()
        self._level = level

    def filter(self, record: logging.LogRecord) -> bool:
        if not record.name.startswith("rhosocial"):
            return True
        return record.levelno >= self._level


def configure_logging() -> None:
    """Quiet the ORM down.

    Its default level is DEBUG and it logs every statement, which would bury the
    JSON envelope the CLI contract promises on stdout.  ``SCHEDULE_LOG_LEVEL``
    overrides.
    """
    raw = os.environ.get("SCHEDULE_LOG_LEVEL", "WARNING").upper()
    level = getattr(logging, raw, None)
    if not isinstance(level, int):
        level = logging.WARNING

    logging.getLogger("rhosocial").setLevel(level)
    logging.getLogger("schedule_manager").setLevel(level)

    root = logging.getLogger()
    marker = "schedule_manager.orm_filter"
    if not any(getattr(f, "marker", None) == marker for f in root.filters):
        quiet = _QuietOrm(level)
        quiet.marker = marker
        root.addFilter(quiet)



def _require(names: tuple[str, ...], *, what: str) -> None:
    missing = [name for name in names if not os.environ.get(name)]
    if missing:
        raise DatabaseError(
            f"Missing {what}: "
            + ", ".join(missing)
            + ". Set them in the environment, or in the .env file next to the "
            "project root. When opencode injects them via mcp.environment, "
            "a {env:VAR} entry is only substituted when VAR is exported in "
            "the shell that launched opencode."
        )


def get_db_config() -> PostgresConnectionConfig:
    """Get database connection config from environment variables."""
    _ensure_env_loaded()
    _require(DB_ENV_VARS, what="database configuration")
    return PostgresConnectionConfig(
        host=os.environ["SCHEDULE_DB_HOST"],
        port=int(os.environ["SCHEDULE_DB_PORT"]),
        database=os.environ["SCHEDULE_DB_NAME"],
        username=os.environ["SCHEDULE_DB_USER"],
        password=os.environ["SCHEDULE_DB_PASSWORD"],
    )


def get_token() -> str | None:
    """Return the bearer token for a local caller, or ``None`` if none is set.

    ``SCHEDULE_TOKEN_FILE`` is preferred over ``SCHEDULE_TOKEN`` when both are
    present: the file can be chmod 600, whereas a value exported into the
    environment is visible in ``/proc/<pid>/environ`` and to anything that can
    read the shell.  Neither should ever be committed — put the token in the
    client's own config, and have opencode substitute ``{env:VAR}``.
    """
    _ensure_env_loaded()
    path = os.environ.get("SCHEDULE_TOKEN_FILE")
    if path:
        resolved = Path(path).expanduser()
        if not resolved.exists():
            raise DatabaseError(f"SCHEDULE_TOKEN_FILE points at a missing file: {resolved}")
        token = resolved.read_text(encoding="utf-8").strip()
        if not token:
            raise DatabaseError(f"SCHEDULE_TOKEN_FILE is empty: {resolved}")
        return token
    token = (os.environ.get("SCHEDULE_TOKEN") or "").strip()
    return token or None


#: Warmup connections a long-running server opens, and the ceiling per pool.
#: These are the settings values ``SCHEDULE_POOL_MIN`` / ``SCHEDULE_POOL_MAX``
#: default to; no caller repeats them.
POOL_WARMUP = 1
POOL_MAX = 10

#: Warmup connections for a process that exits after one command.  The CLI
#: wants none: its warmup connects would be paid for and then torn down, which
#: is a second connect for no benefit.  An explicit ``SCHEDULE_POOL_MIN`` still
#: wins, so this is only "unchanged if the operator says nothing".
CLI_POOL_WARMUP = 0


@dataclass(frozen=True)
class PoolConfigValues:
    """Connection pool sizing.

    ``min_size`` is the warmup count: 0 skips the warmup connections entirely,
    which is what a short-lived CLI process wants.  A long-running server should
    keep a small positive value so the first requests do not pay for a connect.
    """

    min_size: int = POOL_WARMUP
    max_size: int = POOL_MAX
    #: Note: with ``SCHEDULE_WORKERS > 1`` every worker opens its own pool, so
    #: the server needs ``workers * max_size`` connections in total.


def get_pool_config(*, warmup: int | None = None) -> PoolConfigValues:
    """Pool sizing.  ``warmup`` picks the default min size for the process kind.

    Which default applies is a property of the process, not of the deployment:
    a server keeps :data:`POOL_WARMUP` warm connections, a one-shot CLI keeps
    :data:`CLI_POOL_WARMUP`.  Both live here, so the caller passes its choice
    rather than carrying a connection count of its own.
    """
    _ensure_env_loaded()
    min_default = POOL_WARMUP if warmup is None else warmup
    try:
        return PoolConfigValues(
            min_size=int(os.environ.get("SCHEDULE_POOL_MIN", str(min_default))),
            max_size=int(os.environ.get("SCHEDULE_POOL_MAX", str(POOL_MAX))),
        )
    except ValueError as e:
        raise DatabaseError(f"Invalid SCHEDULE_POOL_MIN/MAX: {e}") from e


def get_cli_pool_config() -> PoolConfigValues:
    """The sizing a one-shot CLI process uses: no warmup unless one was asked for."""
    return get_pool_config(warmup=CLI_POOL_WARMUP)


#: One process is one event loop on one core; ``SCHEDULE_WORKERS`` scales out.
#: Every worker opens its own pool, so the total connection count the server
#: needs is ``workers * POOL_MAX``.
SERVER_WORKERS = 1

#: Uvicorn's own log level when ``SCHEDULE_UVICORN_LOG_LEVEL`` says nothing.
UVICORN_LOG_LEVEL = "warning"


@dataclass(frozen=True)
class ServerConfig:
    """Everything needed to expose the MCP server over Streamable HTTP."""

    bind_host: str = "127.0.0.1"
    bind_port: int = 8000
    public_url: str = "http://127.0.0.1:8000"
    allowed_hosts: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ()
    workers: int = SERVER_WORKERS
    uvicorn_log_level: str = UVICORN_LOG_LEVEL

    @staticmethod
    def workers_from(raw: str | None) -> int:
        """Parse ``SCHEDULE_WORKERS``.

        One worker is the default because that is what an unconfigured
        deployment should get.  A value that is not a number, or is below one,
        also means one: zero workers is a server that answers nothing, and
        silently treating it as "as many as it likes" would multiply a
        deployment's connection count without anyone asking.
        """
        if not raw:
            return SERVER_WORKERS
        try:
            return max(SERVER_WORKERS, int(raw))
        except ValueError:
            return SERVER_WORKERS

    @property
    def mcp_path(self) -> str:
        return f"{self.public_url.rstrip('/')}/mcp"

    @property
    def hostname(self) -> str:
        """Host component of :attr:`public_url`, without the port."""
        return urlsplit(self.public_url).hostname or "127.0.0.1"

    @property
    def scheme(self) -> str:
        return urlsplit(self.public_url).scheme or "http"

    @property
    def is_loopback(self) -> bool:
        return self.hostname in {"127.0.0.1", "localhost", "::1"}

    def effective_allowed_hosts(self) -> list[str]:
        """Host allowlist for DNS-rebinding protection.

        The SDK matches entries exactly, except for a trailing ``:*`` which means
        "any port" (``server/transport_security.py:50-68``).  A bare ``*`` is
        *not* a wildcard — it only matches the literal string, so using one as a
        default would reject every request including the server's own.
        """
        if self.allowed_hosts:
            return list(self.allowed_hosts)
        return [f"{self.hostname}:*", "localhost:*", "127.0.0.1:*"]

    def effective_allowed_origins(self) -> list[str]:
        """Origin allowlist; an absent Origin header is allowed regardless."""
        if self.allowed_origins:
            return list(self.allowed_origins)
        return [f"{self.scheme}://{self.hostname}:*"]


def _split_list(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def get_child_environment(overrides: Mapping[str, str]) -> dict[str, str]:
    """The environment to hand a subprocess, with this service's values layered on.

    The one child this service starts is the backend CLI, and it reads its own
    connection variables from its environment.  It inherits the parent's
    environment rather than a curated subset: an operator's own variables must
    reach it exactly as they reached this process.  Layout and credentials this
    service already resolved are applied on top, because those are the values
    they were validated against.

    The read lives here, not at the call site, because this is the settings
    module: a second ``os.environ`` read elsewhere would be a second place a
    deployment value could come from.
    """
    _ensure_env_loaded()
    return {**os.environ, **overrides}


def get_server_config() -> ServerConfig:
    """Read the remote-server settings, falling back to loopback defaults.

    Nothing here is required to import the package; ``run_server`` is what needs
    them.  ``SCHEDULE_PUBLIC_URL`` must be the externally reachable URL — it is
    what gets published as the resource identifier and therefore what access
    tokens are bound to.
    """
    _ensure_env_loaded()
    return ServerConfig(
        bind_host=os.environ.get("SCHEDULE_BIND_HOST", "127.0.0.1"),
        bind_port=int(os.environ.get("SCHEDULE_BIND_PORT", "8000")),
        public_url=os.environ.get("SCHEDULE_PUBLIC_URL", "http://127.0.0.1:8000"),
        allowed_hosts=_split_list(os.environ.get("SCHEDULE_ALLOWED_HOSTS", "")),
        allowed_origins=_split_list(os.environ.get("SCHEDULE_ALLOWED_ORIGINS", "")),
        workers=ServerConfig.workers_from(os.environ.get("SCHEDULE_WORKERS")),
        uvicorn_log_level=os.environ.get(
            "SCHEDULE_UVICORN_LOG_LEVEL", UVICORN_LOG_LEVEL
        ),
    )


# ── Identity system ─────────────────────────────────────────────────────────

#: The two identity systems a deployment can select.
#:
#: ``local``
#:     This service's own accounts and opaque tokens (``sm_users`` /
#:     ``sm_api_tokens``).  The owner key of a row is a UUID minted here.
#: ``agentplane``
#:     A central authorization server (Keycloak, through the agentplane
#:     security kernel) issues short-lived JWTs; every service verifies them
#:     locally against the issuer's cached JWKS.  The owner key of a row is the
#:     token's ``sub``.  Nothing in ``sm_users`` /
#:     ``sm_api_tokens`` is read on the request path.
IDENTITY_LOCAL = "local"
IDENTITY_AGENTPLANE = "agentplane"
IDENTITY_SYSTEMS = (IDENTITY_LOCAL, IDENTITY_AGENTPLANE)

#: Keycloak publishes its signing keys here, relative to the issuer.
JWKS_PATH = "/protocol/openid-connect/certs"

#: Default ``aud``.  The app id the manifest publishes, so a token minted for
#: another application is refused rather than re-used here.
DEFAULT_IDENTITY_AUDIENCE = "schedule"

IDENTITY_ENV_VARS = (
    "SCHEDULE_IDENTITY_SYSTEM",
    "SCHEDULE_IDENTITY_OAUTH_ISSUER",
    "SCHEDULE_IDENTITY_OAUTH_AUDIENCE",
    "SCHEDULE_IDENTITY_OAUTH_JWKS_URI",
    "SCHEDULE_IDENTITY_RESOURCE",
    "SCHEDULE_PUBLIC_URL",
)


@dataclass(frozen=True)
class IdentityConfig:
    """Which identity system this deployment trusts, and its coordinates.

    Chosen once, at deployment, and never from a request: a service that picked
    its credential source per request would be a service whose token check
    depends on what the caller said it was.

    ``issuer`` and ``jwks_uri`` only mean anything in ``agentplane`` mode — a
    self-issued token has no authorization server, and writing an issuer for it
    would make the discovery document point at a host that does not exist.
    ``resource`` is this service's RFC 8707 identifier either way: in
    ``agentplane`` mode it is what the token's ``aud`` is checked against, in
    ``local`` mode it is what a client is told it is talking to.

    Validation lives here rather than in the assembly, because a missing issuer
    is a configuration fault the process should refuse to start with, not a
    first-request 401 that reads like a bad token.
    """

    system: str = IDENTITY_LOCAL
    issuer: str = ""
    audience: str = DEFAULT_IDENTITY_AUDIENCE
    jwks_uri: str = ""
    #: RFC 8707 identifier of the MCP endpoint.  Empty means "derive it from
    #: ``SCHEDULE_PUBLIC_URL`` at assembly time" (see :meth:`resource_url`),
    #: which is what a deployment that never set
    #: ``SCHEDULE_IDENTITY_RESOURCE`` wants.
    resource: str = ""

    def __post_init__(self) -> None:
        if self.system not in IDENTITY_SYSTEMS:
            raise DatabaseError(
                f"SCHEDULE_IDENTITY_SYSTEM={self.system!r} is not a registered "
                f"identity system; choose one of: {', '.join(IDENTITY_SYSTEMS)}"
            )
        if not self.audience.strip():
            object.__setattr__(self, "audience", DEFAULT_IDENTITY_AUDIENCE)
        if self.resource and urlsplit(self.resource).scheme not in {"http", "https"}:
            raise DatabaseError(
                f"SCHEDULE_IDENTITY_RESOURCE={self.resource!r} is not an absolute "
                "http(s) URL"
            )
        if self.system == IDENTITY_AGENTPLANE:
            if not self.issuer.strip():
                raise DatabaseError(
                    "SCHEDULE_IDENTITY_OAUTH_ISSUER is required when "
                    "SCHEDULE_IDENTITY_SYSTEM=agentplane"
                )
            if urlsplit(self.issuer).scheme not in {"http", "https"}:
                raise DatabaseError(
                    f"SCHEDULE_IDENTITY_OAUTH_ISSUER={self.issuer!r} is not an "
                    "absolute http(s) URL"
                )
            if not self.jwks_uri:
                object.__setattr__(
                    self,
                    "jwks_uri",
                    self.issuer.rstrip("/") + JWKS_PATH,
                )

    @property
    def is_agentplane(self) -> bool:
        """Whether a central authorization server signs this deployment's tokens."""
        return self.system == IDENTITY_AGENTPLANE

    def issuer_url(self, public_url: str) -> str:
        """The issuer slot handed to the SDK's ``AuthSettings``.

        Only its scheme-and-host half is used by the SDK, to build the
        ``resource_metadata`` URL in a 401 challenge.  ``local`` mode has no
        authorization server, so the deployment's own URL stands in — it is a
        real, reachable origin, which is what the challenge argument must be.
        """
        if self.issuer:
            return self.issuer.rstrip("/")
        return public_url.rstrip("/")

    def resource_url(self, public_url: str) -> str:
        """The RFC 8707 identifier of the MCP endpoint."""
        if self.resource:
            return self.resource.rstrip("/")
        return f"{public_url.rstrip('/')}/mcp"


def get_identity_config() -> IdentityConfig:
    """Read the identity selection, with the canonical environment names.

    ``SCHEDULE_IDENTITY_OAUTH_AUDIENCE`` defaults to the app id and
    ``SCHEDULE_IDENTITY_OAUTH_JWKS_URI`` to the issuer's Keycloak path, so a
    deployment normally sets the system and the issuer and nothing else.
    """
    _ensure_env_loaded()
    server = get_server_config()
    return IdentityConfig(
        system=(os.environ.get("SCHEDULE_IDENTITY_SYSTEM") or IDENTITY_LOCAL).strip(),
        issuer=(os.environ.get("SCHEDULE_IDENTITY_OAUTH_ISSUER") or "").strip(),
        audience=(os.environ.get("SCHEDULE_IDENTITY_OAUTH_AUDIENCE") or "").strip(),
        jwks_uri=(os.environ.get("SCHEDULE_IDENTITY_OAUTH_JWKS_URI") or "").strip(),
        resource=(
            (os.environ.get("SCHEDULE_IDENTITY_RESOURCE") or "").strip()
            or server.mcp_path
        ),
    )

