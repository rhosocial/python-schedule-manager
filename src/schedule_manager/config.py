"""Runtime configuration, loaded from environment variables with .env fallback.

Every name this service reads is ``<BRAND>_SCHEDULE_<FIELD>``.  Five groups:

* database connection — ``<BRAND>_SCHEDULE_DB_*``, including the schema every
  table lives in
* identity system — ``<BRAND>_SCHEDULE_IDENTITY_*``, see :class:`IdentityConfig`
* standalone sign-in — ``<BRAND>_SCHEDULE_LOGIN_*``, see :class:`LoginConfig`
* bearer token for local callers — ``<BRAND>_SCHEDULE_TOKEN`` /
  ``<BRAND>_SCHEDULE_TOKEN_FILE``
* remote server — ``<BRAND>_SCHEDULE_BIND_*``, ``<BRAND>_SCHEDULE_PUBLIC_URL``

``<BRAND>`` is not compiled in: this module reads the one bootstrap variable
``APP_BRAND`` (default ``RHOSOCIAL``) and composes every other name from it, as
rule 5 of the configuration policy requires.  The pre-brand names
(``SCHEDULE_<FIELD>``) stay readable for one release as aliases — the branded
name wins, the alias is read once and logged, and it is removed in the next
release.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache, lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dotenv import load_dotenv
from rhosocial.activerecord.backend.errors import DatabaseError
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig

# ── Environment names (rule 5) ───────────────────────────────────────────────

#: The one bootstrap variable.  A deployer running under their own brand sets
#: ``APP_BRAND=ACME`` and every other name here becomes ``ACME_SCHEDULE_<FIELD>``.
BRAND_ENV_VAR = "APP_BRAND"

#: The brand this service ships under when the operator says nothing.
DEFAULT_BRAND = "RHOSOCIAL"

#: This service's segment in every name (``SCHEDULE`` in the policy table).
APP_CODE = "SCHEDULE"

PUBLIC_URL_FIELD = "PUBLIC_URL"

DB_HOST_FIELD = "DB_HOST"
DB_PORT_FIELD = "DB_PORT"
DB_NAME_FIELD = "DB_NAME"
DB_USER_FIELD = "DB_USER"
DB_PASSWORD_FIELD = "DB_PASSWORD"

DB_FIELDS = (
    DB_HOST_FIELD,
    DB_PORT_FIELD,
    DB_NAME_FIELD,
    DB_USER_FIELD,
    DB_PASSWORD_FIELD,
)

#: The PostgreSQL schema this application owns.  Every table — the identity
#: tables from :mod:`rhosocial.user` and this service's own ``sm_schedules`` —
#: is created in it and every generated statement qualifies it.  The default is
#: derived from :data:`APP_CODE`, not written as a literal, so a brand rename
#: does not leave a stale schema name behind.
DB_SCHEMA_FIELD = "DB_SCHEMA"

TOKEN_FIELD = "TOKEN"
TOKEN_FILE_FIELD = "TOKEN_FILE"
TOKEN_FIELDS = (TOKEN_FIELD, TOKEN_FILE_FIELD)

BIND_HOST_FIELD = "BIND_HOST"
BIND_PORT_FIELD = "BIND_PORT"
ALLOWED_HOSTS_FIELD = "ALLOWED_HOSTS"
ALLOWED_ORIGINS_FIELD = "ALLOWED_ORIGINS"
WORKERS_FIELD = "WORKERS"
UVICORN_LOG_LEVEL_FIELD = "UVICORN_LOG_LEVEL"

SERVER_FIELDS = (
    BIND_HOST_FIELD,
    BIND_PORT_FIELD,
    PUBLIC_URL_FIELD,
    ALLOWED_HOSTS_FIELD,
    ALLOWED_ORIGINS_FIELD,
    WORKERS_FIELD,
    UVICORN_LOG_LEVEL_FIELD,
)

LOG_LEVEL_FIELD = "LOG_LEVEL"
POOL_MIN_FIELD = "POOL_MIN"
POOL_MAX_FIELD = "POOL_MAX"


@cache
def _note_legacy(alias: str, branded: str) -> None:
    """Say once that a pre-brand name is still in use, and that it will go."""
    logging.getLogger("schedule_manager").warning(
        "%s is a pre-brand name kept for one release; set %s instead.",
        alias,
        branded,
    )


@dataclass(frozen=True)
class EnvironmentNames:
    """The environment names of one deployment brand.

    ``brand`` is the only segment that is not compiled in: it is read from
    :data:`BRAND_ENV_VAR` by :meth:`from_environment`, the one read of the
    bootstrap variable in the package.  Every setting in this module goes
    through :meth:`lookup` / :meth:`text` / :meth:`required`, so "the branded
    name wins and the alias is read once and logged" holds at one seam rather
    than at each call site separately.
    """

    brand: str

    @staticmethod
    def from_environment() -> EnvironmentNames:
        """Read the bootstrap brand; the only read of ``APP_BRAND``."""
        brand = (os.environ.get(BRAND_ENV_VAR) or "").strip()
        return EnvironmentNames(brand=brand or DEFAULT_BRAND)

    def branded(self, field: str) -> str:
        """The canonical name: ``<BRAND>_<APP>_<FIELD>``."""
        return f"{self.brand}_{APP_CODE}_{field}"

    def legacy(self, field: str) -> str:
        """The pre-brand name (``SCHEDULE_<FIELD>``), readable one release."""
        return f"{APP_CODE}_{field}"

    def lookup(self, field: str, default: str | None = None) -> str | None:
        """The branded value, else the alias, else ``default``."""
        value = os.environ.get(self.branded(field))
        if value is not None:
            return value
        value = os.environ.get(self.legacy(field))
        if value is not None:
            _note_legacy(self.legacy(field), self.branded(field))
            return value
        return default

    def text(self, field: str, default: str) -> str:
        """The value, or ``default`` when neither name is set."""
        value = self.lookup(field)
        return default if value is None else value

    def required(self, field: str) -> str:
        """The value, or a refusal naming the variable to set."""
        value = self.lookup(field)
        if value:
            return value
        raise DatabaseError(f"Missing {self.branded(field)}")


def _variable(field: str) -> str:
    """The name an operator must set for this field, under this deployment."""
    return EnvironmentNames.from_environment().branded(field)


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
    JSON envelope the CLI contract promises on stdout.
    ``<BRAND>_SCHEDULE_LOG_LEVEL`` overrides.
    """
    _ensure_env_loaded()
    raw = EnvironmentNames.from_environment().text(LOG_LEVEL_FIELD, "WARNING").upper()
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



def _require(names: EnvironmentNames, fields: tuple[str, ...], *, what: str) -> None:
    missing = [names.branded(field) for field in fields if not names.lookup(field)]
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
    names = EnvironmentNames.from_environment()
    _require(names, DB_FIELDS, what="database configuration")
    return PostgresConnectionConfig(
        host=names.required(DB_HOST_FIELD),
        port=int(names.required(DB_PORT_FIELD)),
        database=names.required(DB_NAME_FIELD),
        username=names.required(DB_USER_FIELD),
        password=names.required(DB_PASSWORD_FIELD),
        # The models resolve their schema through the backend, so one setting
        # qualifies every statement the ORM builds as well as the DDL the
        # named queries render.
        default_schema=get_schema_name(),
    )


def get_schema_name() -> str:
    """The PostgreSQL schema this deployment owns.

    A deployment may name another one (a shared database with several
    services), but the default is this application's own code in lower case:
    the schema is a property of the application, not of the host that happens
    to run it.
    """
    _ensure_env_loaded()
    names = EnvironmentNames.from_environment()
    return (names.text(DB_SCHEMA_FIELD, APP_CODE.lower()) or "").strip()


def get_token() -> str | None:
    """Return the bearer token for a local caller, or ``None`` if none is set.

    ``<BRAND>_SCHEDULE_TOKEN_FILE`` is preferred over
    ``<BRAND>_SCHEDULE_TOKEN`` when both are present: the file can be chmod 600,
    whereas a value exported into the environment is visible in
    ``/proc/<pid>/environ`` and to anything that can read the shell.  Neither
    should ever be committed — put the token in the client's own config, and
    have opencode substitute ``{env:VAR}``.
    """
    _ensure_env_loaded()
    names = EnvironmentNames.from_environment()
    path = names.lookup(TOKEN_FILE_FIELD)
    if path:
        resolved = Path(path).expanduser()
        if not resolved.exists():
            raise DatabaseError(
                f"{names.branded(TOKEN_FILE_FIELD)} points at a missing file: {resolved}"
            )
        token = resolved.read_text(encoding="utf-8").strip()
        if not token:
            raise DatabaseError(
                f"{names.branded(TOKEN_FILE_FIELD)} is empty: {resolved}"
            )
        return token
    token = (names.lookup(TOKEN_FIELD) or "").strip()
    return token or None


#: Warmup connections a long-running server opens, and the ceiling per pool.
#: These are the settings values ``<BRAND>_SCHEDULE_POOL_MIN`` /
#: ``<BRAND>_SCHEDULE_POOL_MAX`` default to; no caller repeats them.
POOL_WARMUP = 1
POOL_MAX = 10

#: Warmup connections for a process that exits after one command.  The CLI
#: wants none: its warmup connects would be paid for and then torn down, which
#: is a second connect for no benefit.  An explicit pool minimum still wins, so
#: this is only "unchanged if the operator says nothing".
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
    #: Note: with ``<BRAND>_SCHEDULE_WORKERS > 1`` every worker opens its own
    #: pool, so the server needs ``workers * max_size`` connections in total.


def get_pool_config(*, warmup: int | None = None) -> PoolConfigValues:
    """Pool sizing.  ``warmup`` picks the default min size for the process kind.

    Which default applies is a property of the process, not of the deployment:
    a server keeps :data:`POOL_WARMUP` warm connections, a one-shot CLI keeps
    :data:`CLI_POOL_WARMUP`.  Both live here, so the caller passes its choice
    rather than carrying a connection count of its own.
    """
    _ensure_env_loaded()
    names = EnvironmentNames.from_environment()
    min_default = POOL_WARMUP if warmup is None else warmup
    try:
        return PoolConfigValues(
            min_size=int(names.text(POOL_MIN_FIELD, str(min_default))),
            max_size=int(names.text(POOL_MAX_FIELD, str(POOL_MAX))),
        )
    except ValueError as e:
        raise DatabaseError(
            f"Invalid {names.branded(POOL_MIN_FIELD)}/"
            f"{names.branded(POOL_MAX_FIELD)}: {e}"
        ) from e


def get_cli_pool_config() -> PoolConfigValues:
    """The sizing a one-shot CLI process uses: no warmup unless one was asked for."""
    return get_pool_config(warmup=CLI_POOL_WARMUP)


#: One process is one event loop on one core; ``<BRAND>_SCHEDULE_WORKERS``
#: scales out.  Every worker opens its own pool, so the total connection count
#: the server needs is ``workers * POOL_MAX``.
SERVER_WORKERS = 1

#: Uvicorn's own log level when ``<BRAND>_SCHEDULE_UVICORN_LOG_LEVEL`` is unset.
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
        """Parse ``<BRAND>_SCHEDULE_WORKERS``.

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
    them.  ``<BRAND>_SCHEDULE_PUBLIC_URL`` must be the externally reachable URL
    — it is what gets published as the resource identifier and therefore what
    access tokens are bound to.
    """
    _ensure_env_loaded()
    names = EnvironmentNames.from_environment()
    return ServerConfig(
        bind_host=names.text(BIND_HOST_FIELD, "127.0.0.1"),
        bind_port=int(names.text(BIND_PORT_FIELD, "8000")),
        public_url=names.text(PUBLIC_URL_FIELD, "http://127.0.0.1:8000"),
        allowed_hosts=_split_list(names.text(ALLOWED_HOSTS_FIELD, "")),
        allowed_origins=_split_list(names.text(ALLOWED_ORIGINS_FIELD, "")),
        workers=ServerConfig.workers_from(names.lookup(WORKERS_FIELD)),
        uvicorn_log_level=names.text(UVICORN_LOG_LEVEL_FIELD, UVICORN_LOG_LEVEL),
    )


# ── Identity system ─────────────────────────────────────────────────────────

#: The two identity systems a deployment can select.
#:
#: ``local``
#:     This service signs people in itself: accounts, profiles and password
#:     credentials live in ``rhosocial.user`` (``users`` / ``user_infos`` /
#:     ``password_auths``), and MCP/REST callers present an opaque token from
#:     the library's ``local_tokens`` table.  The owner key of a row is the
#:     local user id rendered as text.
#: ``agentplane``
#:     A central authorization server (Keycloak, through the agentplane
#:     security kernel) issues short-lived JWTs; every service verifies them
#:     locally against the issuer's cached JWKS.  The owner key of a row is the
#:     token's ``sub``.  No local account table is read and no local sign-in
#:     surface is constructed.
IDENTITY_LOCAL = "local"
IDENTITY_AGENTPLANE = "agentplane"
IDENTITY_SYSTEMS = (IDENTITY_LOCAL, IDENTITY_AGENTPLANE)

#: Keycloak publishes its signing keys here, relative to the issuer.
JWKS_PATH = "/protocol/openid-connect/certs"

#: Default ``aud``.  The app id the manifest publishes, so a token minted for
#: another application is refused rather than re-used here.
DEFAULT_IDENTITY_AUDIENCE = "schedule"

IDENTITY_SYSTEM_FIELD = "IDENTITY_SYSTEM"
IDENTITY_ISSUER_FIELD = "IDENTITY_OAUTH_ISSUER"
IDENTITY_AUDIENCE_FIELD = "IDENTITY_OAUTH_AUDIENCE"
IDENTITY_JWKS_FIELD = "IDENTITY_OAUTH_JWKS_URI"
IDENTITY_RESOURCE_FIELD = "IDENTITY_RESOURCE"
IDENTITY_ACCESS_COOKIE_FIELD = "IDENTITY_ACCESS_COOKIE"
IDENTITY_LOCALE_COOKIE_FIELD = "IDENTITY_LOCALE_COOKIE"
IDENTITY_LOGIN_URL_FIELD = "IDENTITY_LOGIN_URL"
IDENTITY_CONSOLE_URL_FIELD = "IDENTITY_CONSOLE_URL"

IDENTITY_FIELDS = (
    IDENTITY_SYSTEM_FIELD,
    IDENTITY_ISSUER_FIELD,
    IDENTITY_AUDIENCE_FIELD,
    IDENTITY_JWKS_FIELD,
    IDENTITY_RESOURCE_FIELD,
    IDENTITY_ACCESS_COOKIE_FIELD,
    IDENTITY_LOCALE_COOKIE_FIELD,
    IDENTITY_LOGIN_URL_FIELD,
    IDENTITY_CONSOLE_URL_FIELD,
    PUBLIC_URL_FIELD,
)

#: Browser cookie carrying the shared identity plane's access token in
#: ``agentplane`` mode, and the language remembered by the permission page.
DEFAULT_ACCESS_COOKIE = "RHOSOCIAL_ACCESS"
DEFAULT_LOCALE_COOKIE = "RHOSOCIAL_LOCALE"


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
    #: ``<BRAND>_SCHEDULE_PUBLIC_URL`` at assembly time" (see
    #: :meth:`resource_url`), which is what a deployment that never set
    #: ``<BRAND>_SCHEDULE_IDENTITY_RESOURCE`` wants.
    resource: str = ""
    #: Browser cookies of the ``agentplane`` web surface: the shared access
    #: token (verified locally with the same JWKS as MCP) and the language
    #: remembered by the permission page.
    access_cookie: str = DEFAULT_ACCESS_COOKIE
    locale_cookie: str = DEFAULT_LOCALE_COOKIE
    #: Related systems the permission page names, when the deployment has them.
    login_url: str = ""
    console_url: str = ""

    def __post_init__(self) -> None:
        if self.system not in IDENTITY_SYSTEMS:
            raise DatabaseError(
                f"{_variable(IDENTITY_SYSTEM_FIELD)}={self.system!r} is not a "
                f"registered identity system; choose one of: "
                f"{', '.join(IDENTITY_SYSTEMS)}"
            )
        if not self.audience.strip():
            object.__setattr__(self, "audience", DEFAULT_IDENTITY_AUDIENCE)
        if self.resource and urlsplit(self.resource).scheme not in {"http", "https"}:
            raise DatabaseError(
                f"{_variable(IDENTITY_RESOURCE_FIELD)}={self.resource!r} is not an "
                "absolute http(s) URL"
            )
        if not self.access_cookie.strip():
            raise DatabaseError(f"{_variable(IDENTITY_ACCESS_COOKIE_FIELD)} is empty")
        if not self.locale_cookie.strip():
            raise DatabaseError(f"{_variable(IDENTITY_LOCALE_COOKIE_FIELD)} is empty")
        if self.system == IDENTITY_AGENTPLANE:
            if not self.issuer.strip():
                raise DatabaseError(
                    f"{_variable(IDENTITY_ISSUER_FIELD)} is required when "
                    f"{_variable(IDENTITY_SYSTEM_FIELD)}=agentplane"
                )
            if urlsplit(self.issuer).scheme not in {"http", "https"}:
                raise DatabaseError(
                    f"{_variable(IDENTITY_ISSUER_FIELD)}={self.issuer!r} is not "
                    "an absolute http(s) URL"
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

    ``<BRAND>_SCHEDULE_IDENTITY_OAUTH_AUDIENCE`` defaults to the app id and
    ``<BRAND>_SCHEDULE_IDENTITY_OAUTH_JWKS_URI`` to the issuer's Keycloak path,
    so a deployment normally sets the system and the issuer and nothing else.
    """
    _ensure_env_loaded()
    names = EnvironmentNames.from_environment()
    server = get_server_config()
    return IdentityConfig(
        system=(names.lookup(IDENTITY_SYSTEM_FIELD) or IDENTITY_LOCAL).strip(),
        issuer=(names.lookup(IDENTITY_ISSUER_FIELD) or "").strip(),
        audience=(names.lookup(IDENTITY_AUDIENCE_FIELD) or "").strip(),
        jwks_uri=(names.lookup(IDENTITY_JWKS_FIELD) or "").strip(),
        resource=(
            (names.lookup(IDENTITY_RESOURCE_FIELD) or "").strip() or server.mcp_path
        ),
        access_cookie=names.text(IDENTITY_ACCESS_COOKIE_FIELD, DEFAULT_ACCESS_COOKIE),
        locale_cookie=names.text(IDENTITY_LOCALE_COOKIE_FIELD, DEFAULT_LOCALE_COOKIE),
        login_url=names.text(IDENTITY_LOGIN_URL_FIELD, ""),
        console_url=names.text(IDENTITY_CONSOLE_URL_FIELD, ""),
    )


# ── Standalone sign-in ───────────────────────────────────────────────────────

#: The signed session cookie's name when the deployment names none.  Lower case
#: because it travels in a browser, and a service-specific name because the
#: cookie is host-only and several services of one site must not overwrite each
#: other's sessions.
DEFAULT_SESSION_COOKIE = "schedule_session"

#: The double-submit CSRF cookie.  The shared identity plane uses one name, so a
#: token minted by another surface of the same site is accepted here.
DEFAULT_CSRF_COOKIE = "csrf_token"

#: Lifetime of a signed session cookie, in seconds, unless the deployment says
#: otherwise.
DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60

#: The ``SameSite`` attribute of the session and CSRF cookies.
DEFAULT_SAMESITE = "lax"

LOGIN_SESSION_SECRET_FIELD = "LOGIN_SESSION_SECRET"
LOGIN_SESSION_COOKIE_FIELD = "LOGIN_SESSION_COOKIE"
LOGIN_SESSION_TTL_FIELD = "LOGIN_SESSION_TTL"
LOGIN_SESSION_SECURE_FIELD = "LOGIN_SESSION_SECURE"
LOGIN_SESSION_SAMESITE_FIELD = "LOGIN_SESSION_SAMESITE"
LOGIN_CSRF_COOKIE_FIELD = "LOGIN_CSRF_COOKIE"
LOCALE_COOKIE_FIELD = "LOCALE_COOKIE"

LOGIN_FIELDS = (
    LOGIN_SESSION_SECRET_FIELD,
    LOGIN_SESSION_COOKIE_FIELD,
    LOGIN_SESSION_TTL_FIELD,
    LOGIN_SESSION_SECURE_FIELD,
    LOGIN_SESSION_SAMESITE_FIELD,
    LOGIN_CSRF_COOKIE_FIELD,
    LOCALE_COOKIE_FIELD,
)


def _flag(raw: str | None, default: bool) -> bool:
    """Read a boolean setting; anything unrecognised keeps the default."""
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class LoginConfig:
    """The deployment values the standalone sign-in surface needs.

    Every field is a deployment value: the host supplies them, the library
    defaults none of them.  This dataclass is where this service reads them,
    which is what keeps the configuration-shape rule satisfied — no cookie name,
    secret or lifetime is compiled into the module that builds the surface.

    ``secret`` signs the session cookie, ``cookie_name`` names it,
    ``csrf_cookie_name`` is the double-submit partner, and ``locale_cookie_name``
    remembers the reader's language.  The cookie is host-only (``domain`` stays
    empty): the surface is served on this service's own origin.
    """

    secret: str
    cookie_name: str
    csrf_cookie_name: str
    locale_cookie_name: str
    ttl_seconds: int
    secure: bool
    samesite: str

    def __post_init__(self) -> None:
        if not self.secret:
            raise DatabaseError(
                f"Missing {_variable(LOGIN_SESSION_SECRET_FIELD)}: the standalone "
                "sign-in surface signs its session cookie with it"
            )
        if not self.cookie_name:
            raise DatabaseError(f"{_variable(LOGIN_SESSION_COOKIE_FIELD)} is empty")
        if self.ttl_seconds <= 0:
            raise DatabaseError(
                f"{_variable(LOGIN_SESSION_TTL_FIELD)} must be a positive number "
                "of seconds"
            )
        if self.samesite.lower() not in {"lax", "strict", "none"}:
            raise DatabaseError(
                f"{_variable(LOGIN_SESSION_SAMESITE_FIELD)}={self.samesite!r} is not "
                "lax / strict / none"
            )

    def cookie(self) -> Any:
        """The session cookie as the library's value object."""
        from rhosocial.user.identity.web import LocalLoginCookie

        return LocalLoginCookie(
            name=self.cookie_name,
            secure=self.secure,
            samesite=self.samesite,
            path="/",
            max_age=self.ttl_seconds,
        )

    def csrf(self) -> Any:
        """The double-submit CSRF configuration for the sign-in form."""
        from rhosocial.user.identity.web import LocalLoginCsrf

        return LocalLoginCsrf(
            cookie_name=self.csrf_cookie_name,
            form_field="csrf_token",
            same_site=self.samesite,
            secure=self.secure,
        )

    def locale(self) -> Any:
        """Which catalogue to render, and the cookie that remembers it."""
        from rhosocial.user.identity.web import LocalLoginLocale

        return LocalLoginLocale(cookie_name=self.locale_cookie_name)

    def session_verifier(self) -> Any:
        """The cookie verifier every surface of this deployment must share."""
        from rhosocial.user.models.identity.profile import AsyncUserInfo
        from rhosocial.user.identity.session import (
            AsyncLocalSessionVerifier,
            AsyncUserAccountSource,
        )

        return AsyncLocalSessionVerifier(
            self.secret,
            AsyncUserAccountSource(status_model=AsyncUserInfo),
        )


def get_login_config() -> LoginConfig:
    """Read the standalone sign-in settings.

    Only a ``local`` deployment needs them: a console deployment constructs no
    local identity, so it never calls this.  The session secret has no default —
    a deployment that signs cookies with a value the code chose is a deployment
    whose sessions anyone can forge.
    """
    _ensure_env_loaded()
    names = EnvironmentNames.from_environment()
    server = get_server_config()
    secret = (names.lookup(LOGIN_SESSION_SECRET_FIELD) or "").strip()
    if not secret:
        raise DatabaseError(
            f"Missing {names.branded(LOGIN_SESSION_SECRET_FIELD)}: it signs the "
            "standalone session cookie. Generate one with "
            "`python -c \"import secrets; print(secrets.token_urlsafe(48))\"` and "
            "set it in the deployment's environment."
        )
    try:
        ttl = int(names.text(LOGIN_SESSION_TTL_FIELD, str(DEFAULT_SESSION_TTL_SECONDS)))
    except ValueError as exc:
        raise DatabaseError(
            f"Invalid {names.branded(LOGIN_SESSION_TTL_FIELD)}: {exc}"
        ) from exc
    return LoginConfig(
        secret=secret,
        cookie_name=names.text(LOGIN_SESSION_COOKIE_FIELD, DEFAULT_SESSION_COOKIE),
        csrf_cookie_name=names.text(LOGIN_CSRF_COOKIE_FIELD, DEFAULT_CSRF_COOKIE),
        locale_cookie_name=names.text(LOCALE_COOKIE_FIELD, DEFAULT_LOCALE_COOKIE),
        ttl_seconds=ttl,
        secure=_flag(
            names.lookup(LOGIN_SESSION_SECURE_FIELD), server.scheme == "https"
        ),
        samesite=names.text(LOGIN_SESSION_SAMESITE_FIELD, DEFAULT_SAMESITE),
    )

