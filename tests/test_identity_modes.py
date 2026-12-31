"""Offline tests for the identity-system switch.

Four things are pinned here, none of which needs a database or a network:

* **source selection** — the deployment's mode decides the one credential
  source, and nothing sniffs a request to decide it.  ``local`` selects the
  library's ``AsyncLocalTokenVerifier`` (behind a connection-scope adapter);
  ``agentplane`` selects the console's JWKS verifier.
* **a console token owns a row** — a verified ``sub`` is the value written to
  ``sm_schedules.user_id`` and the value the scoped query filters on, with no
  projection table in between, and with no local identity constructed at all.
* **the protected-resource document** — it names the central issuer in
  ``agentplane`` mode, and is absent (404) in ``local`` mode, because there is
  no authorization server to advertise.
* **the manifest's identity block** — it tells the management plane which
  binding this deployment's tokens have.

The JWT path is exercised with a locally generated RSA key and a JWKS body
served from a ``fetch`` callable, so the kernel's real verifier runs end to end
without touching an authorization server.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from rhosocial.activerecord.backend.errors import DatabaseError
from rhosocial.agentplane.security import JwtTokenVerifier
from rhosocial.user.models.identity.token import AsyncLocalTokenVerifier

from schedule_manager.auth import SCOPES, WRITE
from schedule_manager.config import (
    IDENTITY_AGENTPLANE,
    IDENTITY_FIELDS,
    IDENTITY_LOCAL,
    LOGIN_FIELDS,
    EnvironmentNames,
    IdentityConfig,
    LoginConfig,
    ServerConfig,
    get_login_config,
)
from schedule_manager.credentials import CredentialSources, PooledSource
from schedule_manager.identity import (
    current_user_id,
)
from schedule_manager.mcp_server import (
    MANIFEST_PATH,
    MCP_PATH,
    PRM_PATH,
    _Assembly,
)
from schedule_manager.models import Schedule

ISSUER = "https://id.example.com/realms/rhosocial"
JWKS_URI = ISSUER + "/protocol/openid-connect/certs"
RESOURCE = "https://schedule.example.com/mcp"
SUB = "5c1f2c3a-9a1b-4c7d-8e2f-0a1b2c3d4e5f"
KID = "test-key"

#: A console deployment this service could be given: shared issuer, own audience.
CONSOLE = IdentityConfig(
    system=IDENTITY_AGENTPLANE,
    issuer=ISSUER,
    audience="schedule",
    resource=RESOURCE,
)
LOCAL = IdentityConfig(system=IDENTITY_LOCAL, resource=RESOURCE)
SERVER = ServerConfig(
    public_url="https://schedule.example.com",
    allowed_hosts=("schedule.example.com:*", "127.0.0.1:*", "localhost:*"),
    allowed_origins=("https://schedule.example.com",),
)


@pytest.fixture(autouse=True)
def _clean_identity_env(monkeypatch):
    """Every case starts from "nothing configured", so a `.env` cannot decide.

    The session secret is the exception: the standalone assembly builds its
    sign-in surface on first use, so every local-mode test needs one.  It is
    re-set to the suite's test value rather than left absent.
    """
    names = EnvironmentNames.from_environment()
    for field in (*IDENTITY_FIELDS, *LOGIN_FIELDS):
        monkeypatch.delenv(names.branded(field), raising=False)
        monkeypatch.delenv(names.legacy(field), raising=False)
    monkeypatch.setenv(
        names.branded("LOGIN_SESSION_SECRET"), "offline-test-session-secret"
    )
    yield


def _identity() -> IdentityConfig:
    from schedule_manager.config import get_identity_config

    return get_identity_config()


def _names() -> EnvironmentNames:
    return EnvironmentNames.from_environment()


# ── Configuration ────────────────────────────────────────────────────────────


class TestIdentityConfig:
    def test_default_is_local(self):
        identity = IdentityConfig()
        assert identity.system == IDENTITY_LOCAL
        assert identity.is_agentplane is False

    def test_get_reads_the_canonical_names(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        monkeypatch.setenv(names.branded("IDENTITY_OAUTH_ISSUER"), ISSUER)
        identity = _identity()
        assert identity.is_agentplane is True
        assert identity.issuer == ISSUER

    def test_unknown_system_is_refused(self, monkeypatch):
        monkeypatch.setenv(_names().branded("IDENTITY_SYSTEM"), "keycloak")
        with pytest.raises(DatabaseError, match="not a registered identity system"):
            _identity()

    def test_agentplane_requires_an_issuer(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        with pytest.raises(DatabaseError, match="OAUTH_ISSUER is required"):
            _identity()

    def test_issuer_must_be_an_absolute_url(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        monkeypatch.setenv(names.branded("IDENTITY_OAUTH_ISSUER"), "not-a-url")
        with pytest.raises(DatabaseError, match="not an absolute http"):
            _identity()

    def test_jwks_uri_defaults_to_the_keycloak_path(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        monkeypatch.setenv(names.branded("IDENTITY_OAUTH_ISSUER"), ISSUER + "/")
        assert _identity().jwks_uri == JWKS_URI

    def test_jwks_uri_can_be_overridden(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        monkeypatch.setenv(names.branded("IDENTITY_OAUTH_ISSUER"), ISSUER)
        monkeypatch.setenv(
            names.branded("IDENTITY_OAUTH_JWKS_URI"), "https://keys.example.com/x"
        )
        assert _identity().jwks_uri == "https://keys.example.com/x"

    def test_audience_defaults_to_the_app_id(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        monkeypatch.setenv(names.branded("IDENTITY_OAUTH_ISSUER"), ISSUER)
        assert _identity().audience == "schedule"

    def test_resource_defaults_to_the_mcp_endpoint(self, monkeypatch):
        monkeypatch.setenv(_names().branded("PUBLIC_URL"), "https://schedule.example.com")
        assert _identity().resource == RESOURCE

    def test_local_mode_needs_no_issuer(self):
        identity = _identity()
        assert identity.issuer == ""
        assert identity.jwks_uri == ""

    def test_console_mode_names_the_issuer_and_derives_the_jwks(self):
        identity = IdentityConfig(system=IDENTITY_AGENTPLANE, issuer=ISSUER)
        assert identity.issuer_url(SERVER.public_url) == ISSUER
        assert identity.jwks_uri == JWKS_URI


class TestLoginConfig:
    """The standalone sign-in values, and the refusals around them."""

    def test_the_session_secret_has_no_default(self, monkeypatch):
        names = _names()
        monkeypatch.delenv(names.branded("LOGIN_SESSION_SECRET"), raising=False)
        monkeypatch.delenv(names.legacy("LOGIN_SESSION_SECRET"), raising=False)
        with pytest.raises(DatabaseError, match="LOGIN_SESSION_SECRET"):
            get_login_config()

    def test_cookie_names_come_from_the_environment(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("LOGIN_SESSION_SECRET"), "s3cret")
        monkeypatch.setenv(names.branded("LOGIN_SESSION_COOKIE"), "acme_session")
        monkeypatch.setenv(names.branded("LOGIN_CSRF_COOKIE"), "acme_csrf")
        monkeypatch.setenv(names.branded("LOCALE_COOKIE"), "acme_locale")
        config = get_login_config()
        assert config.cookie_name == "acme_session"
        assert config.csrf_cookie_name == "acme_csrf"
        assert config.locale_cookie_name == "acme_locale"

    def test_secure_follows_the_public_scheme(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("LOGIN_SESSION_SECRET"), "s3cret")
        monkeypatch.setenv(names.branded("PUBLIC_URL"), "https://schedule.example.com")
        assert get_login_config().secure is True
        monkeypatch.setenv(names.branded("PUBLIC_URL"), "http://127.0.0.1:8000")
        assert get_login_config().secure is False

    def test_the_cookie_is_host_only(self):
        config = LoginConfig(
            secret="s3cret",
            cookie_name="schedule_session",
            csrf_cookie_name="csrf_token",
            locale_cookie_name="RHOSOCIAL_LOCALE",
            ttl_seconds=60,
            secure=True,
            samesite="lax",
        )
        cookie = config.cookie()
        assert cookie.domain == ""
        assert cookie.path == "/"
        assert cookie.name == "schedule_session"
        assert cookie.wire_samesite == "lax"

    def test_an_unknown_samesite_is_refused(self):
        with pytest.raises(DatabaseError, match="lax / strict / none"):
            LoginConfig(
                secret="s3cret",
                cookie_name="schedule_session",
                csrf_cookie_name="csrf_token",
                locale_cookie_name="RHOSOCIAL_LOCALE",
                ttl_seconds=60,
                secure=True,
                samesite="sometimes",
            )

    def test_the_session_verifier_is_the_library_one(self):
        config = LoginConfig(
            secret="s3cret",
            cookie_name="schedule_session",
            csrf_cookie_name="csrf_token",
            locale_cookie_name="RHOSOCIAL_LOCALE",
            ttl_seconds=60,
            secure=True,
            samesite="lax",
        )
        verifier = config.session_verifier()
        from rhosocial.user.identity.session import AsyncLocalSessionVerifier

        assert isinstance(verifier, AsyncLocalSessionVerifier)


# ── Source selection ─────────────────────────────────────────────────────────


class TestSourceSelection:
    def test_local_mode_wraps_the_library_token_verifier(self):
        source = CredentialSources.from_identity(
            LOCAL,
            resource=RESOURCE,
            pool=lambda: None,
            connection=lambda _pool: None,
        )
        assert isinstance(source, PooledSource)
        assert isinstance(source.verifier, AsyncLocalTokenVerifier)
        assert source.verifier.resource == RESOURCE
        # Nothing to discover: there is no authorization server behind it.
        assert source.metadata() is None

    def test_agentplane_mode_selects_the_jwks_verifier(self, monkeypatch):
        names = _names()
        monkeypatch.setenv(names.branded("IDENTITY_SYSTEM"), IDENTITY_AGENTPLANE)
        monkeypatch.setenv(names.branded("IDENTITY_OAUTH_ISSUER"), ISSUER)
        source = CredentialSources.from_identity(
            CONSOLE,
            resource=RESOURCE,
            pool=lambda: None,
            connection=lambda _pool: None,
        )
        assert isinstance(source, JwtTokenVerifier)
        assert source.issuer == ISSUER
        assert source.audience == ("schedule",)
        assert source.resource == RESOURCE
        assert source.metadata()["authorization_servers"] == [ISSUER]

    def test_symmetric_algorithms_are_never_accepted(self):
        """A JWKS serves public keys; HS* against one is the confusion forgery."""
        source = CredentialSources.from_identity(
            CONSOLE,
            resource=RESOURCE,
            pool=lambda: None,
            connection=lambda _pool: None,
        )
        assert not any(
            algorithm.upper().startswith("HS") for algorithm in source.algorithms
        )
        assert "RS256" in source.algorithms

    def test_an_unknown_system_fails_before_a_source_exists(self, monkeypatch):
        monkeypatch.setenv(_names().branded("IDENTITY_SYSTEM"), "saml")
        with pytest.raises(DatabaseError, match="not a registered identity system"):
            _identity()

    def test_the_server_and_the_gate_share_one_verifier(self):
        assembly = _Assembly(CONSOLE, SERVER)
        assert assembly.verifier is assembly.source
        assert isinstance(assembly.source, JwtTokenVerifier)


# ── A console token owns its row ─────────────────────────────────────────────


class _Keypair:
    """An RSA key and the JWKS entry that publishes it."""

    def __init__(self) -> None:
        self._private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(
            self._private.public_key(), as_dict=True
        )
        self.jwk.update({"kid": KID, "alg": "RS256", "use": "sig"})

    def token(self, **overrides) -> str:
        now = datetime.now(UTC)
        claims = {
            "iss": ISSUER,
            "aud": "schedule",
            "sub": SUB,
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "scope": " ".join(SCOPES),
        }
        claims.update(overrides)
        return jwt.encode(
            claims, self._private, algorithm="RS256", headers={"kid": KID}
        )


@pytest.fixture
def keypair():
    return _Keypair()


@pytest.fixture
def console_source(keypair):
    """The real kernel verifier, with a JWKS served from memory."""
    from rhosocial.agentplane.security import AsyncJwksCache

    async def fetch(_uri: str):
        return {"keys": [keypair.jwk]}

    cache = AsyncJwksCache(JWKS_URI, fetch=fetch)
    return CredentialSources.from_identity(
        CONSOLE, resource=RESOURCE, pool=lambda: None, connection=lambda _pool: None, jwks=cache
    )


def _bind_token(access):
    """Publish what the SDK's authentication middleware publishes."""
    from mcp.server.auth.middleware.auth_context import auth_context_var
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

    return auth_context_var.set(AuthenticatedUser(access))


class TestConsoleTokenOwnsItsRow:
    async def test_the_subject_is_the_access_token_subject(self, console_source, keypair):
        access = await console_source.verify_token(keypair.token())
        assert access is not None
        assert access.subject == SUB
        assert access.scopes == sorted(SCOPES)

    async def test_the_subject_becomes_the_current_identity(self, console_source, keypair):
        from mcp.server.auth.middleware.auth_context import auth_context_var

        access = await console_source.verify_token(keypair.token())
        reset = _bind_token(access)
        try:
            assert current_user_id() == SUB
        finally:
            auth_context_var.reset(reset)

    async def test_a_token_for_another_audience_is_refused(self, console_source, keypair):
        assert await console_source.verify_token(keypair.token(aud="calendar")) is None

    async def test_a_token_from_another_issuer_is_refused(self, console_source, keypair):
        token = keypair.token(iss="https://evil.example.com/realms/rhosocial")
        assert await console_source.verify_token(token) is None

    async def test_an_hmac_token_is_refused(self, console_source):
        """Never let a caller choose the algorithm: HS256 is refused up front."""
        token = jwt.encode(
            {"iss": ISSUER, "aud": "schedule", "sub": SUB},
            "a-public-key-is-not-an-hmac-secret-1234567890",
            algorithm="HS256",
            headers={"kid": KID},
        )
        assert await console_source.verify_token(token) is None

    async def test_the_row_is_written_under_the_subject(self, console_source, keypair):
        from mcp.server.auth.middleware.auth_context import auth_context_var

        access = await console_source.verify_token(keypair.token())
        reset = _bind_token(access)
        try:
            schedule = Schedule(title="owned by the console user")
            data = schedule.prepare_save_data(
                {"title": "owned by the console user", "user_id": "someone-else"},
                is_new=True,
            )
        finally:
            auth_context_var.reset(reset)
        assert data["user_id"] == SUB
        assert isinstance(data["user_id"], str)
        assert schedule.user_id == SUB

    async def test_the_scoped_query_filters_on_the_subject(
        self, console_source, keypair, offline_backend
    ):
        from mcp.server.auth.middleware.auth_context import auth_context_var

        access = await console_source.verify_token(keypair.token())
        reset = _bind_token(access)
        try:
            sql, params = Schedule.query().to_sql()
        finally:
            auth_context_var.reset(reset)
        assert '"user_id" = %s' in sql
        assert SUB in params

    async def test_no_local_identity_is_constructed(self, console_source, monkeypatch):
        """A console deployment never builds the standalone sign-in surface."""
        import schedule_manager.mcp_server as server

        def refuse(*_args, **_kwargs):
            raise AssertionError("console mode must not construct a local identity")

        monkeypatch.setattr(server.LocalIdentity, "from_config", staticmethod(refuse))
        monkeypatch.setattr(server, "get_login_config", refuse)
        assembly = _Assembly(CONSOLE, SERVER, source=console_source)
        assert assembly.local_identity is None
        assembly.app()
        assert assembly.local_identity is None

    async def test_a_console_token_needs_no_identity_table(self, console_source, keypair, monkeypatch):
        """The whole console check is the JWT: no local table is read."""
        from rhosocial.user.models.identity.token import AsyncLocalToken

        async def refuse(_token):
            raise AssertionError("a console token must not be looked up locally")

        monkeypatch.setattr(AsyncLocalToken, "find_one", staticmethod(refuse))
        access = await console_source.verify_token(keypair.token())
        assert access is not None
        assert access.subject == SUB


# ── Unauthenticated GETs, driven through the real app ────────────────────────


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


async def _get(path: str, assembly: _Assembly) -> _Capture:
    capture = _Capture()

    async def receive():  # pragma: no cover - never called
        return {"type": "http.disconnect"}

    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": [(b"host", b"127.0.0.1:8000")],
        "query_string": b"",
    }
    await assembly.app()(scope, receive, capture)
    return capture


class TestProtectedResourceMetadata:
    async def test_console_mode_names_the_central_issuer(self, console_source):
        assembly = _Assembly(CONSOLE, SERVER, source=console_source)
        capture = await _get(PRM_PATH, assembly)
        document = capture.json()
        assert capture.status == 200
        assert document["resource"] == RESOURCE
        assert document["authorization_servers"] == [ISSUER]
        assert document["jwks_uri"] == JWKS_URI
        assert document["scopes_supported"] == list(SCOPES)
        assert document["bearer_methods_supported"] == ["header"]

    async def test_local_mode_publishes_no_protected_resource_metadata(self):
        """Standalone mode has no authorization server to advertise.

        A 404 is the honest answer: a document naming one would send a client to
        a host that cannot issue a token for this service.
        """
        assembly = _Assembly(LOCAL, SERVER)
        capture = await _get(PRM_PATH, assembly)
        assert capture.status == 404


class TestManifestIdentityBlock:
    """The manifest tells the management plane how a token is bound."""

    async def test_console_mode_declares_the_central_issuer(self):
        assembly = _Assembly(CONSOLE, SERVER)
        capture = await _get(MANIFEST_PATH, assembly)
        document = capture.json()
        assert document["identity"]["binding"] == "token_claims"
        assert document["identity"]["issuer"] == ISSUER
        assert document["identity"]["audience"] == "schedule"

    async def test_local_mode_declares_a_self_issued_token(self):
        assembly = _Assembly(LOCAL, SERVER)
        capture = await _get(MANIFEST_PATH, assembly)
        document = capture.json()
        assert document["identity"]["binding"] == "self_issued_token"
        assert "issuer" not in document["identity"]


# ── The scope gate keeps working in console mode ─────────────────────────────


class _Downstream:
    """Records whether the gate delegated to the SDK instead of answering."""

    def __init__(self) -> None:
        self.called = False

    async def __call__(self, scope, receive, send):
        self.called = True
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})


def _scope(authorization: str) -> dict:
    return {
        "type": "http",
        "method": "POST",
        "path": MCP_PATH,
        "headers": [
            (b"host", b"127.0.0.1:8000"),
            (b"authorization", authorization.encode()),
        ],
    }


def _body(tool: str) -> list:
    payload = {"method": "tools/call", "params": {"name": tool}}
    return [{"type": "http.request", "body": json.dumps(payload).encode(), "more_body": False}]


def _replay(messages: list):
    queue = list(messages)

    async def receive():
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    return receive


def _gate(assembly: _Assembly):
    """The gate exactly as the assembly composes it, over a recorder."""
    from rhosocial.agentplane.shell.mcp.middleware import ScopeEnforcement

    downstream = _Downstream()
    return (
        ScopeEnforcement(
            downstream,
            config=assembly.service_config(),
            verifier=assembly.verifier,
            mcp_path=MCP_PATH,
        ),
        downstream,
    )


class TestGateInConsoleMode:
    async def test_a_read_only_token_is_refused_a_write(self, console_source, keypair):
        assembly = _Assembly(CONSOLE, SERVER, source=console_source)
        gate, downstream = _gate(assembly)
        capture = _Capture()
        token = keypair.token(scope="schedule.schedules:read")
        await gate(_scope(f"Bearer {token}"), _replay(_body("create_schedule")), capture)
        assert capture.status == 403
        assert downstream.called is False
        challenge = capture.headers["www-authenticate"]
        assert 'error="insufficient_scope"' in challenge
        assert f'scope="{WRITE}"' in challenge

    async def test_a_full_token_may_write(self, console_source, keypair):
        assembly = _Assembly(CONSOLE, SERVER, source=console_source)
        gate, downstream = _gate(assembly)
        capture = _Capture()
        await gate(
            _scope(f"Bearer {keypair.token()}"),
            _replay(_body("create_schedule")),
            capture,
        )
        assert downstream.called is True
