"""Offline tests for the identity-system switch.

Three things are pinned here, none of which needs a database or a network:

* **source selection** — the deployment's mode decides the one credential
  source, and nothing sniffs a request to decide it;
* **a console token owns a row** — a verified ``sub`` is the value written to
  ``sm_schedules.user_id`` and the value the scoped query filters on, with no
  projection table in between;
* **the protected-resource document** — it names the central issuer in
  ``agentplane`` mode and this service itself in ``local`` mode.

The JWT path is exercised with a locally generated RSA key and a JWKS body
served from a ``fetch`` callable, so the kernel's real verifier runs end to end
without touching an authorization server.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from rhosocial.activerecord.backend.errors import DatabaseError
from rhosocial.agentplane.security import Principal

from schedule_manager.config import (
    IDENTITY_AGENTPLANE,
    IDENTITY_ENV_VARS,
    IDENTITY_LOCAL,
    IdentityConfig,
)
from schedule_manager.credentials import (
    AgentplaneCredentialSource,
    ApiTokenCredentialSource,
    SdkTokenVerifier,
    build_credential_source,
)
from schedule_manager.identity import (
    current_user_id,
    reset_cli_identity,
    set_cli_principal,
)
from schedule_manager.mcp_server import MCP_PATH, PRM_PATH, _ScopeEnforcement
from schedule_manager.models import SCOPES, Schedule

ISSUER = "https://id.example.com/realms/rhosocial"
JWKS_URI = ISSUER + "/protocol/openid-connect/certs"
RESOURCE = "https://mcp.example.com/mcp"
SUB = "5c1f2c3a-9a1b-4c7d-8e2f-0a1b2c3d4e5f"
KID = "test-key"


@pytest.fixture(autouse=True)
def _clean_identity_env(monkeypatch):
    """Every case starts from "nothing configured", so a `.env` cannot decide."""
    for name in IDENTITY_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    yield


# ── Configuration ────────────────────────────────────────────────────────────


class TestIdentityConfig:
    def test_default_is_local(self):
        identity = IdentityConfig()
        assert identity.system == IDENTITY_LOCAL
        assert identity.is_agentplane is False

    def test_get_reads_the_canonical_names(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)
        identity = _identity()
        assert identity.is_agentplane is True
        assert identity.issuer == ISSUER

    def test_unknown_system_is_refused(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", "keycloak")
        with pytest.raises(DatabaseError, match="not a registered identity system"):
            _identity()

    def test_agentplane_requires_an_issuer(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        with pytest.raises(DatabaseError, match="OAUTH_ISSUER is required"):
            _identity()

    def test_issuer_must_be_an_absolute_url(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", "not-a-url")
        with pytest.raises(DatabaseError, match="not an absolute http"):
            _identity()

    def test_jwks_uri_defaults_to_the_keycloak_path(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER + "/")
        assert _identity().jwks_uri == JWKS_URI

    def test_jwks_uri_can_be_overridden(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_JWKS_URI", "https://keys.example.com/x")
        assert _identity().jwks_uri == "https://keys.example.com/x"

    def test_audience_defaults_to_the_app_id(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)
        assert _identity().audience == "schedule"

    def test_resource_defaults_to_the_mcp_endpoint(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_PUBLIC_URL", "https://mcp.example.com")
        assert _identity().resource == RESOURCE

    def test_resource_can_be_overridden(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_RESOURCE", "https://api.example.com/sched")
        assert _identity().resource == "https://api.example.com/sched"

    def test_local_mode_needs_no_issuer(self, monkeypatch):
        """The standalone system issues its own tokens; there is no AS to name."""
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_LOCAL)
        identity = _identity()
        assert identity.issuer == ""
        assert identity.jwks_uri == ""


def _identity() -> IdentityConfig:
    from schedule_manager.config import get_identity_config

    return get_identity_config()


# ── Source selection ─────────────────────────────────────────────────────────


class TestSourceSelection:
    def test_local_mode_selects_the_token_table(self):
        source = build_credential_source()
        assert isinstance(source, ApiTokenCredentialSource)
        assert source.needs_database is True
        # Nothing to discover: there is no authorization server behind it.
        assert source.metadata() is None

    def test_agentplane_mode_selects_the_jwks_verifier(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)
        monkeypatch.setenv("SCHEDULE_IDENTITY_RESOURCE", RESOURCE)
        source = build_credential_source()
        assert isinstance(source, AgentplaneCredentialSource)
        # A JWKS check must not borrow a connection it never uses.
        assert source.needs_database is False
        assert source.verifier.issuer == ISSUER
        assert source.verifier.audience == ("schedule",)
        assert source.verifier.resource == RESOURCE

    def test_symmetric_algorithms_are_never_accepted(self, monkeypatch):
        """A JWKS serves public keys; HS* against one is the confusion forgery."""
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", IDENTITY_AGENTPLANE)
        monkeypatch.setenv("SCHEDULE_IDENTITY_OAUTH_ISSUER", ISSUER)
        source = build_credential_source()
        assert not any(
            algorithm.upper().startswith("HS") for algorithm in source.verifier.algorithms
        )
        assert "RS256" in source.verifier.algorithms

    def test_an_unknown_system_fails_before_a_source_exists(self, monkeypatch):
        monkeypatch.setenv("SCHEDULE_IDENTITY_SYSTEM", "saml")
        with pytest.raises(DatabaseError, match="not a registered identity system"):
            build_credential_source()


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
        now = datetime.now(timezone.utc)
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
    from rhosocial.agentplane.security import (
        AsyncJwksCache,
        JwtTokenVerifier,
        OAuthConfig,
    )

    config = OAuthConfig(
        issuer=ISSUER,
        jwks_uri=JWKS_URI,
        audience=("schedule",),
    )

    async def fetch(_uri: str):
        return {"keys": [keypair.jwk]}

    cache = AsyncJwksCache(config.jwks_uri, fetch=fetch)
    verifier = JwtTokenVerifier(
        cache,
        issuer=config.issuer,
        resource=RESOURCE,
        audience=config.audience,
    )
    return AgentplaneCredentialSource(verifier)


def _bind_token(access):
    """Publish what the SDK's authentication middleware publishes."""
    from mcp.server.auth.middleware.auth_context import auth_context_var
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

    return auth_context_var.set(AuthenticatedUser(access))


class TestConsoleTokenOwnsItsRow:
    async def test_the_subject_is_the_access_token_subject(self, console_source, keypair):
        access = await SdkTokenVerifier(console_source).verify_token(keypair.token())
        assert access is not None
        assert access.subject == SUB
        assert access.scopes == sorted(SCOPES)

    async def test_the_subject_becomes_the_current_identity(self, console_source, keypair):
        from mcp.server.auth.middleware.auth_context import auth_context_var

        access = await SdkTokenVerifier(console_source).verify_token(keypair.token())
        reset = _bind_token(access)
        try:
            assert current_user_id() == SUB
        finally:
            auth_context_var.reset(reset)

    async def test_a_token_for_another_audience_is_refused(self, console_source, keypair):
        token = keypair.token(aud="calendar")
        assert await SdkTokenVerifier(console_source).verify_token(token) is None

    async def test_a_token_from_another_issuer_is_refused(self, console_source, keypair):
        token = keypair.token(iss="https://evil.example.com/realms/rhosocial")
        assert await SdkTokenVerifier(console_source).verify_token(token) is None

    async def test_an_hmac_token_is_refused(self, console_source):
        """Never let a caller choose the algorithm: HS256 is refused up front."""
        token = jwt.encode(
            {"iss": ISSUER, "aud": "schedule", "sub": SUB},
            "a-public-key-is-not-an-hmac-secret-1234567890",
            algorithm="HS256",
            headers={"kid": KID},
        )
        assert await SdkTokenVerifier(console_source).verify_token(token) is None

    async def test_the_row_is_written_under_the_subject(self, console_source, keypair):
        from mcp.server.auth.middleware.auth_context import auth_context_var

        access = await SdkTokenVerifier(console_source).verify_token(keypair.token())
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
        # The in-memory object carries it too, so a caller cannot observe the
        # placeholder after a successful write.
        assert schedule.user_id == SUB

    async def test_the_scoped_query_filters_on_the_subject(
        self, console_source, keypair, offline_backend
    ):
        from mcp.server.auth.middleware.auth_context import auth_context_var

        access = await SdkTokenVerifier(console_source).verify_token(keypair.token())
        reset = _bind_token(access)
        try:
            sql, params = Schedule.query().to_sql()
        finally:
            auth_context_var.reset(reset)
        assert '"user_id" = %s' in sql
        assert SUB in params

    async def test_no_token_table_row_is_needed(self, console_source, keypair, monkeypatch):
        """The whole console check is the JWT: ``sm_api_tokens`` is never read."""
        from schedule_manager.models import User

        async def refuse(_token):
            raise AssertionError("a console token must not be looked up in sm_api_tokens")

        monkeypatch.setattr(User, "resolve_token", staticmethod(refuse))
        access = await SdkTokenVerifier(console_source).verify_token(keypair.token())
        assert access is not None
        assert access.subject == SUB


# ── Protected-resource metadata ──────────────────────────────────────────────


class _Send:
    """Single-argument ASGI ``send`` recorder."""

    def __init__(self) -> None:
        self.status = None
        self.headers: dict[str, str] = {}
        self.body = b""

    async def __call__(self, message):
        if message["type"] == "http.response.start":
            self.status = message["status"]
            for key, value in message["headers"]:
                self.headers[key.decode().lower()] = value.decode()
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")


class _Downstream:
    """Records whether the gate delegated to the SDK instead of answering."""

    def __init__(self) -> None:
        self.called = False

    async def __call__(self, scope, receive, send):
        self.called = True
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b"{}"})


async def _empty():
    return {"type": "http.disconnect"}


async def _fetch_prm(identity: IdentityConfig) -> tuple[_Send, _Downstream]:
    downstream = _Downstream()
    send = _Send()
    gate = _ScopeEnforcement(
        downstream, "https://mcp.example.com", identity=identity
    )
    scope = {"type": "http", "method": "GET", "path": PRM_PATH, "headers": []}
    await gate(scope, _empty, send)
    return send, downstream


async def _fetch_manifest(identity: IdentityConfig) -> tuple[_Send, _Downstream]:
    from schedule_manager.mcp_server import MANIFEST_PATH

    downstream = _Downstream()
    send = _Send()
    gate = _ScopeEnforcement(
        downstream, "https://mcp.example.com", identity=identity
    )
    scope = {"type": "http", "method": "GET", "path": MANIFEST_PATH, "headers": []}
    await gate(scope, _empty, send)
    return send, downstream


class TestProtectedResourceMetadata:
    async def test_console_mode_names_the_central_issuer(self):
        identity = IdentityConfig(
            system=IDENTITY_AGENTPLANE,
            issuer=ISSUER,
            resource=RESOURCE,
        )
        send, downstream = await _fetch_prm(identity)
        document = json.loads(send.body)
        assert send.status == 200
        assert downstream.called is False
        assert document["resource"] == RESOURCE
        assert document["authorization_servers"] == [ISSUER]
        assert document["scopes_supported"] == list(SCOPES)
        assert document["jwks_uri"] == JWKS_URI
        assert document["bearer_methods_supported"] == ["header"]

    async def test_local_mode_names_this_service(self):
        identity = IdentityConfig(system=IDENTITY_LOCAL, resource=RESOURCE)
        send, _ = await _fetch_prm(identity)
        document = json.loads(send.body)
        assert document["authorization_servers"] == [RESOURCE]
        # No issuer, so no JWKS to advertise either.
        assert "jwks_uri" not in document


class TestManifestIdentityBlock:
    """The manifest tells the management plane how a token is bound."""

    async def test_console_mode_declares_the_central_issuer(self):
        identity = IdentityConfig(
            system=IDENTITY_AGENTPLANE,
            issuer=ISSUER,
            resource=RESOURCE,
        )
        send, downstream = await _fetch_manifest(identity)
        document = json.loads(send.body)
        assert downstream.called is False
        assert document["identity"]["binding"] == "token_claims"
        assert document["identity"]["issuer"] == ISSUER
        assert document["identity"]["audience"] == "schedule"

    async def test_local_mode_declares_a_self_issued_token(self):
        identity = IdentityConfig(system=IDENTITY_LOCAL, resource=RESOURCE)
        send, _ = await _fetch_manifest(identity)
        document = json.loads(send.body)
        assert document["identity"]["binding"] == "self_issued_token"
        assert "issuer" not in document["identity"]


# ── The scope gate keeps working in console mode ─────────────────────────────


def _scope(authorization: str) -> dict:
    return {
        "type": "http",
        "method": "POST",
        "path": MCP_PATH,
        "headers": [(b"authorization", authorization.encode())],
    }


def _body(tool: str) -> list:
    payload = {"method": "tools/call", "params": {"name": tool}}
    return [{"type": "http.request", "body": json.dumps(payload).encode(), "more_body": False}]


def _replay(messages: list):
    queue = list(messages)

    async def receive():
        if queue:
            return queue.pop(0)
        return await _empty()

    return receive


class TestGateInConsoleMode:
    async def test_a_read_only_token_may_not_write(self, console_source, keypair):
        token = keypair.token(scope="schedule.schedules:read")
        downstream = _Downstream()
        send = _Send()
        gate = _ScopeEnforcement(
            downstream,
            "https://mcp.example.com",
            verifier=SdkTokenVerifier(console_source),
            identity=IdentityConfig(
                system=IDENTITY_AGENTPLANE, issuer=ISSUER, resource=RESOURCE
            ),
        )
        await gate(_scope(f"Bearer {token}"), _replay(_body("create_schedule")), send)
        assert send.status == 403
        assert downstream.called is False
        assert "insufficient_scope" in send.headers["www-authenticate"]

    async def test_a_full_token_may_write(self, console_source, keypair):
        token = keypair.token()
        downstream = _Downstream()
        send = _Send()
        gate = _ScopeEnforcement(
            downstream,
            "https://mcp.example.com",
            verifier=SdkTokenVerifier(console_source),
            identity=IdentityConfig(
                system=IDENTITY_AGENTPLANE, issuer=ISSUER, resource=RESOURCE
            ),
        )
        await gate(_scope(f"Bearer {token}"), _replay(_body("create_schedule")), send)
        assert downstream.called is True


class TestStandaloneRowOwner:
    def test_a_local_owner_key_is_a_uuid_shaped_text(self):
        from schedule_manager.models import User

        key = User.new_id()
        assert isinstance(key, str)
        assert len(key) == 36
        assert key.count("-") == 4
        # The same column type, the same seam: nothing downstream branches on
        # which identity system minted the key.
        tokens = set_cli_principal(Principal(central_user_id=key), "sm_test")
        try:
            schedule = Schedule(title="standalone")
            data = schedule.prepare_save_data({"title": "standalone"}, is_new=True)
        finally:
            reset_cli_identity(tokens)
        assert data["user_id"] == key
