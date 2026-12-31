# tests/test_local_identity.py
"""Offline tests for the standalone identity system, end to end.

Everything here runs without a network and without PostgreSQL:

* the real ``rhosocial.user`` password, session and token code runs on an
  in-memory SQLite test backend;
* the real login surface, FastAPI app and MCP assembly are driven over ASGI.

The four load-bearing properties:

* **sign-in** — a username and password become a signed, host-only session
  cookie, and a disabled account is refused before a cookie is minted;
* **accepted credential** — an opaque token from ``local_tokens`` authenticates
  a real ``tools/call`` request, and the caller's owner key is its local user id
  rendered as text;
* **refused credential** — revoked, expired and disabled-account tokens are all
  refused, on the verifier and on the MCP transport;
* **schema** — the identity tables come from the library's named queries with
  the deployment's schema, and the foreign keys are qualified with it too.
"""

from __future__ import annotations

import asyncio
import json
import re

import httpx
import pytest
from rhosocial.activerecord.backend.impl.postgres.backend import AsyncPostgresBackend
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig
from rhosocial.activerecord.backend.impl.sqlite.backend import AsyncSQLiteBackend
from rhosocial.user.models.identity.models import AsyncUser
from rhosocial.user.models.identity.password import AsyncPasswordAuth
from rhosocial.user.models.identity.profile import AsyncUserInfo
from rhosocial.user.identity.session import (
    AsyncLocalSessionVerifier,
    AsyncUserAccountSource,
)
from rhosocial.user.models.identity.token import AsyncLocalToken, AsyncLocalTokenVerifier
from rhosocial.user.models.impl.postgres.schema import create_all_async

import schedule_manager.models.impl.postgres.schema as ddl
from schedule_manager.accounts import LocalAccounts
from schedule_manager.config import LoginConfig
from schedule_manager.local_login import LocalIdentity
from schedule_manager.mcp_server import ASSEMBLY, MCP_PATH
from schedule_manager.models import Schedule
from schedule_manager.models.impl.postgres import SCHEMA_EXPRESSION, TABLE_EXPRESSIONS
from schedule_manager.models.impl.postgres.migration import CreateSchema
from schedule_manager.models.impl.postgres.schema import CREATE_STATEMENTS

IDENTITY_MODELS = (AsyncUser, AsyncUserInfo, AsyncPasswordAuth, AsyncLocalToken)

SECRET = "offline-test-session-secret"
USERNAME = "alice"
PASSWORD = "correct horse battery staple"
RESOURCE = "http://127.0.0.1:8000/mcp"

LOGIN_CONFIG = LoginConfig(
    secret=SECRET,
    cookie_name="schedule_session",
    csrf_cookie_name="csrf_token",
    locale_cookie_name="RHOSOCIAL_LOCALE",
    ttl_seconds=3600,
    secure=False,
    samesite="lax",
)

#: The six languages the surface ships; each is one entry of the switcher.
SIX_LANGUAGES = ("en", "zh_CN", "ar", "fr", "ru", "es")

#: Native names the switcher must print, as escape sequences so the source
#: stays ASCII and cannot be mangled by a console that rewrites the file.
CHINESE = "\u4e2d\u6587"
ARABIC = "\u0627\u0644\u0639\u0631\u0628\u064a\u0629"


async def _seed(backend: AsyncSQLiteBackend) -> None:
    """Create the identity tables and the account the flow signs in as."""
    await create_all_async(backend, sources=IDENTITY_MODELS, skip_existing=True)
    await LocalAccounts.create(USERNAME, password=PASSWORD)


@pytest.fixture
async def identity_db():
    """An in-memory identity database, bound to the library's models."""
    backend = AsyncSQLiteBackend(database=":memory:")
    await backend.connect()
    saved = {model: model.__backend__ for model in IDENTITY_MODELS}
    for model in IDENTITY_MODELS:
        model.__backend__ = backend
    try:
        await _seed(backend)
        yield backend
    finally:
        for model, previous in saved.items():
            model.__backend__ = previous
        await backend.disconnect()


def _verifier(resource: str = RESOURCE) -> AsyncLocalTokenVerifier:
    return AsyncLocalTokenVerifier(
        AsyncUserAccountSource(status_model=AsyncUserInfo), resource=resource
    )


# ── Schema ───────────────────────────────────────────────────────────────────


class TestIdentitySchema:
    """The identity tables are the library's, created qualified, FKs included."""

    def _statements(self, backend) -> list[str]:
        return [
            factory(backend.dialect).to_sql()[0]
            for _name, factory in TABLE_EXPRESSIONS
        ]

    def test_every_table_is_created_in_the_service_schema(self, offline_backend):
        joined = " ".join(self._statements(offline_backend))
        for table in (
            "users",
            "user_infos",
            "password_auths",
            "local_tokens",
            "sm_schedules",
        ):
            assert f'"schedule"."{table}"' in joined, table

    def test_the_identity_tables_are_the_library_names(self, offline_backend):
        joined = " ".join(self._statements(offline_backend))
        assert '"sm_users"' not in joined
        assert '"sm_api_tokens"' not in joined
        assert '"sm_api_token_scopes"' not in joined

    def test_foreign_keys_are_qualified_with_the_schema(self, offline_backend):
        joined = " ".join(self._statements(offline_backend))
        assert 'REFERENCES "schedule"."users"("id") ON DELETE CASCADE' in joined
        # The schedule owner is a text key with no reference: a console subject
        # has no row here, and the local user id is text while ``users.id`` is int.
        schedules = next(
            s for s in self._statements(offline_backend) if '"sm_schedules"' in s
        )
        assert '"user_id" VARCHAR(64) NOT NULL' in schedules
        assert "REFERENCES" not in schedules

    def test_the_schema_itself_is_created_first(self, offline_backend):
        statements = [
            SCHEMA_EXPRESSION(offline_backend.dialect).to_sql()[0],
            *self._statements(offline_backend),
        ]
        assert statements[0].startswith('CREATE SCHEMA IF NOT EXISTS "schedule"')
        for statement in statements:
            assert "IF NOT EXISTS" in statement

    def test_indexes_are_qualified_and_standalone(self, offline_backend):
        from schedule_manager.models.impl.postgres import INDEX_EXPRESSIONS

        for factory in INDEX_EXPRESSIONS:
            sql = factory(offline_backend.dialect).to_sql()[0]
            assert sql.startswith("CREATE INDEX IF NOT EXISTS")
            assert '"schedule"."' in sql

    def test_a_caller_may_render_an_unqualified_variant(self, offline_backend):
        """The schema is a deployment value, not baked into the statement."""
        sql = ddl.create_local_tokens_table(
            offline_backend.dialect, schema=""
        ).to_sql()[0]
        assert 'CREATE TABLE IF NOT EXISTS "local_tokens"' in sql
        assert '"schedule"' not in sql

    def test_the_migration_applies_the_same_named_queries(self, offline_backend):
        applied = []

        class _Recorder:
            dialect = offline_backend.dialect

            def apply(self, statements) -> None:
                applied.extend(statements)

        CreateSchema().up(_Recorder())
        assert len(applied) == len(CREATE_STATEMENTS)

    def test_runtime_queries_are_qualified_by_the_connection_schema(self):
        """The same schema reaches the ORM, so reads hit the DDL's tables."""
        backend = AsyncPostgresBackend(
            connection_config=PostgresConnectionConfig(
                host="127.0.0.1",
                port=1,
                database="offline",
                username="offline",
                password="offline",
                default_schema="schedule",
            )
        )
        saved = {model: model.__backend__ for model in IDENTITY_MODELS}
        for model in IDENTITY_MODELS:
            model.__backend__ = backend
        try:
            sql = AsyncUserInfo.query().to_sql()[0]
        finally:
            for model, previous in saved.items():
                model.__backend__ = previous
        assert '"schedule"."user_infos"' in sql


# ── Sign-in page ─────────────────────────────────────────────────────────────


class _RawResponse:
    def __init__(self) -> None:
        self.status = None
        self.headers: list[tuple[str, str]] = []
        self.body = b""

    async def __call__(self, message) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.headers = [(k.decode(), v.decode()) for k, v in message["headers"]]
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")

    def text(self) -> str:
        return self.body.decode("utf-8")


def _scope(method: str, path: str, headers: tuple[tuple[str, str], ...] = ()) -> dict:
    return {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "scheme": "http",
        "headers": [
            (b"host", b"127.0.0.1:8000"),
            *[(k.encode(), v.encode()) for k, v in headers],
        ],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 1234),
        "root_path": "",
    }


async def _raw_get(app, path: str, headers: tuple[tuple[str, str], ...] = ()):
    response = _RawResponse()

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    await app(_scope("GET", path, headers), receive, response)
    return response


async def _raw_form_post(app, path: str, form: str, cookies: str) -> _RawResponse:
    response = _RawResponse()
    body = form.encode()

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    headers = (
        ("cookie", cookies),
        ("content-type", "application/x-www-form-urlencoded"),
    )
    await app(_scope("POST", path, headers), receive, response)
    return response


class TestSignInPage:
    """Static rendering: six languages, RTL, and the cookie attributes."""

    async def test_the_form_is_the_library_page(self):
        identity = LocalIdentity.from_config(LOGIN_CONFIG)
        response = await _raw_get(identity.app, "/auth/login")
        page = response.text()
        assert response.status == 200
        assert identity.surface.login_path == "/auth/login"
        assert 'name="username"' in page
        assert 'name="password"' in page
        assert "csrf_token" in page

    async def test_the_language_switcher_offers_six_languages(self):
        app = LocalIdentity.from_config(LOGIN_CONFIG).app
        page = (await _raw_get(app, "/auth/login")).text()
        for code in SIX_LANGUAGES:
            assert f'value="{code}"' in page
        assert CHINESE in page
        assert ARABIC in page

    async def test_arabic_renders_right_to_left(self):
        app = LocalIdentity.from_config(LOGIN_CONFIG).app
        response = await _raw_get(
            app, "/auth/login", headers=(("accept-language", "ar"),)
        )
        assert 'dir="rtl"' in response.text()

    async def test_an_english_page_is_left_to_right(self):
        app = LocalIdentity.from_config(LOGIN_CONFIG).app
        assert 'dir="ltr"' in (await _raw_get(app, "/auth/login")).text()

    def test_every_shipped_catalogue_loads(self):
        from rhosocial.user.identity.web import LocalLoginLocale, LocalLoginTexts

        for code in SIX_LANGUAGES:
            assert LocalLoginTexts.for_locale(code).sign_in
        assert LocalLoginTexts.for_locale("fr").sign_in == "Se connecter"
        assert LocalLoginLocale.match("zh-TW") == "zh_CN"
        assert LocalLoginLocale.direction("ar") == "rtl"

    async def test_the_csrf_cookie_is_host_only(self):
        response = await _raw_get(LocalIdentity.from_config(LOGIN_CONFIG).app, "/auth/login")
        cookies = [v for k, v in response.headers if k.lower() == "set-cookie"]
        csrf = next(v for v in cookies if v.startswith("csrf_token="))
        assert "HttpOnly" not in csrf
        assert "Domain=" not in csrf

    async def test_a_signed_in_browser_gets_a_host_only_session_cookie(
        self, identity_db
    ):
        app = LocalIdentity.from_config(LOGIN_CONFIG).app
        page = (await _raw_get(app, "/auth/login")).text()
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        response = await _raw_form_post(
            app,
            "/auth/login",
            f"username={USERNAME}&password={PASSWORD.replace(' ', '+')}"
            f"&csrf_token={token}&next=%2F",
            f"csrf_token={token}",
        )
        assert response.status == 303
        session_cookie = next(
            v
            for v in (v for k, v in response.headers if k.lower() == "set-cookie")
            if v.startswith("schedule_session=")
        )
        assert "HttpOnly" in session_cookie
        assert "SameSite=lax" in session_cookie
        assert "Domain=" not in session_cookie
        assert "Path=/" in session_cookie


# ── Sign-in flow ─────────────────────────────────────────────────────────────


class TestSignInFlow:
    """Username → password → signed cookie, and the refusals around it."""

    @staticmethod
    async def _login(app, *, username=USERNAME, password=PASSWORD):
        """Sign in with a fresh HTTP client; return ``(session_cookie, response)``."""
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            page = (await client.get("/auth/login")).text
            token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
            response = await client.post(
                "/auth/login",
                data={
                    "username": username,
                    "password": password,
                    "csrf_token": token,
                    "next": "/",
                },
                follow_redirects=False,
            )
            return client.cookies.get("schedule_session"), response

    async def test_a_valid_sign_in_sets_a_session_the_verifier_accepts(
        self, identity_db
    ):
        identity = LocalIdentity.from_config(LOGIN_CONFIG)
        cookie, _response = await self._login(identity.app)
        assert cookie
        session = await identity.session_verifier.verify(cookie)
        assert session is not None
        profile = await LocalAccounts.find_by_username(USERNAME)
        assert session.subject == str(profile.id)
        assert isinstance(identity.session_verifier, AsyncLocalSessionVerifier)

    async def test_a_wrong_password_is_refused(self, identity_db):
        identity = LocalIdentity.from_config(LOGIN_CONFIG)
        _cookie, response = await self._login(identity.app, password="wrong")
        assert response.status_code == 401
        assert "auth.invalid_credentials" in response.text

    async def test_a_disabled_account_cannot_sign_in(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        await LocalAccounts.deactivate(user.id)
        identity = LocalIdentity.from_config(LOGIN_CONFIG)
        _cookie, response = await self._login(identity.app)
        assert response.status_code == 403
        assert "auth.user_disabled" in response.text

    async def test_a_missing_csrf_token_is_refused(self, identity_db):
        identity = LocalIdentity.from_config(LOGIN_CONFIG)
        transport = httpx.ASGITransport(app=identity.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            response = await client.post(
                "/auth/login",
                data={"username": USERNAME, "password": PASSWORD, "next": "/"},
                follow_redirects=False,
            )
        assert response.status_code == 403


# ── Local tokens ────────────────────────────────────────────────────────────


class TestLocalToken:
    async def test_an_issued_token_resolves_to_a_text_owner_key(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        principal = await _verifier().verify(issued.token)
        assert principal is not None
        assert principal.subject == str(user.id)
        assert isinstance(principal.subject, str)
        assert principal.scopes == frozenset({"schedule.schedules:read"})

    async def test_the_sdk_shape_carries_the_same_owner_key(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        access = await _verifier().verify_token(issued.token)
        assert access is not None
        assert access.subject == str(user.id)
        assert access.resource == RESOURCE
        assert access.scopes == ["schedule.schedules:read"]

    async def test_only_a_digest_is_stored(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        rows = await LocalAccounts.list_tokens(user.id)
        assert rows[-1].token_hash != issued.token
        assert issued.token not in rows[-1].token_hash

    async def test_a_revoked_token_is_refused(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        await LocalAccounts.revoke_token(token_id=issued.token_id)
        assert await _verifier().verify(issued.token) is None
        assert await _verifier().verify_token(issued.token) is None

    async def test_an_expired_token_is_refused(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(
            user.id, ("schedule.schedules:read",), expires="0s"
        )
        assert await _verifier().verify(issued.token) is None

    async def test_a_disabled_account_refuses_its_tokens(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        await LocalAccounts.deactivate(user.id)
        assert await _verifier().verify(issued.token) is None

    async def test_an_unknown_token_is_refused(self, identity_db):
        assert await _verifier().verify("not-a-token") is None

    async def test_a_tampered_token_is_refused(self, identity_db):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        replacement = "A" if issued.token[-1] != "A" else "B"
        assert await _verifier().verify(issued.token[:-1] + replacement) is None


# ── MCP over ASGI, with a local token ────────────────────────────────────────


class Lifespan:
    """Keep the MCP session manager's lifespan open across ASGI requests."""

    def __init__(self) -> None:
        self._in: asyncio.Queue = asyncio.Queue()
        self._started = asyncio.Event()
        self._stopped = asyncio.Event()
        self._task = None

    async def _receive(self):
        return await self._in.get()

    async def _send(self, message) -> None:
        if message["type"] == "lifespan.startup.complete":
            self._started.set()
        elif message["type"] == "lifespan.shutdown.complete":
            self._stopped.set()

    async def start(self, app) -> None:
        self._task = asyncio.create_task(
            app({"type": "lifespan"}, self._receive, self._send)
        )
        self._in.put_nowait({"type": "lifespan.startup"})
        await self._started.wait()

    async def stop(self) -> None:
        self._in.put_nowait({"type": "lifespan.shutdown"})
        await self._stopped.wait()
        await self._task


def _tools_call(name: str, arguments: dict | None = None) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments or {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    }


def _mcp_headers(token: str, name: str) -> dict:
    return {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "mcp-protocol-version": "2026-07-28",
        "mcp-method": "tools/call",
        "mcp-name": name,
        "authorization": f"Bearer {token}",
    }


def _payload(response: httpx.Response) -> dict:
    """The JSON-RPC payload, from a JSON body or from its SSE envelope."""
    if response.headers.get("content-type", "").startswith("application/json"):
        return response.json()
    for line in response.text.splitlines():
        if line.startswith("data:"):
            payload = json.loads(line[5:].strip())
            if "result" in payload or "error" in payload:
                return payload
    raise AssertionError(f"no JSON-RPC payload in {response.text!r}")


@pytest.fixture
async def mcp_client(identity_db, monkeypatch):
    """The process's real MCP app, over ASGI, with no PostgreSQL pool."""
    import schedule_manager.mcp_server as server

    async def no_pool(*_args, **_kwargs):
        return None

    async def no_close(_pool):
        return None

    monkeypatch.setattr(server, "create_pool", no_pool)
    monkeypatch.setattr(server, "close_pool", no_close)

    app = ASSEMBLY.app()
    life = Lifespan()
    await life.start(app)
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport, base_url="http://127.0.0.1:8000", timeout=20
    )
    try:
        yield client
    finally:
        await client.aclose()
        await life.stop()


class TestAuthenticatedMcpCall:
    """One real request, from sign-in to a tool result, with a local token."""

    async def test_a_local_token_authenticates_a_tools_call(self, mcp_client):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        response = await mcp_client.post(
            MCP_PATH,
            json=_tools_call("whoami"),
            headers=_mcp_headers(issued.token, "whoami"),
        )
        assert response.status_code == 200
        report = json.loads(_payload(response)["result"]["content"][0]["text"])
        assert report["user_id"] == str(user.id)
        assert isinstance(report["user_id"], str)
        assert report["username"] == USERNAME
        assert report["scopes"] == ["schedule.schedules:read"]

    async def test_sign_in_and_the_token_name_the_same_owner_key(
        self, mcp_client
    ):
        identity = LocalIdentity.from_config(LOGIN_CONFIG)
        transport = httpx.ASGITransport(app=identity.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as browser:
            page = (await browser.get("/auth/login")).text
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
            await browser.post(
                "/auth/login",
                data={
                    "username": USERNAME,
                    "password": PASSWORD,
                    "csrf_token": csrf,
                    "next": "/",
                },
                follow_redirects=False,
            )
            session = await identity.session_verifier.verify(
                browser.cookies.get("schedule_session")
            )
        assert session is not None
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        response = await mcp_client.post(
            MCP_PATH,
            json=_tools_call("whoami"),
            headers=_mcp_headers(issued.token, "whoami"),
        )
        report = json.loads(_payload(response)["result"]["content"][0]["text"])
        assert report["user_id"] == session.subject == str(user.id)

    async def test_a_revoked_token_is_refused_by_the_transport(self, mcp_client):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        await LocalAccounts.revoke_token(token_id=issued.token_id)
        response = await mcp_client.post(
            MCP_PATH,
            json=_tools_call("whoami"),
            headers=_mcp_headers(issued.token, "whoami"),
        )
        assert response.status_code == 401

    async def test_an_expired_token_is_refused_by_the_transport(self, mcp_client):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(
            user.id, ("schedule.schedules:read",), expires="0s"
        )
        response = await mcp_client.post(
            MCP_PATH,
            json=_tools_call("whoami"),
            headers=_mcp_headers(issued.token, "whoami"),
        )
        assert response.status_code == 401

    async def test_a_disabled_accounts_token_is_refused_by_the_transport(
        self, mcp_client
    ):
        user = await LocalAccounts.find_by_username(USERNAME)
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        await LocalAccounts.deactivate(user.id)
        response = await mcp_client.post(
            MCP_PATH,
            json=_tools_call("whoami"),
            headers=_mcp_headers(issued.token, "whoami"),
        )
        assert response.status_code == 401


# ── The owner key ────────────────────────────────────────────────────────────


class TestOwnerKey:
    """One text column, one key shape, in both identity systems."""

    def test_a_local_owner_key_is_the_user_id_as_text(self, as_user):
        with as_user("1"):
            schedule = Schedule(title="standalone")
            data = schedule.prepare_save_data({"title": "standalone"}, is_new=True)
        assert data["user_id"] == "1"
        assert isinstance(data["user_id"], str)

    def test_a_console_owner_key_is_the_subject_as_text(self, as_user):
        subject = "5c1f2c3a-9a1b-4c7d-8e2f-0a1b2c3d4e5f"
        with as_user(subject):
            schedule = Schedule(title="console")
            data = schedule.prepare_save_data({"title": "console"}, is_new=True)
        assert data["user_id"] == subject
