# tests/test_permissions.py
"""Guards and route tests for the human-readable permission declaration.

Three properties are checked without a browser or a network:

* every scope the MCP gate enforces is declared once, every tool maps to a
  declared scope, and no declaration is an orphan;
* the real template and the six shipped catalogues render the declaration in
  all UN working languages, with Arabic right-to-left;
* ``/admin/permissions`` requires a signed-in browser in both identity modes,
  makes no database query of its own, and calls neither the issuer nor console.
"""

from __future__ import annotations

import json
import re
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from rhosocial.activerecord.backend.impl.sqlite.backend import AsyncSQLiteBackend
from rhosocial.agentplane.security import AsyncJwksCache
from rhosocial.user.models.identity.models import AsyncUser
from rhosocial.user.models.identity.password import AsyncPasswordAuth
from rhosocial.user.models.identity.profile import AsyncUserInfo
from rhosocial.user.models.identity.token import AsyncLocalToken
from rhosocial.user.models.impl.postgres.schema import create_all_async

from schedule_manager import mcp_server
from schedule_manager.accounts import LocalAccounts
from schedule_manager.auth import MCP_TOOL_SCOPES, SCOPES, TOOL_SCOPES, WRITE
from schedule_manager.config import (
    IDENTITY_AGENTPLANE,
    IDENTITY_LOCAL,
    IdentityConfig,
    LoginConfig,
    ServerConfig,
)
from schedule_manager.credentials import CredentialSources
from schedule_manager.local_login import LOCALE_PATH
from schedule_manager.manifest import ScheduleManifest
from schedule_manager.mcp_server import (
    LIVE_PATH,
    MANIFEST_PATH,
    MCP_PATH,
    STATE,
    _Assembly,
)
from schedule_manager.permissions import (
    DEFAULT_LOCALE,
    READ_ALLOWS,
    READ_LABEL,
    REPRESENTATIVE_STRINGS,
    SUPPORTED_LOCALES,
    WRITE_ALLOWS,
    PermissionCatalogue,
    PermissionDeclarations,
    PermissionLocale,
)
from schedule_manager.permissions_web import PERMISSIONS_PATH

ISSUER = "https://id.example.com/realms/rhosocial"
JWKS_URI = ISSUER + "/protocol/openid-connect/certs"
RESOURCE = "https://schedule.example.com/mcp"
SUB = "5c1f2c3a-9a1b-4c7d-8e2f-0a1b2c3d4e5f"
KID = "test-key"

CONSOLE = IdentityConfig(
    system=IDENTITY_AGENTPLANE,
    issuer=ISSUER,
    audience="schedule",
    resource=RESOURCE,
    login_url="https://login.example.com/auth",
    console_url="https://console.example.com",
)
LOCAL = IdentityConfig(system=IDENTITY_LOCAL, resource=RESOURCE)
SERVER = ServerConfig(
    public_url="https://schedule.example.com",
    allowed_hosts=("schedule.example.com:*", "127.0.0.1:*", "localhost:*"),
    allowed_origins=("https://schedule.example.com",),
)
LOGIN_CONFIG = LoginConfig(
    secret="offline-test-session-secret",
    cookie_name="schedule_session",
    csrf_cookie_name="csrf_token",
    locale_cookie_name="RHOSOCIAL_LOCALE",
    ttl_seconds=3600,
    secure=False,
    samesite="lax",
)
USERNAME = "alice"
PASSWORD = "correct horse battery staple"
IDENTITY_MODELS = (AsyncUser, AsyncUserInfo, AsyncPasswordAuth, AsyncLocalToken)

#: Representative translated strings, so a broken or missing catalogue fails.
TITLES = {
    "en": "Permissions",
    "zh_CN": "权限",
    "ar": "الأذونات",
    "fr": "Autorisations",
    "ru": "Разрешения",
    "es": "Permisos",
}
NOT_ENUMERATED = {
    "en": "Not enumerated by this application",
    "zh_CN": "本应用不枚举部署中的应用",
    "ar": "لا يُعدد هذا التطبيق تطبيقات النشر",
    "fr": "Non énumérée par cette application",
    "ru": "Не перечисляются этим приложением",
    "es": "No enumeradas por esta aplicación",
}
READ_LABELS = {
    "en": READ_LABEL,
    "zh_CN": "读取日程",
    "ar": "قراءة الجداول",
    "fr": "Lire les agenda",
    "ru": "Чтение расписаний",
    "es": "Leer agenda",
}


@pytest.fixture
async def sm_identity_db():
    """In-memory identity rows, enough for a real signed-in session."""
    backend = AsyncSQLiteBackend(database=":memory:")
    await backend.connect()
    saved = {model: model.__backend__ for model in IDENTITY_MODELS}
    for model in IDENTITY_MODELS:
        model.__backend__ = backend
    try:
        await create_all_async(backend, sources=IDENTITY_MODELS, skip_existing=True)
        await LocalAccounts.create(USERNAME, password=PASSWORD)
        yield backend
    finally:
        for model, previous in saved.items():
            model.__backend__ = previous
        await backend.disconnect()


@contextmanager
def _exploding_pool():
    """Any database use from the page itself fails loudly."""

    class _Pool:
        def connection(self):
            raise AssertionError("the permission page must not query the database")

    saved = STATE.pool
    STATE.pool = _Pool()
    try:
        yield
    finally:
        STATE.pool = saved


class _Keypair:
    """An RSA key and the JWKS entry that publishes it."""

    def __init__(self) -> None:
        self._private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self._private.public_key(), as_dict=True)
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
        return jwt.encode(claims, self._private, algorithm="RS256", headers={"kid": KID})


@pytest.fixture
def keypair():
    return _Keypair()


def _console_source(keypair: _Keypair):
    async def fetch(_uri: str):
        return {"keys": [keypair.jwk]}

    cache = AsyncJwksCache(JWKS_URI, fetch=fetch)
    return CredentialSources.from_identity(
        CONSOLE,
        resource=RESOURCE,
        pool=lambda: None,
        connection=lambda _pool: None,
        jwks=cache,
    )


# ── Guards: one scope table, one declaration ─────────────────────────────────


class TestDeclarationGuards:
    def test_every_scope_is_declared_exactly_once(self) -> None:
        declared = [item.scope for item in PermissionDeclarations.all()]
        assert len(declared) == len(set(declared))
        assert set(declared) == set(SCOPES)

    def test_every_tool_is_gated_by_a_declared_scope_and_no_declaration_is_an_orphan(
        self,
    ) -> None:
        declarations = PermissionDeclarations.all()
        declared = {item.scope for item in declarations}
        assert set(TOOL_SCOPES.values()) <= declared
        enforced = [tool for item in declarations for tool in item.tools]
        assert len(enforced) == len(set(enforced))
        assert set(enforced) == set(TOOL_SCOPES)
        assert set(MCP_TOOL_SCOPES) == set(TOOL_SCOPES) | {"whoami"}
        for item in declarations:
            assert item.tools, f"{item.scope} gates nothing"
            assert item.allows and item.label and item.holder and item.risk

    def test_manifest_labels_come_from_the_one_catalogue(self) -> None:
        catalogue = PermissionCatalogue()
        manifest = ScheduleManifest.permissions()
        assert {permission.name for permission in manifest} == set(SCOPES)
        for permission in manifest:
            for locale in SUPPORTED_LOCALES:
                assert (
                    permission.label[locale] == catalogue.permission_labels(locale)[permission.name]
                )
                assert permission.label[locale]

    def test_all_six_catalogues_load_and_translate(self) -> None:
        catalogue = PermissionCatalogue()
        for locale in SUPPORTED_LOCALES:
            translate = catalogue.translations(locale).gettext
            for msgid in (*REPRESENTATIVE_STRINGS, READ_ALLOWS, WRITE_ALLOWS):
                rendered = translate(msgid)
                assert rendered and "?" not in rendered, (locale, msgid)
                if locale != DEFAULT_LOCALE:
                    assert rendered != msgid, (locale, msgid)
            assert translate(READ_LABEL) == READ_LABELS[locale]

    def test_locale_normalisation_and_direction(self) -> None:
        locale = PermissionLocale(cookie_name="RHOSOCIAL_LOCALE")
        assert locale.match("zh-TW") == "zh_CN"
        assert locale.match("zh-HK") == "zh_CN"
        assert locale.match("pt-BR") == "es"
        assert locale.match("uk-UA") == "ru"
        assert locale.match("de-DE") is None
        assert locale.resolve("de-DE", "pt-BR, zh-TW;q=0.5") == "es"
        assert locale.resolve(None, "zh-TW") == "zh_CN"
        assert locale.resolve("de-DE", None) == "en"
        assert PermissionLocale.direction("ar") == "rtl"
        assert PermissionLocale.direction("ar-SA") == "rtl"
        assert PermissionLocale.direction("en") == "ltr"

    def test_locale_path_matches_the_login_surface(self) -> None:
        assert LOCALE_PATH == "/locale"
        assert PERMISSIONS_PATH == "/admin/permissions"


# ── Static rendering: real template, real shell, six languages ───────────────


class TestStaticRendering:
    @pytest.mark.parametrize("locale", SUPPORTED_LOCALES)
    def test_the_page_renders_from_the_scope_table_in_every_language(self, locale: str) -> None:
        surface = _Assembly(CONSOLE, SERVER).permissions_surface
        page = surface.render(locale)
        assert f'lang="{locale.replace("_", "-")}"' in page
        assert f'dir="{"rtl" if locale == "ar" else "ltr"}"' in page
        assert TITLES[locale] in page
        assert NOT_ENUMERATED[locale] in page
        assert READ_LABELS[locale] in page
        for scope in SCOPES:
            assert scope in page
        for tool in TOOL_SCOPES:
            assert tool in page
        for code in SUPPORTED_LOCALES:
            assert f'value="{code}"' in page
        assert 'name="next" value="/admin/permissions"' in page
        # No credential-shaped value and no form that could submit one.
        assert "Bearer" not in page
        assert "<form" in page  # the top-bar language switcher only
        assert page.count("<form") == 1
        assert 'method="get"' in page

    def test_arabic_page_declares_right_to_left(self) -> None:
        page = _Assembly(CONSOLE, SERVER).permissions_surface.render("ar")
        assert 'dir="rtl"' in page
        assert TITLES["ar"] in page


# ── Route behaviour: local mode ───────────────────────────────────────────────


class TestLocalPermissionsRoute:
    def _app(self):
        return _Assembly(LOCAL, SERVER).app()

    async def test_an_unsigned_in_browser_is_sent_to_sign_in(self) -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self._app()),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            response = await client.get(PERMISSIONS_PATH)
        assert response.status_code == 303
        assert "/auth/login?next=%2Fadmin%2Fpermissions" in response.headers["location"]

    async def test_a_signed_in_browser_gets_the_page_without_a_pool(self, sm_identity_db) -> None:
        app = self._app()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            login = (await client.get("/auth/login")).text
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', login).group(1)
            await client.post(
                "/auth/login",
                data={
                    "username": USERNAME,
                    "password": PASSWORD,
                    "csrf_token": csrf,
                    "next": PERMISSIONS_PATH,
                },
            )
            with _exploding_pool():
                response = await client.get(PERMISSIONS_PATH)
        assert response.status_code == 200
        assert "权限" not in response.text  # defaults to English
        assert TITLES["en"] in response.text
        assert NOT_ENUMERATED["en"] in response.text
        for scope in SCOPES:
            assert scope in response.text
        assert "https://schedule.example.com/auth/login" in response.text
        assert LOGIN_CONFIG.cookie_name not in response.text

    async def test_a_disabled_account_is_refused(self, sm_identity_db) -> None:
        app = self._app()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            login = (await client.get("/auth/login")).text
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', login).group(1)
            await client.post(
                "/auth/login",
                data={
                    "username": USERNAME,
                    "password": PASSWORD,
                    "csrf_token": csrf,
                    "next": PERMISSIONS_PATH,
                },
            )
            user = await LocalAccounts.find_by_username(USERNAME)
            await LocalAccounts.deactivate(user.id)
            response = await client.get(PERMISSIONS_PATH)
        assert response.status_code == 303
        assert "/auth/login" in response.headers["location"]

    @pytest.mark.parametrize(
        "cookie, accept_language, expected_title, direction",
        [
            ("zh_CN", None, "权限", "ltr"),
            ("ar", None, "الأذونات", "rtl"),
            (None, "fr", "Autorisations", "ltr"),
            (None, "ar", "الأذونات", "rtl"),
        ],
    )
    async def test_language_negotiation_and_rtl(
        self, sm_identity_db, cookie, accept_language, expected_title, direction
    ) -> None:
        app = self._app()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            login = (await client.get("/auth/login")).text
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', login).group(1)
            await client.post(
                "/auth/login",
                data={
                    "username": USERNAME,
                    "password": PASSWORD,
                    "csrf_token": csrf,
                    "next": PERMISSIONS_PATH,
                },
            )
            if cookie:
                client.cookies.set(LOGIN_CONFIG.locale_cookie_name, cookie)
            headers = {"accept-language": accept_language} if accept_language else {}
            response = await client.get(PERMISSIONS_PATH, headers=headers)
        assert response.status_code == 200
        assert expected_title in response.text
        assert f'dir="{direction}"' in response.text

    async def test_the_language_switcher_returns_to_the_page(self) -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self._app()),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            response = await client.get(
                LOCALE_PATH, params={"tag": "zh-TW", "next": PERMISSIONS_PATH}
            )
        assert response.status_code == 303
        assert response.headers["location"] == PERMISSIONS_PATH
        assert "RHOSOCIAL_LOCALE=zh_CN" in response.headers["set-cookie"]

    async def test_existing_endpoints_still_work(self) -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self._app()),
            base_url="http://127.0.0.1:8000",
        ) as client:
            with _exploding_pool():
                live = await client.get(LIVE_PATH)
            manifest = await client.get(MANIFEST_PATH)
            mcp = await client.post(MCP_PATH, json={"method": "tools/call"})
        assert live.status_code == 200
        assert manifest.status_code == 200
        assert {p["name"] for p in manifest.json()["permissions"]} == set(SCOPES)
        assert len(manifest.json()["permissions"][0]["label"]) == len(SUPPORTED_LOCALES)
        assert mcp.status_code == 401


# ── Route behaviour: console mode ────────────────────────────────────────────


class TestConsolePermissionsRoute:
    def _app(self, keypair: _Keypair):
        assembly = _Assembly(CONSOLE, SERVER, source=_console_source(keypair))
        return assembly.app()

    async def test_an_unsigned_in_browser_gets_401(self, keypair: _Keypair) -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self._app(keypair)),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
        ) as client:
            with _exploding_pool():
                response = await client.get(PERMISSIONS_PATH)
        assert response.status_code == 401
        assert "Sign in to view the permission declaration." in response.text

    async def test_a_valid_access_cookie_gets_the_page(self, keypair: _Keypair) -> None:
        token = keypair.token()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self._app(keypair)),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
            cookies={CONSOLE.access_cookie: token},
        ) as client:
            with _exploding_pool():
                response = await client.get(PERMISSIONS_PATH)
        assert response.status_code == 200
        assert ISSUER in response.text
        assert "https://login.example.com/auth" in response.text
        assert "https://console.example.com" in response.text
        assert NOT_ENUMERATED["en"] in response.text
        for scope in SCOPES:
            assert scope in response.text
        for tool in TOOL_SCOPES:
            assert tool in response.text
        assert token not in response.text
        assert "Bearer" not in response.text

    @pytest.mark.parametrize("override", [{"aud": "calendar"}, {"iss": "https://evil"}])
    async def test_an_untrusted_token_cookie_is_401(
        self, keypair: _Keypair, override: dict
    ) -> None:
        token = keypair.token(**override)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self._app(keypair)),
            base_url="http://127.0.0.1:8000",
            follow_redirects=False,
            cookies={CONSOLE.access_cookie: token},
        ) as client:
            response = await client.get(PERMISSIONS_PATH)
        assert response.status_code == 401

    async def test_console_mode_constructs_no_local_identity(
        self, keypair: _Keypair, monkeypatch
    ) -> None:
        def refuse(*_args, **_kwargs):
            raise AssertionError("console mode must not construct a local identity")

        monkeypatch.setattr(mcp_server.LocalIdentity, "from_config", staticmethod(refuse))
        monkeypatch.setattr(mcp_server, "get_login_config", refuse)
        app = self._app(keypair)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8000",
        ) as client:
            assert (await client.get(PERMISSIONS_PATH)).status_code == 401
            assert (await client.get(MANIFEST_PATH)).status_code == 200
            assert (await client.get(LIVE_PATH)).status_code == 200

    async def test_the_scope_gate_and_manifest_still_work(self, keypair: _Keypair) -> None:
        source = _console_source(keypair)
        assembly = _Assembly(CONSOLE, SERVER, source=source)
        # The browser cookie and the MCP bearer token share the same verifier.
        assert assembly.permissions_surface._browser._verifier is assembly.verifier
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=assembly.app()),
            base_url="http://127.0.0.1:8000",
        ) as client:
            assert (await client.get(PERMISSIONS_PATH)).status_code == 401
            refused = await client.post(
                MCP_PATH,
                json={"method": "tools/call", "params": {"name": "create_schedule"}},
                headers={
                    "authorization": f"Bearer {keypair.token(scope='schedule.schedules:read')}"
                },
            )
        assert refused.status_code == 403
        assert json.loads(refused.text)["error"] == "insufficient_scope"
        assert WRITE in refused.headers["www-authenticate"]
