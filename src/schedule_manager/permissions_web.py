# src/schedule_manager/permissions_web.py
"""The browser surface hosting ``/admin/permissions``.

A read-only page, mounted on this service's own origin in both identity modes:

* ``local`` — the signed host-only cookie issued by ``LocalLoginSurface``,
  checked by that surface's own ``session_verifier`` (same secret, same account
  state and epoch rule);
* ``agentplane`` — the shared access-token cookie, checked locally by this
  process's existing JWKS verifier (the same object the MCP gate uses), with no
  round trip to the issuer and no local account table.

The composition root (:class:`schedule_manager.mcp_server._Assembly`) is the
only place that chooses which browser identity is installed.  The page itself
knows only "verify the cookie, then render from the scope table"; it performs no
query of its own, stores nothing, and displays no credential.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from rhosocial.agentplane.security.scopes import NO_SCOPE

from .auth import APP_ID, MCP_TOOL_SCOPES
from .permissions import (
    PermissionCatalogue,
    PermissionDeclarations,
    PermissionLocale,
    ScopeDeclaration,
)

PERMISSIONS_PATH = "/admin/permissions"
LOCALE_PATH = "/locale"
STATIC_PATH = "/static/webui"
TEMPLATES_DIRECTORY = Path(__file__).resolve().parent / "templates"

PURPOSE = "Manage your own schedules over MCP, scoped to the authenticated user."
ENFORCEMENT_NOTE = (
    "MCP tools are gated per scope by the agentplane assembly. CLI commands "
    "authenticate the caller but are authorized by local access and do not check "
    "scopes; the user and token management commands are also authorized by local "
    "access."
)
SIGN_IN_REQUIRED = "Sign in to view the permission declaration."


@dataclass(frozen=True)
class ApplicationInfo:
    """Who this application is, for the person reading the declaration."""

    id: str
    purpose: str
    base: str


@dataclass(frozen=True)
class RelatedApp:
    """One application projected from a deployment registry, when one exists."""

    name: str
    purpose: str


@dataclass(frozen=True)
class PermissionPage:
    """Typed view data for ``permissions.html`` — no hand-assembled dictionaries."""

    application: ApplicationInfo
    rows: tuple[ScopeDeclaration, ...]
    unscoped_tools: tuple[str, ...]
    enforcement_note: str
    related: tuple[tuple[str, str], ...]
    other_apps: tuple[RelatedApp, ...]
    registry_available: bool
    gettext: Callable[[str], str]


class PermissionPresenter:
    """Builds the page's typed view data from the scope table and config.

    All deployment values are injected: the presenter never reads the
    environment, never enumerates other applications, and never touches a
    database.  ``related`` is supplied by the composition root from the
    deployment's own identity block.
    """

    __slots__ = (
        "_catalogue",
        "_cookie_secure",
        "_locale",
        "_locale_cookie",
        "_public_url",
        "_related",
    )

    def __init__(
        self,
        *,
        public_url: str,
        related: tuple[tuple[str, str], ...],
        locale_cookie: str,
        cookie_secure: bool,
        catalogue: PermissionCatalogue | None = None,
    ) -> None:
        self._public_url = public_url.rstrip("/")
        self._related = related
        self._locale_cookie = locale_cookie
        self._cookie_secure = cookie_secure
        self._catalogue = catalogue or PermissionCatalogue()
        self._locale = PermissionLocale(cookie_name=locale_cookie)

    @property
    def locale_cookie(self) -> str:
        """The cookie that remembers the reader's language."""
        return self._locale_cookie

    @property
    def cookie_secure(self) -> bool:
        """Whether the language cookie carries the ``Secure`` attribute."""
        return self._cookie_secure

    def locale_for(self, cookie: str | None, accept_language: str | None) -> str:
        """Preference cookie > ``Accept-Language`` > English."""
        return self._locale.resolve(cookie, accept_language)

    def gettext_for(self, locale: str) -> Callable[[str], str]:
        """The translator for *locale*, from the six shipped catalogues."""
        return self._catalogue.translations(locale).gettext

    def page_for(self, locale: str) -> PermissionPage:
        """Assemble the complete view data, from the one scope vocabulary."""
        return PermissionPage(
            application=ApplicationInfo(
                id=APP_ID,
                purpose=PURPOSE,
                base=self._public_url,
            ),
            rows=PermissionDeclarations.all(),
            unscoped_tools=tuple(
                tool for tool, scope in MCP_TOOL_SCOPES.items() if scope == NO_SCOPE
            ),
            enforcement_note=ENFORCEMENT_NOTE,
            related=self._related,
            other_apps=(),
            registry_available=False,
            gettext=self.gettext_for(locale),
        )


class LocalBrowserIdentity:
    """Signed session cookie from ``LocalLoginSurface``, via its own verifier."""

    __slots__ = ("_login_path", "_verifier", "cookie_name")

    def __init__(self, verifier: Any, *, cookie_name: str, login_path: str) -> None:
        self._verifier = verifier
        self.cookie_name = cookie_name
        self._login_path = login_path

    async def verify(self, value: str) -> Any | None:
        """Check the cookie against the same account source as sign-in."""
        return await self._verifier.verify(value)

    def refused_response(self, gettext: Callable[[str], str], next_path: str) -> Any:
        """Send an unsigned-in browser to the local sign-in form."""
        from fastapi.responses import RedirectResponse

        target = f"{self._login_path}?{urlencode({'next': next_path})}"
        return RedirectResponse(target, status_code=303)


class ConsoleBrowserIdentity:
    """Shared access-token cookie, verified locally with the app's JWKS cache."""

    __slots__ = ("_verifier", "cookie_name")

    def __init__(self, verifier: Any, *, cookie_name: str) -> None:
        self._verifier = verifier
        self.cookie_name = cookie_name

    async def verify(self, value: str) -> Any | None:
        """Verify the token with the same verifier the MCP gate uses."""
        return await self._verifier.verify_token(value)

    def refused_response(self, gettext: Callable[[str], str], next_path: str) -> Any:
        """No local sign-in page exists in this mode: answer 401."""
        from fastapi.responses import HTMLResponse

        message = escape(gettext(SIGN_IN_REQUIRED))
        body = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            "<title>401</title></head><body>"
            f"<h1>401</h1><p>{message}</p></body></html>"
        )
        return HTMLResponse(body, status_code=401)


class PermissionsSurface:
    """The FastAPI app and ASGI dispatcher for the permission declaration."""

    __slots__ = ("_app", "_browser", "_environment", "_presenter")

    def __init__(
        self, presenter: PermissionPresenter, browser: LocalBrowserIdentity | ConsoleBrowserIdentity
    ) -> None:
        self._presenter = presenter
        self._browser = browser
        self._app: Any = None
        self._environment: Any = None

    @property
    def app(self) -> Any:
        """The FastAPI app, built on first use so the package stays importable
        without the ``[web]`` extra."""
        if self._app is None:
            self._app = self._build_app()
        return self._app

    def gateway(self, inner: Any) -> PermissionsGateway:
        """Dispatch declaration paths here, everything else to ``inner``."""
        return PermissionsGateway(inner, self.app, self.owned_paths())

    def owned_paths(self) -> tuple[str, ...]:
        """The request paths this surface answers instead of the MCP assembly."""
        return (PERMISSIONS_PATH, f"{PERMISSIONS_PATH}/", LOCALE_PATH)

    def render(self, locale: str) -> str:
        """Render the real template with the real base shell (static, no I/O)."""
        page = self._presenter.page_for(locale)
        return (
            self._get_environment()
            .get_template("permissions.html")
            .render(
                page=page,
                gettext=page.gettext,
                title=page.gettext("Permissions"),
                locale=locale,
                direction=PermissionLocale.direction(locale),
                login_action=PERMISSIONS_PATH,
            )
        )

    def _get_environment(self) -> Any:
        if self._environment is None:
            from jinja2 import Environment, FileSystemLoader, select_autoescape

            self._environment = Environment(
                loader=FileSystemLoader(str(TEMPLATES_DIRECTORY)),
                autoescape=select_autoescape(["html"]),
            )
        return self._environment

    def _build_app(self) -> Any:
        from fastapi import FastAPI, Query, Request
        from fastapi.responses import HTMLResponse, RedirectResponse
        from fastapi.staticfiles import StaticFiles

        self._get_environment()
        app = FastAPI(
            title="schedule-manager permissions",
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )
        try:
            from rhosocial.webui import WebUIAssets
        except ImportError:
            pass
        else:
            if not any(getattr(r, "path", "") == STATIC_PATH for r in app.routes):
                app.mount(
                    STATIC_PATH,
                    StaticFiles(directory=str(WebUIAssets.static_directory())),
                    name="webui",
                )

        async def permissions_page(request: Request) -> Any:
            locale = self._presenter.locale_for(
                request.cookies.get(self._presenter.locale_cookie),
                request.headers.get("accept-language"),
            )
            gettext = self._presenter.gettext_for(locale)
            principal = await self._browser.verify(
                request.cookies.get(self._browser.cookie_name, "")
            )
            if principal is None:
                return self._browser.refused_response(gettext, PERMISSIONS_PATH)
            return HTMLResponse(self.render(locale))

        async def switch_locale(
            request: Request,
            tag: str = Query(""),
            next_path: str = Query(PERMISSIONS_PATH, alias="next"),
        ) -> Any:
            candidate = (next_path or "").strip()
            target = (
                candidate
                if candidate.startswith("/") and not candidate.startswith("//")
                else PERMISSIONS_PATH
            )
            response = RedirectResponse(target, status_code=303)
            matched = PermissionLocale.match(tag)
            if matched is not None:
                response.set_cookie(
                    self._presenter.locale_cookie,
                    matched,
                    path="/",
                    secure=self._presenter.cookie_secure,
                    samesite="lax",
                )
            return response

        permissions_page.__annotations__ = {"request": Request}
        switch_locale.__annotations__ = {"request": Request, "tag": str, "next_path": str}
        app.add_api_route(PERMISSIONS_PATH, permissions_page, methods=["GET"])
        app.add_api_route(f"{PERMISSIONS_PATH}/", permissions_page, methods=["GET"])
        app.add_api_route(LOCALE_PATH, switch_locale, methods=["GET"])
        return app


class PermissionsGateway:
    """Send declaration paths to the permission app and everything else inward."""

    __slots__ = ("_inner", "_paths", "_surface")

    def __init__(self, inner: Any, surface_app: Any, paths: tuple[str, ...]) -> None:
        self._inner = inner
        self._surface = surface_app
        self._paths = frozenset(paths)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._inner(scope, receive, send)
            return
        path = scope.get("path", "")
        if path in self._paths or path == STATIC_PATH or path.startswith(f"{STATIC_PATH}/"):
            await self._surface(scope, receive, send)
            return
        await self._inner(scope, receive, send)


__all__ = [
    "ENFORCEMENT_NOTE",
    "LOCALE_PATH",
    "PERMISSIONS_PATH",
    "PURPOSE",
    "SIGN_IN_REQUIRED",
    "STATIC_PATH",
    "TEMPLATES_DIRECTORY",
    "ApplicationInfo",
    "ConsoleBrowserIdentity",
    "LocalBrowserIdentity",
    "PermissionPage",
    "PermissionPresenter",
    "PermissionsGateway",
    "PermissionsSurface",
    "RelatedApp",
]
