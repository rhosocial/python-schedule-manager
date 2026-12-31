# src/schedule_manager/local_login.py
"""The standalone sign-in surface, mounted on this service's own origin.

A standalone deployment has no authorization server, so the browser signs in
with a username and password that live in ``rhosocial.user`` (``user_infos`` /
``password_auths``).  The page itself is the library's
``rhosocial.user.identity.web.LocalLoginSurface``: the same form, the same
refusal codes, the same signed host-only cookie and the same six-language
catalogue that every other RhoSocial surface serves.  This module supplies only
the deployment's own values — cookie name and flags, the CSRF cookie, the
session secret, the host's base shell — and the mount.

The MCP server is a Starlette ASGI application, so the FastAPI router the
surface publishes is wrapped in a minimal FastAPI app and dispatched by
:class:`SurfaceGateway`: sign-in paths go to the surface, everything else goes
to the MCP assembly unchanged.  Nothing about the MCP transport is re-plumbed,
and a console deployment never constructs this object at all.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rhosocial.user.identity.web import LocalLoginSurface, LocalPasswordCheck

from .config import LoginConfig

#: The directory holding this host's ``base.html`` (the shell the library's
#: login page extends) and the language switcher.
TEMPLATES_DIRECTORY = Path(__file__).resolve().parent / "templates"

#: The host template the login page extends.
BASE_TEMPLATE = "base.html"

#: Where the shared design system's stylesheets are served from.  The library
#: mount is skipped when the host already serves the same path.
STATIC_PATH = "/static/webui"

#: Where the language switcher posts its choice.
LOCALE_PATH = "/locale"


class LocalIdentity:
    """Everything a standalone deployment needs to sign a human in.

    One object owns the surface, the FastAPI app it lives in and the verifier
    that reads the cookie it issues, so the sign-in route and any later page
    that guards itself with the same cookie cannot drift apart (same secret,
    same account source, same epoch rule).
    """

    __slots__ = ("_app", "_config", "_surface")

    def __init__(
        self,
        config: LoginConfig,
        *,
        surface: LocalLoginSurface,
    ) -> None:
        self._config = config
        self._surface = surface
        self._app: Any = None

    @classmethod
    def from_config(cls, config: LoginConfig) -> LocalIdentity:
        """Build the surface from this deployment's values.

        ``usernames`` is the library's default seam (``user_infos.username`` →
        ``users``), ``passwords`` checks ``password_auths`` with the same
        constant-time cost for an unknown name, and ``accounts`` re-reads
        ``user_infos.status`` before a cookie is signed.  None of them is
        reimplemented here.
        """
        surface = LocalLoginSurface(
            passwords=LocalPasswordCheck(),
            accounts=cls.accounts_for_login(),
            secret=config.secret,
            cookie=config.cookie(),
            csrf=config.csrf(),
            templates=str(TEMPLATES_DIRECTORY),
            base_template=BASE_TEMPLATE,
            locale=config.locale(),
        )
        return cls(config, surface=surface)

    @staticmethod
    def accounts_for_login() -> Any:
        """The account-state source the surface re-reads before signing a cookie.

        ``user_infos.status`` is what a disabled account carries, and the
        account source refuses any status but ``active`` — the same rule the
        token verifier applies on the MCP path.
        """
        from rhosocial.user.models.identity.profile import AsyncUserInfo
        from rhosocial.user.identity.session import AsyncUserAccountSource

        return AsyncUserAccountSource(status_model=AsyncUserInfo)

    @property
    def config(self) -> LoginConfig:
        """The deployment values this surface shares with host pages."""
        return self._config

    @property
    def surface(self) -> LocalLoginSurface:
        """The library router and its cookie verifier."""
        return self._surface

    @property
    def session_verifier(self) -> Any:
        """The verifier a guarded page uses; the same one issuing the cookie."""
        return self._surface.verifier

    @property
    def app(self) -> Any:
        """The FastAPI app holding the sign-in routes, assets and switcher."""
        if self._app is None:
            self._app = self._build_app()
        return self._app

    def gateway(self, inner: Any) -> SurfaceGateway:
        """Dispatch sign-in paths here and every other request to ``inner``."""
        return SurfaceGateway(inner, self.app, self.owned_paths())

    def owned_paths(self) -> tuple[str, ...]:
        """The request paths this surface answers instead of the MCP assembly."""
        return ("/", self._surface.login_path, self._surface.logout_path, LOCALE_PATH)

    # -- the host's app ---------------------------------------------------

    def _build_app(self) -> Any:
        from fastapi import FastAPI, Query, Request
        from fastapi.responses import RedirectResponse

        app = FastAPI(
            title="schedule-manager sign-in",
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )
        self._surface.mount_assets(app, STATIC_PATH)
        app.include_router(self._surface.router)

        locale = self._config.locale()

        async def switch_locale(
            request: Request,
            tag: str = Query(""),
            next_path: str = Query("/", alias="next"),
        ):
            """Remember the reader's language, then return to the page they came from."""
            response = RedirectResponse(
                LocalIdentity.local_path(next_path, self._surface.login_path), 303
            )
            matched = locale.match(tag)
            if matched is not None:
                response.set_cookie(
                    locale.cookie_name,
                    matched,
                    path="/",
                    secure=self._config.secure,
                    samesite=self._config.samesite,
                )
            return response

        async def root(_request: Request):
            """A bare origin is a human opening a browser: offer the sign-in page."""
            return RedirectResponse(self._surface.login_path, 303)

        # ``from __future__ import annotations`` makes the runtime annotation a
        # string, so FastAPI would otherwise treat ``request`` as a query field.
        switch_locale.__annotations__ = {
            "request": Request,
            "tag": str,
            "next_path": str,
        }
        app.add_api_route(LOCALE_PATH, switch_locale, methods=["GET"])
        app.add_api_route("/", root, methods=["GET"])
        return app

    @staticmethod
    def local_path(value: str, fallback: str) -> str:
        """A same-origin path, or ``fallback`` when the value could leave it."""
        candidate = (value or "").strip()
        if candidate.startswith("/") and not candidate.startswith("//"):
            return candidate
        return fallback


class SurfaceGateway:
    """Send the sign-in surface's paths to it and everything else to ``inner``.

    An ASGI dispatcher rather than a Starlette ``Mount``: the inner application
    is the MCP assembly, which owns its own well-known paths and probes, and a
    prefix mount would have to re-state which of them it answers.
    """

    __slots__ = ("_inner", "_paths", "_static", "_surface")

    def __init__(self, inner: Any, surface_app: Any, paths: tuple[str, ...]) -> None:
        self._inner = inner
        self._surface = surface_app
        self._paths = frozenset(paths)
        self._static = STATIC_PATH

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._inner(scope, receive, send)
            return
        path = scope.get("path", "")
        if path in self._paths or path == self._static or path.startswith(
            f"{self._static}/"
        ):
            await self._surface(scope, receive, send)
            return
        await self._inner(scope, receive, send)


__all__ = [
    "BASE_TEMPLATE",
    "LOCALE_PATH",
    "STATIC_PATH",
    "TEMPLATES_DIRECTORY",
    "LocalIdentity",
    "SurfaceGateway",
]
