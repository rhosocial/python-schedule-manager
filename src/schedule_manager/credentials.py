# src/schedule_manager/credentials.py
"""Credential sources, one per identity system.

The identity system is selected once at deployment (``SCHEDULE_IDENTITY_SYSTEM``)
and never per request.  This module turns that choice into the single credential
check the MCP server and the CLI share:

* ``local`` -- opaque access tokens of the bundled identity application,
  verified against its tables (read-only, in the identity database);
* ``agentplane`` -- Keycloak-issued JWTs, verified locally against the issuer's
  JWKS by ``rhosocial.mcpserver``.

Nothing here trusts a client-supplied identity: a token either resolves to a
:class:`~rhosocial.mcpserver.Principal` or it does not.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.auth.provider import AccessToken
from rhosocial.mcpserver import SELF_ISSUED, Principal

__all__ = ["AgentplaneTokenSource", "LocalAccessTokenSource", "SdkTokenVerifier"]


@asynccontextmanager
async def _null_scope():
    """Stand-in when no pool was injected: verification cannot reach a database."""
    yield None


class LocalAccessTokenSource:
    """Resolve ``Authorization: Bearer <token>`` against the identity database.

    The identity application's tables are read through their own public
    helpers -- the same credential check the user app performs -- so this
    service never grows a second implementation that could forget revocation
    or a disabled account.

    **The two failure shapes are kept apart.**  An unrecognised token returns
    ``None``; a recognised one that is revoked, expired or belongs to a
    disabled account is also ``None`` here, because the identity helper refuses
    all of them uniformly.  The transport turns that into a plain 401.
    """

    __slots__ = ("_connection", "_pool")

    def __init__(
        self,
        *,
        pool: Callable[[], Any] | None = None,
        connection: Callable[[Any], Any] | None = None,
    ) -> None:
        # Injected rather than imported: ``mcp_server`` imports this module, so
        # importing it back would be a cycle.
        self._pool = pool or (lambda: None)
        self._connection = connection or (lambda _pool: _null_scope())

    async def verify(self, token: str) -> Principal | None:
        # Imported here, not at module scope: an ``agentplane`` deployment does
        # not install the bundled identity application, and importing it
        # eagerly would make this module unimportable there.  Only the ``local``
        # identity system reaches this method.
        from rhosocial.user.app.local.auth import (
            authenticate_access_token_async,
            split_scopes,
        )

        raw = (token or "").strip()
        if not raw:
            return None
        pool = self._pool()
        if pool is None:
            return None
        async with self._connection(pool):
            authenticated = await authenticate_access_token_async(raw)
        if authenticated is None:
            return None
        expires = authenticated.token.expires_at
        return Principal(
            central_user_id=str(authenticated.user.id),
            # Not an OAuth client: there is no client, only a caller who was
            # issued a token.  `SELF_ISSUED` says that honestly.
            client_id=SELF_ISSUED,
            scopes=frozenset(split_scopes(authenticated.token.scopes)),
            expires_at=int(expires.timestamp()) if expires else None,
            token_id=str(authenticated.token.id),
        )

    def metadata(self) -> dict[str, Any] | None:
        """Nothing to discover: the identity application is not an OAuth AS."""
        return None


class AgentplaneTokenSource:
    """Verify Keycloak-issued JWTs locally against the issuer's JWKS.

    ``rhosocial.mcpserver`` owns the verification: signature, issuer,
    audience and expiry are checked against cached keys, so no request reaches
    the authorization server.  The returned principal's subject is the token's
    ``sub`` -- the identity this deployment uses for every owned row.
    """

    __slots__ = ("_verifier",)

    def __init__(
        self,
        verifier=None,
        *,
        issuer: str = "",
        resource: str = "",
        jwks_uri: str = "",
        audience=(),
    ) -> None:
        if verifier is None:
            if not issuer:
                raise ValueError(
                    "the agentplane identity system needs an issuer "
                    "(SCHEDULE_OAUTH_ISSUER)"
                )
            from rhosocial.mcpserver import JwksCache, JwtTokenVerifier, OAuthConfig

            oauth = OAuthConfig(issuer=issuer, jwks_uri=jwks_uri or None)
            verifier = JwtTokenVerifier(
                JwksCache(oauth.jwks_uri),
                issuer=oauth.issuer,
                resource=resource,
                audience=tuple(audience) or None,
            )
        self._verifier = verifier

    async def verify(self, token: str):
        try:
            return await self._verifier.verify(token)
        except Exception:  # noqa: BLE001 - a failed lookup is not a 500
            return None

    def metadata(self) -> dict[str, Any] | None:
        """Nothing to discover here; the issuer publishes its own metadata."""
        return None


def selected_source(identity_pool=None, *, pool_provider=None):
    """The credential source of the deployment's identity system.

    Chosen once from configuration, never from the request.
    """
    from .config import get_identity_system

    if get_identity_system() == "agentplane":
        from .config import (
            get_oauth_audience,
            get_oauth_issuer,
            get_oauth_jwks_uri,
            get_server_config,
        )

        return AgentplaneTokenSource(
            issuer=get_oauth_issuer(),
            resource=get_server_config().public_url,
            jwks_uri=get_oauth_jwks_uri(),
            audience=get_oauth_audience(),
        )
    from .db import identity_connection

    # The caller may hold the pool already (the CLI) or only know where it
    # will live (the server's lifespan creates it after this factory runs).
    getter = pool_provider or (lambda: identity_pool)
    return LocalAccessTokenSource(pool=getter, connection=identity_connection)


class SdkTokenVerifier:
    """Present a credential source to the MCP SDK.

    The SDK's ``token_verifier`` slot is typed to a class returning its own
    ``AccessToken``.  This adapts rather than reimplements: the credential check
    stays in the source, so the CLI, the HTTP path and the ownership layer all
    go through one implementation.
    """

    __slots__ = ("_source",)

    def __init__(self, source: LocalAccessTokenSource | AgentplaneTokenSource) -> None:
        # Required, not defaulted: a caller that forgets the source would
        # otherwise verify against the local identity system even in an
        # ``agentplane`` deployment, silently accepting the wrong credentials.
        self._source = source

    async def verify_token(self, token: str) -> AccessToken | None:
        """``None`` for "not a credential", which is what the SDK's 401 needs."""
        from schedule_manager.auth import take_resolved

        # The scope gate resolved this token moments ago in the same request;
        # reuse that answer instead of a second round trip.
        memo = take_resolved(token)
        principal = memo if memo is not None else await self._source.verify(token)
        if principal is None:
            return None
        return AccessToken(
            token=token,
            client_id=principal.client_id,
            scopes=sorted(principal.scopes),
            expires_at=principal.expires_at,
            subject=principal.central_user_id,
        )
