# src/schedule_manager/credentials.py
"""Where this service's credentials come from, one object per identity system.

Two sources, and the deployment selects exactly one:

* **standalone (``local``)** — :class:`PooledSource` around the library's
  ``rhosocial.user.models.identity.token.AsyncLocalTokenVerifier``.  A bearer token is
  opaque; it resolves only if its SHA-256 digest is a row in ``local_tokens``
  and the owning account is still active.  The token check is the library's,
  this service does not reimplement it.
* **console (``agentplane``)** — agentplane's
  ``rhosocial.agentplane.security.JwtTokenVerifier``.  The shared authorization
  server signs a short-lived JWT; signature, issuer, audience and expiry are
  checked locally against a cached JWKS, with no round trip on the request
  path.

Both objects speak the MCP SDK's ``TokenVerifier`` dialect (``verify_token``
→ an access-token shaped object) *and* agentplane's ``CredentialSource``
dialect (``verify`` → a principal plus ``metadata()``), so the SDK, the per-tool
scope gate and the CLI are all wired from one instance.  Nothing above this
module asks which mode it is in.

:class:`PooledSource` exists for one reason: the SDK and the scope gate resolve
the credential from their own authentication layer, which runs *outside* the
per-request connection scope, so a database-backed verifier needs a scope
opened around its query.  It also consults agentplane's request-scope memo first,
so the two resolution sites cost one verification rather than two.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from rhosocial.agentplane.security.verifier import resolve_for_sdk, take_verified

from schedule_manager.config import IdentityConfig

__all__ = ["CredentialSources", "PooledSource"]


class PooledSource:
    """Present a database-backed verifier to both callers, one check per request.

    The wrapped object is the single credential implementation; this class owns
    only the two concerns the transport imposes:

    * a connection scope, because the SDK authenticates before the request
      middleware has bound one, and a model query without a backend cannot run;
    * the memo, because the gate resolves the token first and the SDK resolves
      the same token immediately after.  :meth:`verify_token` answers from
      agentplane's request-scoped memo when the gate already resolved it.

    No token logic lives here.  A second implementation of "is this token
    good" is how the one that forgets ``revoked_at`` gets shipped.
    """

    __slots__ = ("_connection", "_pool", "_verifier")

    def __init__(
        self,
        verifier: Any,
        *,
        pool: Callable[[], Any],
        connection: Callable[[Any], Any],
    ) -> None:
        self._verifier = verifier
        self._pool = pool
        self._connection = connection

    @property
    def verifier(self) -> Any:
        """The credential implementation this adapter presents."""
        return self._verifier

    @property
    def resource(self) -> str:
        """The resource identifier the wrapped verifier stamps on its answers."""
        return getattr(self._verifier, "resource", "")

    def metadata(self) -> dict[str, Any] | None:
        """Whatever the verifier advertises; ``None`` when there is no issuer."""
        return self._verifier.metadata()

    async def verify(self, token: str) -> Any | None:
        """Resolve ``token`` inside a connection scope when there is a pool.

        With no pool the resolution is still attempted: a CLI that already
        holds a connection, or a test with models bound to one, gets a real
        answer, and a server whose lifespan has not run gets ``None``.  Declining
        up front would make the two indistinguishable.
        """
        pool = self._pool()
        if pool is None:
            return await self._verifier.verify(token)
        async with self._connection(pool):
            return await self._verifier.verify(token)

    async def verify_token(self, token: str) -> Any | None:
        """The SDK-shaped answer, from the gate's memo when it already ran."""
        cached = take_verified(token)
        if cached is not None:
            return cached
        return await resolve_for_sdk(self, token)


class CredentialSources:
    """How the deployment's one credential source is built and handed over."""

    @staticmethod
    def from_identity(
        identity: IdentityConfig,
        *,
        resource: str,
        pool: Callable[[], Any],
        connection: Callable[[Any], Any],
        jwks: Any | None = None,
    ) -> Any:
        """The credential source the selected identity system names.

        ``resource`` is this service's RFC 8707 identifier: the local verifier
        stamps it on its answers so the MCP SDK's own resource comparison agrees,
        and the JWT verifier is where the console binding already lives.

        ``jwks`` injects a key cache (a test's in-memory fetch); ``None`` builds
        the real ``AsyncJwksCache`` over the issuer's endpoint.  The imports
        live in the console branch so a standalone deployment does not pay for
        PyJWT and the JWKS machinery on every process start.
        """
        if identity.is_agentplane:
            from rhosocial.agentplane.security import AsyncJwksCache, JwtTokenVerifier

            cache = jwks if jwks is not None else AsyncJwksCache(identity.jwks_uri)
            return JwtTokenVerifier(
                cache,
                issuer=identity.issuer,
                resource=resource,
                # The shared authorization server binds tokens to one audience
                # per application, not to the endpoint URL, so ``aud`` is
                # checked exactly.
                audience=(identity.audience,),
            )
        from rhosocial.user.models.identity.profile import AsyncUserInfo
        from rhosocial.user.identity.session import AsyncUserAccountSource
        from rhosocial.user.models.identity.token import AsyncLocalTokenVerifier

        return PooledSource(
            AsyncLocalTokenVerifier(
                AsyncUserAccountSource(status_model=AsyncUserInfo),
                resource=resource,
            ),
            pool=pool,
            connection=connection,
        )
