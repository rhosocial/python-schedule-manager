# src/schedule_manager/credentials.py
"""Where this service's credentials come from, one object per identity system.

Two sources, and the deployment selects exactly one:

* :class:`ApiTokenCredentialSource` — ``local`` mode.  A bearer token is opaque
  and resolves only if its SHA-256 digest is a row in ``sm_api_tokens``.
* ``rhosocial.agentplane.security.JwtTokenVerifier`` — ``agentplane`` mode.
  The shared authorization server signs a short-lived JWT; the signature,
  issuer, audience and expiry are checked locally against a cached JWKS, with
  no round trip to the issuer on the request path.

Both satisfy ``rhosocial.agentplane.security.CredentialSource`` structurally,
so everything above this module — the scope gate, the SDK's ``token_verifier``,
the CLI — is written once and never asks which mode it is in.

**The local source keeps its two failure shapes apart on purpose.**  An
unrecognised token returns ``None``; a recognised one that is revoked, expired,
or belongs to a deactivated user raises.  A transport turns the first into a
plain 401 and the second into a log line naming the cause, which is the
difference between "this client has a stale token" and "an administrator
disabled an account".  Collapsing them would make a deliberate revocation look
like a typo.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.auth.provider import AccessToken
from rhosocial.agentplane.security import SELF_ISSUED, Principal
from rhosocial.agentplane.security.credentials import CredentialSource
from rhosocial.agentplane.security.verifier import resolve_for_sdk

from schedule_manager.config import IdentityConfig
from schedule_manager.errors import ScheduleManagerError, Unauthenticated
from schedule_manager.models.user import User

__all__ = ["ApiTokenCredentialSource", "CredentialSources", "SdkTokenVerifier"]


class ApiTokenCredentialSource:
    """Resolves ``Authorization: Bearer <token>`` against ``sm_api_tokens``.

    Satisfies ``rhosocial.agentplane.security.CredentialSource`` structurally:
    no base class, no configuration object, one imported resolver.  That is
    the point -- a service that checked its own tokens must not have to learn
    anything about the MCP library's internals to plug in.

    The single credential check is :meth:`User.resolve_token`; this class
    adapts its record, it does not reimplement it.  A second implementation
    would be the copy that eventually forgets to check ``revoked_at``, which is
    a full authentication bypass rather than a bug someone would notice.
    """

    __slots__ = ()

    async def verify(self, token: str) -> Principal | None:
        if not token or not token.strip():
            return None
        try:
            record = await User.resolve_token(token)
        except Unauthenticated:
            # `resolve_token` raises for an unknown token as well as for a
            # refused one, and the two are not the same answer. Only the second
            # is a credential we recognised; re-reading the message to tell them
            # apart would couple this to a string, so the lookup is redone
            # cheaply to find out which happened.
            if await self._is_known(token):
                raise
            return None
        except ScheduleManagerError:
            return None
        return self.principal(record)

    @staticmethod
    def principal(record: Any) -> Principal:
        """Project a resolved ``sm_api_tokens`` record onto a principal.

        One projection, used by :meth:`verify` and by the CLI -- which resolves
        the record itself so it can tell "unknown token" from "account closed"
        by the exception rather than by a re-lookup.

        Attributes are read defensively: the record is whatever
        ``User.resolve_token`` returned, and a caller (or a test) may hand over
        a stand-in carrying only the fields that matter.  None of them
        authorizes anything -- the subject and the scopes do.
        """
        expires_at = getattr(record, "expires_at", None)
        token_id = getattr(record, "id", None)
        return Principal(
            central_user_id=str(record.user_id),
            # Not an OAuth client: there is no client, only a caller who was
            # issued a token. `SELF_ISSUED` says that honestly; an empty string
            # would read as a client that failed to identify itself.
            client_id=SELF_ISSUED,
            scopes=frozenset(record.scope_list or ()),
            expires_at=int(expires_at.timestamp()) if expires_at else None,
            # A record handed over by the scope gate always has one; a test
            # stub may not, and no authorization decision depends on the jti.
            token_id=str(token_id) if token_id is not None else None,
        )

    def metadata(self) -> dict[str, Any] | None:
        """Nothing to discover.

        This service issues and checks its own tokens, so there is no
        authorization server for a client to find.  ``None`` makes the
        well-known path a 404; a document with an ``authorization_servers``
        entry would send a client off to authenticate against a host that does
        not exist.
        """
        return None

    @staticmethod
    async def _is_known(token: str) -> bool:
        """Was this token ever ours?  One extra lookup, only on a refusal."""
        from schedule_manager.models.token import ApiToken, hash_token

        record = await ApiToken.find_one({"token_hash": hash_token(token.strip())})
        return record is not None


class SdkTokenVerifier:
    """Presents a database-backed credential source to the SDK.

    The SDK's ``token_verifier`` slot is typed to a class that returns its own
    ``AccessToken``.  This adapts rather than reimplements: the credential
    check stays in the injected source, so the CLI, the HTTP path and the
    ownership layer all go through one implementation.

    It is also a ``CredentialSource`` of its own, because the scope gate above
    the SDK resolves the token *before* dispatch and the SDK resolves it again
    immediately after.  Both calls land in :meth:`verify`, which is where a
    pool is turned into the connection scope a model query needs; and
    :meth:`verify_token` goes through agentplane's request-scope memo, so the
    second caller is answered from the first one's work.

    No mode branching anywhere: the source is injected and nothing here knows
    which identity system produced it.  A source that already speaks the SDK's
    dialect (agentplane's ``JwtTokenVerifier``) is used directly instead — see
    :meth:`CredentialSources.sdk_verifier`.

    Not a subclass of the SDK's base class: it is an ABC whose only method is
    ``verify_token``, and inheriting it would add nothing the protocol does not.
    """

    __slots__ = ("_connection", "_pool", "_source")

    def __init__(
        self,
        source: CredentialSource | None = None,
        *,
        pool: Callable[[], Any] | None = None,
        connection: Callable[[Any], Any] | None = None,
    ) -> None:
        self._source = source or ApiTokenCredentialSource()
        # Injected rather than imported, because importing ``mcp_server`` from
        # here would be a cycle: it imports this module to build its verifier.
        self._pool = pool or (lambda: None)
        self._connection = connection or _NullScope.open

    @property
    def source(self) -> CredentialSource:
        """The credential source this adapter presents to the SDK."""
        return self._source

    def metadata(self) -> dict[str, Any] | None:
        """Whatever the source has to advertise; ``None`` for a local table."""
        return self._source.metadata()

    async def verify(self, token: str) -> Principal | None:
        """Resolve through the source, inside a connection scope when needed.

        A model query without a pool has no backend to use, and the SDK verifies
        from its own authentication layer, which runs *outside* the request
        middleware.  Opening a scope costs nothing when the caller already holds
        one: ``pool.connection()`` is reentrant and reuses the open context.

        With no pool the resolution is still attempted: a caller that never
        wired one (a test, or a server whose lifespan has not run) gets whatever
        the source says, which is a real answer in the first case and ``None``
        in the second.  Declining up front would make the two indistinguishable.
        """
        pool = self._pool()
        if pool is None:
            return await self._source.verify(token)
        async with self._connection(pool):
            return await self._source.verify(token)

    async def verify_token(self, token: str) -> AccessToken | None:
        """``None`` for "not a credential", which is what the SDK's 401 needs.

        An exception escaping here would become an unhandled 500 on every
        request, and the caller could not tell an outage from a bad token.
        ``resolve_for_sdk`` logs the cause and returns ``None``, so the client
        gets a well-formed answer either way.
        """
        return await resolve_for_sdk(self, token)


class _NullScope:
    """The default scope opener: there is no pool, so there is nothing to open."""

    @staticmethod
    @asynccontextmanager
    async def open(pool: Any = None):
        """Yield ``None``; a real source never needs it without a pool."""
        yield None


class CredentialSources:
    """How the deployment's one credential source is built and handed over.

    Two questions, kept together because the answer to the second must be an
    object the first produced — two JWKS caches for one set of keys would mean
    two fetch schedules and a rotation that reaches only one of them.
    """

    @staticmethod
    def from_identity(
        identity: IdentityConfig, *, jwks: Any | None = None
    ) -> CredentialSource:
        """The credential source the selected identity system names.

        ``jwks`` injects a key cache (a test's fake fetch); ``None`` builds the
        real ``AsyncJwksCache`` over the issuer's endpoint.  The imports live in
        the agentplane branch so a local deployment does not pay for PyJWT and
        the JWKS machinery on every process start.
        """
        if not identity.is_agentplane:
            return ApiTokenCredentialSource()
        from rhosocial.agentplane.security import AsyncJwksCache, JwtTokenVerifier

        cache = jwks if jwks is not None else AsyncJwksCache(identity.jwks_uri)
        return JwtTokenVerifier(
            cache,
            issuer=identity.issuer,
            resource=identity.resource,
            # The shared authorization server binds tokens to one audience per
            # application, not to the endpoint URL, so `aud` is checked exactly.
            audience=(identity.audience,),
        )

    @staticmethod
    def sdk_verifier(
        source: Any,
        *,
        pool: Callable[[], Any] | None = None,
        connection: Callable[[Any], Any] | None = None,
    ) -> Any:
        """The SDK's ``token_verifier`` for whichever source is configured.

        A source that already speaks the SDK's dialect is returned unchanged:
        agentplane's ``JwtTokenVerifier`` returns ``AccessToken`` itself and
        needs no database, so wrapping it would add a layer and lose the claims
        it projects.  Only a source that needs the pool adapter is wrapped.
        """
        if hasattr(source, "verify_token"):
            return source
        return SdkTokenVerifier(source, pool=pool, connection=connection)
