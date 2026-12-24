# src/schedule_manager/credentials.py
"""The deployment's credential sources, and the one adapter the SDK sees.

Two identity systems can be selected, once, at deployment:

``local``
    This service's own opaque bearer tokens, checked against ``sm_api_tokens``.
    It is the single credential check in the codebase -- ``User.resolve_token``
    -- that the CLI, the HTTP path and this all go through.
``agentplane``
    A central OAuth 2.1 / OIDC issuer (Keycloak) signs short-lived JWTs, and
    the agentplane security kernel verifies them **locally**: signature, issuer,
    audience and expiry against a cached JWKS, with no round trip to the
    authorization server on the request path.  Nothing in ``sm_users`` /
    ``sm_api_tokens`` is read.

Both reduce to the same seam -- ``async verify(token) -> Principal | None`` --
so the scope gate, the SDK adapter and the ownership layer are written once.

Selection is a property of the deployment, never of a request: nothing here
inspects a header to decide which system applies.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.auth.provider import AccessToken
from rhosocial.agentplane.security import SELF_ISSUED, Principal

from schedule_manager.config import IDENTITY_AGENTPLANE, get_identity_config
from schedule_manager.errors import ScheduleManagerError, Unauthenticated
from schedule_manager.models.user import User

__all__ = [
    "AgentplaneCredentialSource",
    "ApiTokenCredentialSource",
    "SdkTokenVerifier",
    "build_credential_source",
]

log = logging.getLogger(__name__)


@asynccontextmanager
async def _null_scope(_pool=None):
    """Stand-in when there is no pool, or the source needs no database."""
    yield None


class ApiTokenCredentialSource:
    """Resolves ``Authorization: Bearer <token>`` against ``sm_api_tokens``.

    Satisfies ``rhosocial.agentplane.security.CredentialSource`` structurally:
    no base class, no configuration object, one injected callable.  That is
    the point -- a service that checked its own tokens must not have to learn
    the framework's internals to plug in.

    **The two failure shapes are kept apart on purpose.**  An unrecognised token
    returns ``None``; a recognised one that is revoked, expired, or belongs to
    a deactivated user raises.  A transport turns the first into a plain 401 and
    the second into a log line naming the cause, which is the difference between
    "this client has a stale token" and "an administrator disabled an account".
    Collapsing them would make a deliberate revocation look like a typo.
    """

    #: Verification is a query, so the caller has to hold a connection scope.
    needs_database = True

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
        well-known path answer the local document rather than send a client
        off to authenticate against a host that does not exist.
        """
        return None

    @staticmethod
    async def _is_known(token: str) -> bool:
        """Was this token ever ours?  One extra lookup, only on a refusal."""
        from schedule_manager.models.token import ApiToken, hash_token

        record = await ApiToken.find_one({"token_hash": hash_token(token.strip())})
        return record is not None


class AgentplaneCredentialSource:
    """Verifies a central issuer's JWTs locally, through the security kernel.

    The kernel owns the whole check: ``HS*`` is refused before the cache is
    consulted, ``aud`` is compared exactly against this service's resource,
    ``iss`` exactly against the configured issuer, and keys come from
    :class:`~rhosocial.agentplane.security.AsyncJwksCache`.  This class adds
    nothing to that but the error shape the rest of the code expects: a
    refused token is ``None`` (with the cause logged), not an exception that
    would surface as a 500.

    The returned principal's ``subject`` is the token's ``sub``, which is the
    row owner in this mode.  There is no local row to look up.
    """

    #: A JWKS verification is CPU and cache only; it must not borrow a
    #: connection, or every authenticated request would take one it never uses.
    needs_database = False

    __slots__ = ("_verifier",)

    def __init__(self, verifier: Any) -> None:
        self._verifier = verifier

    @classmethod
    def from_identity(cls, identity: Any) -> AgentplaneCredentialSource:
        """Build around the kernel's real JWKS verifier for *identity*.

        Imported lazily: ``AsyncJwksCache`` and ``JwtTokenVerifier`` live
        behind agentplane's ``[mcp]`` extra.  The two caches must be one: two
        ``AsyncJwksCache`` instances for one issuer would fetch the same
        document twice and could disagree about a rotated key.
        """
        from rhosocial.agentplane.security import (
            AsyncJwksCache,
            JwtTokenVerifier,
            OAuthConfig,
        )

        config = OAuthConfig(
            issuer=identity.issuer,
            jwks_uri=identity.jwks_uri or None,
            audience=(identity.audience,) if identity.audience else (),
        )
        cache = AsyncJwksCache(config.jwks_uri)
        return cls(
            JwtTokenVerifier(
                cache,
                issuer=config.issuer,
                resource=identity.resource,
                audience=config.audience or None,
            )
        )

    @property
    def verifier(self) -> Any:
        """The kernel verifier, for tests and for the discovery document."""
        return self._verifier

    async def verify(self, token: str) -> Principal | None:
        try:
            return await self._verifier.verify(token)
        except Exception as exc:  # noqa: BLE001 - a refusal is not a 500
            log.info("rejecting bearer token: %s", exc)
            return None

    def metadata(self) -> dict[str, Any] | None:
        """The issuer half of the discovery document, from the kernel."""
        return self._verifier.metadata()


def build_credential_source() -> ApiTokenCredentialSource | AgentplaneCredentialSource:
    """The credential source this deployment selected.

    Called at assembly time (once per process), never per request.
    """
    identity = get_identity_config()
    if identity.system == IDENTITY_AGENTPLANE:
        return AgentplaneCredentialSource.from_identity(identity)
    return ApiTokenCredentialSource()


class SdkTokenVerifier:
    """Presents a credential source to the MCP SDK.

    The SDK's ``token_verifier`` slot is typed to a class returning its own
    ``AccessToken``.  This adapts rather than reimplements: the credential
    check stays in the injected source, so the CLI, the HTTP path and the
    ownership layer all go through one implementation.  A second one would be
    the copy that eventually forgets to check ``revoked_at``, which is a full
    authentication bypass rather than a bug someone would notice.

    **One class, one source.**  Whether that source is the local token table or
    a JWKS verifier is decided once, at construction; :meth:`verify_token` has
    no branch that asks which system is in use.  The only two things it decides
    are mechanical: whether a connection scope has to be opened (declared by
    the source as ``needs_database``) and whether the answer is already in this
    request's memo.
    """

    __slots__ = ("_pool", "_scope", "_source")

    def __init__(
        self,
        source: ApiTokenCredentialSource | AgentplaneCredentialSource | None = None,
        *,
        pool: Callable[[], Any] | None = None,
        connection: Callable[[Any], Any] | None = None,
    ) -> None:
        # The default exists for tests and for the CLI's own room to manoeuvre;
        # the server always injects the source the deployment selected, so a
        # console-mode deployment can never fall back to the token table here.
        self._source = source or ApiTokenCredentialSource()
        # Injected rather than imported, because importing ``mcp_server`` from
        # here would be a cycle: it imports this module to build its verifier.
        self._pool = pool or (lambda: None)
        self._scope = (
            connection
            if connection is not None
            and getattr(self._source, "needs_database", False)
            else _null_scope
        )

    @property
    def needs_database(self) -> bool:
        """Whether this verifier's source resolves against a query.

        Read once per request by the scope gate, which holds a connection
        across the downstream call only when the credential check itself needs
        one.  A JWKS verification does not, and borrowing a connection for it
        would be one wasted ``SELECT 1`` per request.
        """
        return getattr(self._source, "needs_database", False)

    async def verify_token(self, token: str) -> Any:
        """``None`` for "not a credential", which is what the SDK's 401 needs.

        An exception here would become an unhandled 500 on every request, and
        the caller could not tell an outage from a bad token.  The cause is
        logged; the client gets a well-formed answer either way.
        """
        from schedule_manager.auth import take_resolved

        # The scope gate resolved this token moments ago in the same request.
        # Reusing that answer is what keeps the gate's check and the SDK's from
        # becoming two verifications for one credential.
        memo = take_resolved(token)
        if memo is not None:
            if isinstance(memo, AccessToken):
                return memo
            if isinstance(memo, Principal):
                return self._project(token, memo)
            return self._project(token, ApiTokenCredentialSource.principal(memo))

        # The SDK verifies from its own authentication layer, which runs
        # *outside* the request middleware, so there is no connection scope here
        # yet and a model query without one has no backend to use.  Opening one
        # costs nothing when the caller already holds it: ``pool.connection()``
        # is reentrant and reuses the open context.  A source that needs no
        # database gets a no-op scope instead, so a JWT verification never
        # borrows a connection it does not use.
        # With no pool there is no scope to open, but the resolution is still
        # attempted: a caller that never wired one (a test, or a server whose
        # lifespan has not run) gets whatever the source says, which is a real
        # answer in the first case and ``None`` in the second.  Declining up
        # front would make the two indistinguishable.
        pool = self._pool()
        try:
            if pool is None:
                principal = await self._source.verify(token)
            else:
                async with self._scope(pool):
                    principal = await self._source.verify(token)
        except Exception as exc:  # noqa: BLE001 - see docstring
            log.info("rejecting bearer token: %s", exc)
            return None
        if principal is None:
            return None
        return self._project(token, principal)

    @staticmethod
    def _project(token: str, principal: Principal) -> AccessToken:
        """Project a principal onto the SDK's ``AccessToken``.

        ``claims`` is carried through so ``whoami`` can report the console
        directory's own display name (``name`` / ``preferred_username``) without
        a second lookup.
        """
        return AccessToken(
            token=token,
            client_id=principal.client_id,
            scopes=sorted(principal.scopes),
            expires_at=principal.expires_at,
            subject=principal.central_user_id,
            claims=dict(principal.claims),
        )
