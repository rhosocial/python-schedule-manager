# src/schedule_manager/credentials.py
"""This service's credential source: a bearer token from ``sm_api_tokens``.

The only thing that decides who is calling.  It exists so the service can use
``rhosocial.agentplane``'s identity, ownership and isolation without adopting
its OAuth machinery, and so the one credential check in this codebase has a
single implementation -- ``User.resolve_token`` -- that the CLI, the HTTP path
and this all go through.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.auth.provider import AccessToken
from rhosocial.agentplane.security import SELF_ISSUED, Principal

from schedule_manager.errors import ScheduleManagerError, Unauthenticated
from schedule_manager.models.user import User

__all__ = ["ApiTokenCredentialSource", "SdkTokenVerifier"]

log = logging.getLogger(__name__)


@asynccontextmanager
async def _null_scope():
    """Stand-in when no pool was injected: verification cannot reach a database."""
    yield None


class ApiTokenCredentialSource:
    """Resolves ``Authorization: Bearer <token>`` against ``sm_api_tokens``.

    Satisfies ``rhosocial.mcpserver.CredentialSource`` structurally: no base
    class, no configuration object, one injected callable.  That is the point --
    a service that checked its own tokens must not have to learn anything about
    the MCP library's internals to plug in.

    **The two failure shapes are kept apart on purpose.**  An unrecognised token
    returns ``None``; a recognised one that is revoked, expired, or belongs to a
    deactivated user raises.  A transport turns the first into a plain 401 and
    the second into a log line naming the cause, which is the difference between
    "this client has a stale token" and "an administrator disabled an account".
    Collapsing them would make a deliberate revocation look like a typo.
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
        return Principal(
            central_user_id=str(record.user_id),
            # Not an OAuth client: there is no client, only a caller who was
            # issued a token. `SELF_ISSUED` says that honestly; an empty string
            # would read as a client that failed to identify itself.
            client_id=SELF_ISSUED,
            scopes=frozenset(record.scope_list or ()),
            expires_at=int(record.expires_at.timestamp()) if record.expires_at else None,
            token_id=str(record.id),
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
    """Presents an :class:`ApiTokenCredentialSource` to the MCP SDK.

    The SDK's ``token_verifier`` slot is typed to a class returning its own
    ``AccessToken``.  This adapts rather than reimplements: the credential check
    stays in :meth:`ApiTokenCredentialSource.verify`, so the CLI, the HTTP path
    and the ownership layer all go through one implementation.  A second one
    would be the copy that eventually forgets to check ``revoked_at``, which is
    a full authentication bypass rather than a bug someone would notice.

    Not a subclass: the SDK's base class is an ABC whose only method is
    ``verify_token``, and inheriting it would add nothing the protocol does not.
    """

    __slots__ = ("_connection", "_pool", "_source")

    def __init__(
        self,
        source: ApiTokenCredentialSource | None = None,
        *,
        pool: Callable[[], Any] | None = None,
        connection: Callable[[Any], Any] | None = None,
    ) -> None:
        self._source = source or ApiTokenCredentialSource()
        # Injected rather than imported, because importing ``mcp_server`` from
        # here would be a cycle: it imports this module to build its verifier.
        self._pool = pool or (lambda: None)
        self._connection = connection or (lambda _pool: _null_scope())

    async def verify_token(self, token: str) -> Any:
        """``None`` for "not a credential", which is what the SDK's 401 needs.

        An exception here would become an unhandled 500 on every request, and the
        caller could not tell an outage from a bad token.  The cause is logged;
        the client gets a well-formed answer either way.
        """
        from schedule_manager.auth import take_resolved

        # `_ScopeEnforcement` publishes the `ApiToken` *record*; the SDK wants an
        # `AccessToken`.  Converting it here is what keeps the gate's lookup and
        # the SDK's from becoming two queries for one credential -- and returning
        # the record unchanged is worse than either, because it is the wrong type
        # and answers 401 with nothing in the log to explain it.
        memo = take_resolved(token)
        if memo is not None:
            if isinstance(memo, AccessToken):
                return memo
            return AccessToken(
                token=token,
                client_id=SELF_ISSUED,
                scopes=sorted(memo.scope_list or ()),
                expires_at=(
                    int(memo.expires_at.timestamp()) if memo.expires_at else None
                ),
                subject=str(memo.user_id),
            )

        # The SDK verifies from its own authentication layer, which runs
        # *outside* the request middleware, so there is no connection scope here
        # yet and a model query without one has no backend to use.  Opening one
        # costs nothing when the caller already holds it: ``pool.connection()``
        # is reentrant and reuses the open context.
        # With no pool there is no scope to open, but the resolution is still
        # attempted: a caller that never wired one (a test, or a server whose
        # lifespan has not run) gets whatever the model layer says, which is a
        # real answer in the first case and ``None`` in the second.  Declining
        # up front would make the two indistinguishable.
        pool = self._pool()
        try:
            if pool is None:
                principal = await self._source.verify(token)
            else:
                async with self._connection(pool):
                    principal = await self._source.verify(token)
        except Exception as exc:  # noqa: BLE001 - see docstring
            log.info("rejecting bearer token: %s", exc)
            return None
        if principal is None:
            return None
        return AccessToken(
            token=token,
            client_id=principal.client_id,
            scopes=sorted(principal.scopes),
            expires_at=principal.expires_at,
            subject=principal.central_user_id,
        )
