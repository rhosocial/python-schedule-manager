"""Single exit point for the current identity.

Every read of "who is calling" goes through :func:`current_user_id`.  It
resolves, in order:

1. ``get_access_token()`` — the SDK's request-scoped ContextVar, populated by
   ``AuthContextMiddleware`` on every remote HTTP request after
   ``TokenVerifier.verify_token`` has already validated the bearer token.
2. ``_cli_principal`` — a ContextVar the CLI binds once in ``_authenticate()``,
   because the CLI has no HTTP request and therefore no SDK authentication
   layer.

Both paths carry an already-verified principal for the duration of one call.
It is a per-invocation hand-off, not session state.

**The identity is a text key, and it is the row owner.**  In ``agentplane``
(console) mode it is the token's ``sub``; in ``local`` (standalone) mode it is
``rhosocial.user``'s local user id rendered as text.  Both land in the same
``sm_schedules.user_id`` column, so there is no projection table mapping one
onto the other — the key a token carries *is* the key the row is filed under.

This module deliberately imports no model, so that ``models`` may depend on it
without creating a cycle.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar, Token
from typing import Any, Protocol

from mcp.server.auth.middleware.auth_context import get_access_token

from .errors import Unauthenticated


class PrincipalLike(Protocol):
    """The identity both credential systems yield, as this CLI reads it.

    agentplane's ``Principal`` and ``rhosocial.user``'s ``LocalTokenPrincipal``
    carry the same attribute names on purpose; naming them here is what lets the
    CLI be written once and read typed attributes instead of probing for them.
    """

    subject: str
    scopes: frozenset
    claims: Mapping[str, Any]


_cli_principal: ContextVar[PrincipalLike | None] = ContextVar(
    "schedule_cli_principal", default=None
)
_cli_token: ContextVar[str | None] = ContextVar("schedule_cli_token", default=None)


def set_cli_principal(principal: PrincipalLike, token: str) -> tuple[Token, Token]:
    """Bind the verified ``principal`` and the ``token`` it came from.

    Either identity system's principal is accepted: agentplane's ``Principal``
    and ``rhosocial.user``'s ``LocalTokenPrincipal`` carry the same attribute
    names (``subject`` / ``scopes`` / ``claims`` / ``client_id`` / ``expires_at``),
    which is exactly why the CLI can be written once.

    The token is kept so that ``whoami`` can report the scopes actually granted
    to it rather than the full vocabulary.
    """
    return _cli_token.set(token), _cli_principal.set(principal)


def reset_cli_identity(tokens: tuple[Token, Token]) -> None:
    """Undo a previous :func:`set_cli_principal`."""
    token_reset, principal_reset = tokens
    _cli_principal.reset(principal_reset)
    _cli_token.reset(token_reset)


def current_cli_principal() -> PrincipalLike | None:
    """Return the principal this CLI process authenticated as, if any."""
    return _cli_principal.get()


def current_cli_token() -> str | None:
    """Return the token this process authenticated with, if any."""
    return _cli_token.get()


def current_user_id() -> str:
    """Return the current owner key, or raise :class:`Unauthenticated`.

    An opaque text string in both identity systems, because that is the column
    type every user-scoped row shares.
    """
    token = get_access_token()
    if token is not None and token.subject:
        return str(token.subject)
    principal = _cli_principal.get()
    if principal is not None and principal.subject:
        return str(principal.subject)
    raise Unauthenticated(
        "no verified identity in this context. Pass a token with "
        "--token / RHOSOCIAL_SCHEDULE_TOKEN, or send "
        "'Authorization: Bearer <token>' on a remote MCP request."
    )


__all__ = [
    "current_cli_principal",
    "current_cli_token",
    "current_user_id",
    "reset_cli_identity",
    "set_cli_principal",
]
