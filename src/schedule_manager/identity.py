"""Single exit point for the current identity.

Every read of "who is calling" goes through :func:`current_subject`.  It
resolves, in order:

1. ``get_access_token()`` — the SDK's request-scoped ContextVar, populated by
   ``AuthContextMiddleware`` on every remote HTTP request after
   ``TokenVerifier.verify_token`` has already validated the bearer token.
2. ``_cli_subject`` -- a ContextVar the CLI sets once in ``_run()``, because
   the CLI has no HTTP request and therefore no SDK authentication layer.

Both paths re-resolve on every operation; the ContextVar only carries the
already-resolved subject for the duration of one call.  It is a
per-invocation hand-off, not session state.

This module deliberately imports no model, so that ``models`` may depend on it
without creating a cycle.
"""

from __future__ import annotations

from contextvars import ContextVar, Token

from mcp.server.auth.middleware.auth_context import get_access_token

from .errors import Unauthenticated

_cli_subject: ContextVar[str | None] = ContextVar("schedule_cli_subject", default=None)
_cli_token: ContextVar[str | None] = ContextVar("schedule_cli_token", default=None)


def set_cli_subject(subject: str | int, token: str) -> Token:
    """Bind the canonical ``subject`` and the presented ``token`` for the CLI.

    The token is kept so that ``whoami`` can report the scopes actually granted
    to it, rather than the full vocabulary.  ``subject`` is normalised to a
    string: the identity system decides what it looks like, and this service
    only ever compares and stores it.
    """
    _cli_token.set(token)
    return _cli_subject.set(str(subject))


def reset_cli_subject(token: Token) -> None:
    """Undo a previous :func:`set_cli_subject`."""
    _cli_subject.reset(token)


def current_cli_token() -> str | None:
    """Return the token this process authenticated with, if any."""
    return _cli_token.get()


def current_subject() -> str:
    """Return the caller's canonical subject, or raise :class:`Unauthenticated`.

    The string is whatever the deployment's identity system calls the user:
    the local user id in the bundled system, the OIDC ``sub`` in agentplane
    mode.  One deployment has exactly one identity system, so the value has one
    namespace and is never reinterpreted.
    """
    token = get_access_token()
    if token is not None:
        return str(token.subject)
    subject = _cli_subject.get()
    if subject is None:
        raise Unauthenticated(
            "no verified identity in this context. Pass a token with "
            "--token / SCHEDULE_TOKEN, or send 'Authorization: Bearer <token>' "
            "on a remote MCP request."
        )
    return subject
