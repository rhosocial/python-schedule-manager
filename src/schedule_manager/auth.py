"""The scope vocabulary and which MCP tool needs which scope.

Two jobs, kept together because they must agree:

* :data:`SCOPES` is the closed vocabulary a local token is issued from and the
  SDK advertises as ``scopes_supported``; the manifest publishes the same names,
  and a permission outside the declared app id is refused when it is built.
* :data:`TOOL_SCOPES` answers "may this credential call this tool?"

Enforcement does not live here.  It is agentplane's ``ScopeEnforcement`` at the
ASGI layer, wired by ``build_mcp_app`` in :mod:`schedule_manager.mcp_server`,
because an HTTP 403 is only producible there — a ``ServerMiddleware`` would
surface as a JSON-RPC error under a 200, and no client can act on that.

``whoami`` is the one tool that needs no scope: it reports the caller's own
identity and reveals nothing about other users, so a credential with no grants
must still be able to find out who it is.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from rhosocial.agentplane.security.scopes import NO_SCOPE

#: The app id this service publishes in its manifest.
APP_ID = "schedule"

#: The namespace is ``<app_id>.<resource>:<action>``.
READ = f"{APP_ID}.schedules:read"
WRITE = f"{APP_ID}.schedules:write"
SCOPES: tuple[str, ...] = (READ, WRITE)
DEFAULT_SCOPES: tuple[str, ...] = SCOPES

CLIENT_ID = "schedule-manager"

#: Which scope each tool needs.  ``whoami`` is absent on purpose and is
#: declared as needing none in :data:`MCP_TOOL_SCOPES`.
TOOL_SCOPES: Mapping[str, str] = {
    "get_schedule": READ,
    "list_schedules": READ,
    "search_schedules": READ,
    "create_schedule": WRITE,
    "update_schedule": WRITE,
    "delete_schedule": WRITE,
    "complete_schedule": WRITE,
}

#: The map the MCP assembly actually receives.  agentplane's policy refuses a
#: ``tools/call`` whose name is absent from it, so every registered tool has to
#: appear — including the one that needs no scope, spelled as ``NO_SCOPE``.
MCP_TOOL_SCOPES: Mapping[str, str] = {**TOOL_SCOPES, "whoami": NO_SCOPE}


class ScopeVocabulary:
    """The one validator for scopes this service issues.

    ``rhosocial.user``'s token issuer stores what it is handed; the closed
    vocabulary is this service's policy, so it is checked before a token is
    minted.  Normalising here means a scope list cannot round-trip differently
    through the CLI, the issuer and the verifier.
    """

    @staticmethod
    def normalise(scopes: Iterable[str]) -> tuple[str, ...]:
        """Trim, deduplicate, and refuse anything outside :data:`SCOPES`."""
        wanted = tuple(dict.fromkeys(s.strip() for s in scopes if s and s.strip()))
        unknown = sorted(set(wanted) - set(SCOPES))
        if unknown:
            raise ValueError(
                f"unknown scope(s): {', '.join(unknown)}; "
                f"allowed: {', '.join(SCOPES)}"
            )
        return wanted

    @staticmethod
    def from_csv(raw: str | None) -> tuple[str, ...] | None:
        """``"a,b"`` -> ``("a", "b")``; ``None`` when nothing was given."""
        if raw is None:
            return None
        values = tuple(part.strip() for part in raw.split(",") if part.strip())
        return values or None


__all__ = [
    "APP_ID",
    "CLIENT_ID",
    "DEFAULT_SCOPES",
    "MCP_TOOL_SCOPES",
    "READ",
    "SCOPES",
    "TOOL_SCOPES",
    "WRITE",
    "ScopeVocabulary",
]
