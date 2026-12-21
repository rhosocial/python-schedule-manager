# src/schedule_manager/scopes.py
"""The closed scope vocabulary of this application.

Defined once: the manifest advertises it, the MCP server maps tools to it and
the credential source reads it back from the token.  The namespace is
``<app_id>.<resource>:<action>``, with the app id this service publishes.
"""

from __future__ import annotations

APP_ID = "schedule"
READ = f"{APP_ID}.schedules:read"
WRITE = f"{APP_ID}.schedules:write"
SCOPES: tuple[str, ...] = (READ, WRITE)
DEFAULT_SCOPES: tuple[str, ...] = SCOPES

__all__ = ["APP_ID", "DEFAULT_SCOPES", "READ", "SCOPES", "WRITE"]
