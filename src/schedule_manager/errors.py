"""Exception types shared by the CLI, the MCP server, and the management layer."""

from __future__ import annotations


class ScheduleManagerError(Exception):
    """Base class for all schedule-manager domain errors."""


class Unauthenticated(ScheduleManagerError):
    """No usable identity in the current context.

    Raised when no verified credential is present, or the credential does not
    resolve to an account that may use this service.  Never fall back to a
    default identity.
    """


class AccountClosed(ScheduleManagerError):
    """The account exists but may not authenticate.

    Under ``local`` that is ``user_infos.status`` not ``active``; under a
    central issuer it is a token whose subject the deployment no longer
    accepts.
    """


class UsernameTaken(ScheduleManagerError):
    """Account creation collided with an existing username."""


__all__ = [
    "AccountClosed",
    "ScheduleManagerError",
    "Unauthenticated",
    "UsernameTaken",
]
