"""ActiveRecord models.  Import them from this package, not from submodules.

The user and token tables are no longer this service's: the identity system
owns accounts and credentials.  The scope vocabulary lives in
:mod:`schedule_manager.scopes` and is re-exported here for callers that already
import it from the model package.
"""

from __future__ import annotations

from ..scopes import DEFAULT_SCOPES, SCOPES
from .base import JsonbListMixin, UserOwnedMixin, UserScopedQuery
from .schedule import Schedule

__all__ = [
    "DEFAULT_SCOPES",
    "SCOPES",
    "JsonbListMixin",
    "Schedule",
    "UserOwnedMixin",
    "UserScopedQuery",
]
