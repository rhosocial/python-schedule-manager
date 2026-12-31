"""ActiveRecord models owned by this service.  Import them from this package.

The identity rows are **not** here: ``users`` / ``user_infos`` /
``password_auths`` / ``local_tokens`` belong to :mod:`rhosocial.user`, and this
package does not keep a second copy of them.  Only ``Schedule`` is this
service's own table; the user-scoped query and the ownership mixin it uses are
in :mod:`schedule_manager.models.base`.

The PostgreSQL side — the DDL statements and their migration — is not here:
``models/base.py`` and ``models/schedule.py`` are dialect-neutral, and what the
database has to be told lives under :mod:`schedule_manager.models.impl.postgres`.
"""

from __future__ import annotations

from .base import JsonbListMixin, UserOwnedMixin, UserScopedQuery
from .schedule import Schedule

__all__ = [
    "JsonbListMixin",
    "Schedule",
    "UserOwnedMixin",
    "UserScopedQuery",
]
