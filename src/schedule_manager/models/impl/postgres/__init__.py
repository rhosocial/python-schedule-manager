# src/schedule_manager/models/impl/postgres/__init__.py
"""The PostgreSQL side of the models: the DDL and the migration that applies it.

Imported from this package rather than from its submodules — the package is the
single import surface, as ``models/__init__.py`` is for the models themselves.

Two files behind it:

* :mod:`.schema` — one named statement per function, plus the orderings
  (:data:`TABLE_EXPRESSIONS`, :data:`INDEX_EXPRESSIONS`,
  :data:`DROP_EXPRESSIONS`) that say which statement goes before which.
* :mod:`.migration` — ``CreateSchema``, the named migration the backend CLI
  applies, and the deploy step (``schedule-manager-setup-db``) invokes.

``create_all`` / ``drop_all`` are the programmatic form of the same statements,
for tests and CI.  The server does not call them: provisioning is the released
deploy step, so a running process never writes DDL.
"""

from __future__ import annotations

from .migration import CreateSchema
from .schema import (
    DROP_EXPRESSIONS,
    DROP_ORDER,
    INDEX_EXPRESSIONS,
    SCHEMA_DROP_EXPRESSION,
    SCHEMA_EXPRESSION,
    TABLE_EXPRESSIONS,
    NamedQuery,
    create_all,
    drop_all,
)

__all__ = [
    "DROP_EXPRESSIONS",
    "DROP_ORDER",
    "INDEX_EXPRESSIONS",
    "SCHEMA_DROP_EXPRESSION",
    "SCHEMA_EXPRESSION",
    "TABLE_EXPRESSIONS",
    "CreateSchema",
    "NamedQuery",
    "create_all",
    "drop_all",
]
