"""PostgreSQL DDL for this service's own tables.

The identity tables (users, credentials, access tokens) belong to the identity
application and are created by its own migrations; this service only reads
them.  ``sm_schedules.user_id`` therefore carries no foreign key: a
cross-application constraint would couple two schemas that are deliberately
separate.

Everything is ``IF NOT EXISTS``.  There is no migration path: the DDL is the
schema, and a database carrying an older shape is not something this project
upgrades in place.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ._column import create_index, drop_table
from .schedules import TABLE_NAME as SCHEDULES_TABLE
from .schedules import create_table_expression as create_schedules_expression

if TYPE_CHECKING:
    from rhosocial.activerecord.backend.impl.postgres.backend.async_backend import (
        AsyncPostgresBackend,
    )

#: ``(table name, factory)`` in dependency order.  Names come from the models,
#: so renaming a table is a one-line change in the model.
TABLE_EXPRESSIONS: tuple[tuple[str, Any], ...] = (
    (SCHEDULES_TABLE, create_schedules_expression),
)

#: Indexes are standalone statements -- CREATE TABLE rejects inline ones.
#: The name is derived from the table name because PostgreSQL indexes share one
#: namespace per schema.
INDEX_EXPRESSIONS = (
    lambda d: create_index(
        d, f"ix_{SCHEDULES_TABLE}_user", SCHEDULES_TABLE, ["user_id"]
    ),
)

#: Only this service's tables; the identity application drops its own.
DROP_ORDER = (SCHEDULES_TABLE,)


async def create_all(backend: AsyncPostgresBackend) -> list[str]:
    """Create every table and index if absent.  Returns the table names."""
    dialect = backend.dialect
    created: list[str] = []
    for name, factory in TABLE_EXPRESSIONS:
        await backend.execute(*factory(dialect).to_sql())
        created.append(name)
    for factory in INDEX_EXPRESSIONS:
        await backend.execute(*factory(dialect).to_sql())
    return created


async def drop_all(backend: AsyncPostgresBackend) -> None:
    """Drop this service's tables."""
    dialect = backend.dialect
    for name in DROP_ORDER:
        await backend.execute(*drop_table(dialect, name).to_sql())


__all__ = ["create_all", "drop_all"]
