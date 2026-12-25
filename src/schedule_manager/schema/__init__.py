# src/schedule_manager/schema/__init__.py
"""The schedule-manager schema, ordered.

The statements themselves are defined once, in
:mod:`schedule_manager.schema.queries`, as the named queries the backend CLI
executes.  What lives here is the order they have to be applied in: the schema
first, then a referenced table before the one pointing at it, then its
indexes; drops go the other way so no statement relies on ``CASCADE``.

``create_all`` / ``drop_all`` are the programmatic form of the same named
queries, for tests and CI.  The server does not call them: provisioning is the
released deploy step (``schedule-manager-setup-db``), so a running process never
writes DDL.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rhosocial.activerecord.backend.named_expression import resolve_named_expression
from rhosocial.activerecord.backend.options import ExecutionOptions
from rhosocial.activerecord.backend.schema import StatementType

from .queries import (
    LOCAL_TOKENS_TABLE,
    PASSWORD_AUTHS_TABLE,
    SCHEDULES_TABLE,
    USER_INFOS_TABLE,
    USERS_TABLE,
    create_local_tokens_table,
    create_local_tokens_user_index,
    create_password_auths_table,
    create_schedules_table,
    create_schedules_user_index,
    create_schema,
    create_user_infos_status_index,
    create_user_infos_table,
    create_users_table,
    drop_local_tokens_table,
    drop_password_auths_table,
    drop_schedules_table,
    drop_schema,
    drop_user_infos_table,
    drop_users_table,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rhosocial.activerecord.backend.impl.postgres.backend import (
        AsyncPostgresBackend,
    )


class NamedQuery:
    """How the resolver, the CLI and the tests address one named query."""

    @staticmethod
    def qualified(function: Any) -> str:
        """The dotted name of *function*, as the CLI would be given it."""
        return f"{function.__module__}.{function.__qualname__}"

    @staticmethod
    async def apply(backend: AsyncPostgresBackend, function: Any) -> None:
        """Resolve the query against the backend's dialect and execute it."""
        statement = resolve_named_expression(
            NamedQuery.qualified(function), backend.dialect
        )
        await backend.execute(
            *statement.to_sql(),
            options=ExecutionOptions(stmt_type=StatementType.DDL),
        )


#: The schema itself, applied before anything that lives in it.
SCHEMA_EXPRESSION = create_schema

#: ``(table name, named query)`` in dependency order.  Names come from the
#: models, so renaming a table is a one-line change there and cannot half-apply
#: here.
TABLE_EXPRESSIONS: tuple[tuple[str, Any], ...] = (
    (USERS_TABLE, create_users_table),
    (USER_INFOS_TABLE, create_user_infos_table),
    (PASSWORD_AUTHS_TABLE, create_password_auths_table),
    (LOCAL_TOKENS_TABLE, create_local_tokens_table),
    (SCHEDULES_TABLE, create_schedules_table),
)

#: Indexes are standalone statements: PostgreSQL's planner suggests the split
#: ``CREATE TABLE`` / ``CREATE INDEX`` layout, and the statement refuses an
#: inline index on that layout.
INDEX_EXPRESSIONS = (
    create_user_infos_status_index,
    create_local_tokens_user_index,
    create_schedules_user_index,
)

#: Children before parents, so a foreign key never blocks its own drop; the
#: schema goes last.
DROP_ORDER = (
    SCHEDULES_TABLE,
    LOCAL_TOKENS_TABLE,
    PASSWORD_AUTHS_TABLE,
    USER_INFOS_TABLE,
    USERS_TABLE,
)

#: ``(table name, named query)`` in :data:`DROP_ORDER` order.
DROP_EXPRESSIONS: tuple[tuple[str, Any], ...] = (
    (SCHEDULES_TABLE, drop_schedules_table),
    (LOCAL_TOKENS_TABLE, drop_local_tokens_table),
    (PASSWORD_AUTHS_TABLE, drop_password_auths_table),
    (USER_INFOS_TABLE, drop_user_infos_table),
    (USERS_TABLE, drop_users_table),
)

#: The schema drop that follows every table.
SCHEMA_DROP_EXPRESSION = drop_schema


async def create_all(backend: AsyncPostgresBackend) -> list[str]:
    """Create the schema, every table and every index if absent."""
    await NamedQuery.apply(backend, SCHEMA_EXPRESSION)
    created: list[str] = []
    for name, factory in TABLE_EXPRESSIONS:
        await NamedQuery.apply(backend, factory)
        created.append(name)
    for factory in INDEX_EXPRESSIONS:
        await NamedQuery.apply(backend, factory)
    return created


async def drop_all(backend: AsyncPostgresBackend) -> None:
    """Drop every table, children before parents, then the schema."""
    for _name, factory in DROP_EXPRESSIONS:
        await NamedQuery.apply(backend, factory)
    await NamedQuery.apply(backend, SCHEMA_DROP_EXPRESSION)


__all__ = ["SCHEMA_DROP_EXPRESSION", "SCHEMA_EXPRESSION", "create_all", "drop_all"]
