# src/schedule_manager/schema/_column.py
"""Column definitions for the named DDL queries.

``rhosocial-activerecord`` does not derive DDL from a model unless the model
declares storage, so this package declares it: it binds PostgreSQL storage types
to the dialect that will render them and assembles the constraint clauses.

DDL is kept out of ``models/`` on purpose.  Models own the Python side; the
named queries in :mod:`schedule_manager.schema.queries` own the SQL side.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rhosocial.activerecord.backend.expression import (
    ColumnConstraint,
    ColumnDefaultConstraint,
    ColumnDefinition,
    ColumnForeignKeyConstraint,
    ColumnNotNullConstraint,
    ColumnPrimaryKeyConstraint,
    ColumnUniqueConstraint,
    CreateIndexStatement,
    DropTableStatement,
)
from rhosocial.activerecord.backend.expression.objects import Index, Table
from rhosocial.activerecord.backend.expression.statements import ReferentialAction

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rhosocial.activerecord.backend.expression.bases import SQLDialectBase
    from rhosocial.activerecord.backend.expression.types import DataType


class ColumnClauses:
    """Builders for the clauses one column definition is assembled from.

    No value object of its own: the methods are pure translations from "what the
    column is" to the clause nodes the dialect renders.
    """

    @staticmethod
    def definition(
        dialect: SQLDialectBase,
        name: str,
        data_type: DataType,
        *,
        primary_key: bool = False,
        not_null: bool = False,
        unique: bool = False,
        default: Any | None = None,
        references: tuple[str, str] | None = None,
        on_delete: ReferentialAction | None = None,
        schema: str | None = None,
    ) -> ColumnDefinition:
        """Build one ``ColumnDefinition``.

        ``references`` is ``(table, column)``; combined with ``on_delete`` it
        emits a column-level ``FOREIGN KEY``.  ``schema`` qualifies both the
        referenced table and — through the enclosing statement — the table
        being defined, so a foreign key can never bind to a same-named table in
        another schema.

        ``PRIMARY KEY``, ``UNIQUE`` and ``FOREIGN KEY`` are emitted *anonymous*,
        so PostgreSQL names them ``<table>_<column>_pkey`` / ``_key`` / ``_fkey``,
        which are unique because the table name is.  A name spelled here would
        be derived from the *column* alone and collide the moment two tables
        share one — four tables in this schema each carry a ``user_id``.

        So nothing here may rely on a constraint name.  A name that has to be
        unique belongs in ``table_constraints`` with a name derived from the
        table, as ``queries.create_token_scopes_table`` does for its composite
        primary key — which is exactly the distinction that renaming a table
        exposed.
        """
        constraints: list[ColumnConstraint] = []
        if primary_key:
            constraints.append(
                ColumnConstraint(dialect, branch=ColumnPrimaryKeyConstraint(dialect))
            )
        if not_null:
            constraints.append(
                ColumnConstraint(dialect, branch=ColumnNotNullConstraint(dialect))
            )
        if unique:
            constraints.append(
                ColumnConstraint(dialect, branch=ColumnUniqueConstraint(dialect))
            )
        if default is not None:
            constraints.append(
                ColumnConstraint(dialect, branch=ColumnDefaultConstraint(dialect, default))
            )
        if references is not None:
            table, target = references
            constraints.append(
                ColumnConstraint(
                    dialect,
                    branch=ColumnForeignKeyConstraint(
                        dialect,
                        (Table(dialect, table, schema_name=schema), [target]),
                        on_delete=on_delete,
                    ),
                )
            )
        return ColumnDefinition(
            dialect,
            name,
            data_type,
            constraints=constraints or None,
        )

    @staticmethod
    def table(
        name: str, dialect: SQLDialectBase, schema: str | None = None
    ) -> Table:
        """The ``Table`` object a statement points at, qualified when asked."""
        return Table(dialect, name, schema_name=schema)


class StatementClauses:
    """Builders for the statements that are not a column definition."""

    @staticmethod
    def create_index(
        dialect: SQLDialectBase,
        index_name: str,
        table_name: str,
        columns: list[str],
        *,
        unique: bool = False,
        schema: str | None = None,
    ) -> CreateIndexStatement:
        """Build a standalone ``CREATE INDEX IF NOT EXISTS``.

        Index names share one PostgreSQL namespace, but the name is kept as
        declared so a deployment that moves the table between schemas does not
        have to rename an existing index.

        Indexes are not inlined in ``CREATE TABLE``: PostgreSQL's planner
        suggests the split layout, and the statement refuses an inline index
        unless the dialect suggests the single-statement one.
        """
        return CreateIndexStatement(
            dialect,
            index=Index(dialect, index_name),
            table=Table(dialect, table_name, schema_name=schema),
            columns=columns,
            unique=unique,
            if_not_exists=True,
        )

    @staticmethod
    def drop_table(
        dialect: SQLDialectBase,
        table_name: str,
        schema: str | None = None,
    ) -> DropTableStatement:
        """Build ``DROP TABLE IF EXISTS``."""
        return DropTableStatement(
            dialect, Table(dialect, table_name, schema_name=schema), if_exists=True
        )
