# src/schedule_manager/models/impl/postgres/schema.py
"""The PostgreSQL DDL: one named statement per function, and their order.

``rhosocial-activerecord`` derives no DDL from a model unless the model declares
storage, so this application declares it here — beside the models it belongs to,
because PostgreSQL's storage types and constraint clauses are a property of the
database, not of the Python side.  Each statement is one plain function that
takes the PostgreSQL dialect and returns the typed statement built on that
dialect, so it is executable by name through the backend CLI::

    python -m rhosocial.activerecord.backend.impl.postgres named-expression \
        schedule_manager.models.impl.postgres.schema.create_schedules_table \
        --db-file … --param schema=schedule

These functions are the only place the schema is written down.  The orderings in
this module (:data:`CREATE_STATEMENTS` / :data:`TABLE_EXPRESSIONS` /
:data:`DROP_EXPRESSIONS`) are what
:mod:`schedule_manager.models.impl.postgres.migration` applies, and
:func:`create_all` / :func:`drop_all` are the same statements applied
programmatically for tests, so a column cannot be added here and missing from
one of the other two.

**The identity tables are not defined here.**  ``users``, ``user_infos``,
``password_auths`` and ``local_tokens`` belong to :mod:`rhosocial.user`, which
publishes their definitions as its own named queries
(:mod:`rhosocial.user.models.impl.postgres.schema`).  Each function below delegates to that
library, passing the deployment's schema so the table names **and the tables
their foreign keys reference** are qualified together.  Repeating the column
list here would be a second definition that drifts the first time the library
adds a column.

Everything is ``IF NOT EXISTS`` and there is no migration history: the DDL is
the schema, and a database carrying an older shape is not something this
project upgrades in place.

Order matters: foreign keys are declared inline, so a referenced table has to
exist before the one pointing at it.  ``CREATE_STATEMENTS`` and
``DROP_STATEMENTS`` below are that order and the reverse of it.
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
)
from rhosocial.activerecord.backend.expression.objects import Index, Schema, Table
from rhosocial.activerecord.backend.expression.statements import (
    CreateIndexStatement,
    CreateSchemaStatement,
    CreateTableStatement,
    DropSchemaStatement,
    DropTableStatement,
    ReferentialAction,
)
from rhosocial.activerecord.backend.expression.types import (
    BooleanType,
    IntegerType,
    JsonBType,
    TextType,
    TimestampTzType,
    VarCharType,
)
from rhosocial.activerecord.backend.impl.postgres.expression.types import (
    PostgresSerialType,
)
from rhosocial.activerecord.backend.named_expression import resolve_named_expression
from rhosocial.activerecord.backend.options import ExecutionOptions
from rhosocial.activerecord.backend.schema import StatementType
from rhosocial.user.models.impl.postgres import schema as user_ddl
from rhosocial.user.models.identity.models import AsyncUser
from rhosocial.user.models.identity.password import AsyncPasswordAuth
from rhosocial.user.models.identity.profile import AsyncUserInfo
from rhosocial.user.models.identity.token import AsyncLocalToken

from ....config import get_schema_name
from ....models import Schedule

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rhosocial.activerecord.backend.expression.bases import SQLDialectBase
    from rhosocial.activerecord.backend.expression.types import DataType
    from rhosocial.activerecord.backend.impl.postgres.backend import (
        AsyncPostgresBackend,
    )

#: Read off the owning model rather than repeated here.  A table name that
#: exists in two places is a rename waiting to be half-applied, and the model is
#: what every query is rendered against, so the model is the authoritative side.
USERS_TABLE = AsyncUser.table_name()
USER_INFOS_TABLE = AsyncUserInfo.table_name()
PASSWORD_AUTHS_TABLE = AsyncPasswordAuth.table_name()
LOCAL_TOKENS_TABLE = AsyncLocalToken.table_name()
SCHEDULES_TABLE = Schedule.table_name()

#: Index names the library declares on the identity models.  They are read back
#: by its named query, which refuses a name the model does not declare, so a
#: rename in the library fails here instead of silently creating nothing.
USER_INFOS_STATUS_INDEX = "idx_user_infos_status"
LOCAL_TOKENS_USER_INDEX = "idx_local_tokens_user"

#: The identity tables, in the order their foreign keys require.
IDENTITY_TABLES = (
    USERS_TABLE,
    USER_INFOS_TABLE,
    PASSWORD_AUTHS_TABLE,
    LOCAL_TOKENS_TABLE,
)

#: Width of ``sm_schedules.user_id``.  A console ``sub`` and a local user id
#: rendered as text share this one column type; 64 leaves room for a UUID (36)
#: and for an issuer that names its subjects more verbosely than Keycloak does.
OWNER_KEY_LENGTH = 64


class SchemaQualification:
    """Resolve the schema one statement is qualified by.

    A caller that names a schema (a test rendering an unqualified variant, or a
    migration run by the backend CLI) gets exactly that; ``None`` means "the
    deployment's schema from :func:`~schedule_manager.config.get_schema_name`".
    One resolution point keeps the DDL and the runtime connection config
    agreeing on which schema this application owns.
    """

    @staticmethod
    def resolve(schema: str | None) -> str | None:
        """The named schema, else the deployment's own."""
        if schema is None:
            return get_schema_name() or None
        return schema or None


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
        table — which is exactly the distinction that renaming a table exposed.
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


# ── schema ───────────────────────────────────────────────────────────────────


def create_schema(dialect: SQLDialectBase, schema: str | None = None) -> CreateSchemaStatement:
    """``CREATE SCHEMA IF NOT EXISTS <schema>``."""
    return CreateSchemaStatement(
        dialect,
        Schema(dialect, SchemaQualification.resolve(schema)),
        if_not_exists=True,
    )


def drop_schema(dialect: SQLDialectBase, schema: str | None = None) -> DropSchemaStatement:
    """``DROP SCHEMA IF EXISTS <schema>``, without cascading outside it."""
    return DropSchemaStatement(
        dialect,
        Schema(dialect, SchemaQualification.resolve(schema)),
        if_exists=True,
        restrict=True,
    )


# ── identity rows (owned by rhosocial.user) ─────────────────────────────────


def create_users_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS <schema>.users`` from the library's definition."""
    return user_ddl.create_table(
        dialect, USERS_TABLE, if_not_exists=True, schema=SchemaQualification.resolve(schema)
    )


def create_user_infos_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS <schema>.user_infos`` (login name, status)."""
    return user_ddl.create_table(
        dialect,
        USER_INFOS_TABLE,
        if_not_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


def create_password_auths_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS <schema>.password_auths`` (scrypt credentials)."""
    return user_ddl.create_table(
        dialect,
        PASSWORD_AUTHS_TABLE,
        if_not_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


def create_local_tokens_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS <schema>.local_tokens`` (opaque MCP credentials)."""
    return user_ddl.create_table(
        dialect,
        LOCAL_TOKENS_TABLE,
        if_not_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


def create_user_infos_status_index(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateIndexStatement:
    """``CREATE INDEX IF NOT EXISTS idx_user_infos_status``."""
    return user_ddl.create_index(
        dialect,
        USER_INFOS_TABLE,
        USER_INFOS_STATUS_INDEX,
        if_not_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


def create_local_tokens_user_index(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateIndexStatement:
    """``CREATE INDEX IF NOT EXISTS idx_local_tokens_user``."""
    return user_ddl.create_index(
        dialect,
        LOCAL_TOKENS_TABLE,
        LOCAL_TOKENS_USER_INDEX,
        if_not_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


# ── this service's own row ──────────────────────────────────────────────────


def create_schedules_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS <schema>.sm_schedules``.

    ``user_id`` is the opaque text owner key — a token ``sub`` under a central
    authorization server, a local user id rendered as text in a standalone
    deployment — and deliberately carries **no** foreign key.  A console subject
    has no row in this database at all, so a reference would refuse every write,
    and a standalone account's key is text while ``users.id`` is an integer.
    """
    qualified = SchemaQualification.resolve(schema)
    return CreateTableStatement(
        dialect=dialect,
        table=ColumnClauses.table(SCHEDULES_TABLE, dialect, qualified),
        columns=[
            ColumnClauses.definition(
                dialect, Schedule.primary_key_columns()[0],
                PostgresSerialType(dialect), primary_key=True,
            ),
            ColumnClauses.definition(
                dialect, "user_id", VarCharType(dialect, length=OWNER_KEY_LENGTH),
                not_null=True,
            ),
            ColumnClauses.definition(
                dialect, "title", VarCharType(dialect, length=200), not_null=True
            ),
            ColumnClauses.definition(dialect, "description", TextType(dialect)),
            ColumnClauses.definition(
                dialect, "status", VarCharType(dialect, length=20),
                not_null=True, default="pending",
            ),
            ColumnClauses.definition(
                dialect, "priority", IntegerType(dialect), not_null=True, default=3
            ),
            ColumnClauses.definition(dialect, "start_time", TimestampTzType(dialect)),
            ColumnClauses.definition(dialect, "due_time", TimestampTzType(dialect)),
            ColumnClauses.definition(dialect, "completed_at", TimestampTzType(dialect)),
            ColumnClauses.definition(dialect, "location", VarCharType(dialect, length=200)),
            ColumnClauses.definition(dialect, "tags", JsonBType(dialect)),
            ColumnClauses.definition(dialect, "rrule", TextType(dialect)),
            ColumnClauses.definition(dialect, "rdate", JsonBType(dialect)),
            ColumnClauses.definition(dialect, "exdate", JsonBType(dialect)),
            ColumnClauses.definition(dialect, "uid", TextType(dialect)),
            ColumnClauses.definition(dialect, "timezone", VarCharType(dialect, length=64)),
            ColumnClauses.definition(
                dialect, "all_day", BooleanType(dialect), not_null=True, default=False
            ),
            ColumnClauses.definition(
                dialect, "floating", BooleanType(dialect), not_null=True, default=False
            ),
            ColumnClauses.definition(dialect, "organizer", JsonBType(dialect)),
            ColumnClauses.definition(dialect, "attendees", JsonBType(dialect)),
            ColumnClauses.definition(dialect, "alarms", JsonBType(dialect)),
            ColumnClauses.definition(
                dialect, "created_at", TimestampTzType(dialect), not_null=True
            ),
            ColumnClauses.definition(
                dialect, "updated_at", TimestampTzType(dialect), not_null=True
            ),
            ColumnClauses.definition(dialect, "deleted_at", TimestampTzType(dialect)),
        ],
        if_not_exists=True,
    )


def create_schedules_user_index(
    dialect: SQLDialectBase, schema: str | None = None
) -> CreateIndexStatement:
    """``CREATE INDEX IF NOT EXISTS ix_sm_schedules_user``."""
    return StatementClauses.create_index(
        dialect,
        f"ix_{SCHEDULES_TABLE}_user",
        SCHEDULES_TABLE,
        ["user_id"],
        schema=SchemaQualification.resolve(schema),
    )


# ── drops ───────────────────────────────────────────────────────────────────


def drop_schedules_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> DropTableStatement:
    """``DROP TABLE IF EXISTS <schema>.sm_schedules``."""
    return StatementClauses.drop_table(
        dialect, SCHEDULES_TABLE, SchemaQualification.resolve(schema)
    )


def drop_local_tokens_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> DropTableStatement:
    """``DROP TABLE IF EXISTS <schema>.local_tokens``."""
    return user_ddl.drop_table(
        dialect, LOCAL_TOKENS_TABLE, if_exists=True, schema=SchemaQualification.resolve(schema)
    )


def drop_password_auths_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> DropTableStatement:
    """``DROP TABLE IF EXISTS <schema>.password_auths``."""
    return user_ddl.drop_table(
        dialect,
        PASSWORD_AUTHS_TABLE,
        if_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


def drop_user_infos_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> DropTableStatement:
    """``DROP TABLE IF EXISTS <schema>.user_infos``."""
    return user_ddl.drop_table(
        dialect,
        USER_INFOS_TABLE,
        if_exists=True,
        schema=SchemaQualification.resolve(schema),
    )


def drop_users_table(
    dialect: SQLDialectBase, schema: str | None = None
) -> DropTableStatement:
    """``DROP TABLE IF EXISTS <schema>.users``."""
    return user_ddl.drop_table(
        dialect, USERS_TABLE, if_exists=True, schema=SchemaQualification.resolve(schema)
    )


#: The CREATE chain in dependency order, by the qualified name the resolver and
#: the CLI address each step by.  A referenced table is created before the one
#: pointing at it; indexes follow the tables they index.
CREATE_STATEMENTS: tuple[str, ...] = (
    f"{__name__}.create_schema",
    f"{__name__}.create_users_table",
    f"{__name__}.create_user_infos_table",
    f"{__name__}.create_password_auths_table",
    f"{__name__}.create_local_tokens_table",
    f"{__name__}.create_schedules_table",
    f"{__name__}.create_user_infos_status_index",
    f"{__name__}.create_local_tokens_user_index",
    f"{__name__}.create_schedules_user_index",
)

#: Children before parents, so no statement has to rely on ``CASCADE``.
DROP_STATEMENTS: tuple[str, ...] = (
    f"{__name__}.drop_schedules_table",
    f"{__name__}.drop_local_tokens_table",
    f"{__name__}.drop_password_auths_table",
    f"{__name__}.drop_user_infos_table",
    f"{__name__}.drop_users_table",
    f"{__name__}.drop_schema",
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
