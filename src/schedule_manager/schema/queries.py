# src/schedule_manager/schema/queries.py
"""Named DDL definitions for the schedule-manager PostgreSQL schema.

Every statement this service needs is one plain function here: it takes the
PostgreSQL dialect and returns the typed DDL statement built on that dialect,
so it is executable by name through the backend CLI::

    python -m rhosocial.activerecord.backend.impl.postgres named-migration \
        schedule_manager.schema.migrations.CreateSchema

These functions are the only place the schema is written down.
``schema/__init__`` orders them, ``schema/migrations.py`` applies them, and the
offline tests render the same objects, so a column cannot be added here and
missing from one of the other two.

**The identity tables are not defined here.**  ``users``, ``user_infos``,
``password_auths`` and ``local_tokens`` belong to :mod:`rhosocial.user`, which
publishes their definitions as its own named queries
(:mod:`rhosocial.user.ddl.queries`).  Each function below delegates to that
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

from typing import TYPE_CHECKING

from rhosocial.activerecord.backend.expression.objects import Schema
from rhosocial.activerecord.backend.expression.statements import (
    CreateIndexStatement,
    CreateSchemaStatement,
    CreateTableStatement,
    DropSchemaStatement,
    DropTableStatement,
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
from rhosocial.user.ddl import queries as user_ddl
from rhosocial.user.identity.models import AsyncUser
from rhosocial.user.identity.password import AsyncPasswordAuth
from rhosocial.user.identity.profile import AsyncUserInfo
from rhosocial.user.identity.token import AsyncLocalToken

from ..config import get_schema_name
from ..models import Schedule
from ._column import ColumnClauses, StatementClauses

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rhosocial.activerecord.backend.expression.bases import SQLDialectBase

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
