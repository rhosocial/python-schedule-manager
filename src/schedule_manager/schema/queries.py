# src/schedule_manager/schema/queries.py
"""Named DDL definitions for the schedule-manager PostgreSQL schema.

Every statement this service needs is one plain function here: it takes the
PostgreSQL dialect and returns the typed DDL statement built on that dialect,
so it is executable by name through the backend CLI::

    python -m rhosocial.activerecord.backend.impl.postgres named-expression \
        schedule_manager.schema.queries --list

These functions are the only place the schema is written down.
``schema/__init__`` orders them, ``schema/migrations.py`` applies them, and the
offline tests render the same objects, so a column cannot be added here and
missing from one of the other two.

Everything is ``IF NOT EXISTS``.  There is no migration path: the DDL is the
schema, and a database carrying an older shape is not something this project
upgrades in place.

Order matters: foreign keys are declared inline, so a referenced table has to
exist before the one pointing at it.  ``CREATE_STATEMENTS`` and
``DROP_STATEMENTS`` below are that order, and the reverse of it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rhosocial.activerecord.backend.expression import (
    CreateIndexStatement,
    CreateTableStatement,
    DropTableStatement,
    TableConstraint,
    TablePrimaryKeyConstraint,
)
from rhosocial.activerecord.backend.expression.statements import ReferentialAction
from rhosocial.activerecord.backend.expression.types import (
    BooleanType,
    CharType,
    IntegerType,
    JsonBType,
    TextType,
    TimestampTzType,
    VarCharType,
)
from rhosocial.activerecord.backend.impl.postgres.expression.types import (
    PostgresSerialType,
)

from ..models import ApiToken, ApiTokenScope, Schedule, User
from ._column import ColumnClauses, StatementClauses

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rhosocial.activerecord.backend.expression.bases import SQLDialectBase

#: Read off the models rather than repeated here.  A table name that exists in
#: two places is a rename waiting to be half-applied, and the model is what
#: every query is rendered against, so the model is the authoritative side.
USERS_TABLE = User.table_name()
TOKENS_TABLE = ApiToken.table_name()
SCOPES_TABLE = ApiTokenScope.table_name()
SCHEDULES_TABLE = Schedule.table_name()

#: Width of every owner-key column (``sm_users.id``, ``sm_api_tokens.user_id``,
#: ``sm_schedules.user_id``).  One constant, because the three must agree or a
#: foreign key would compare values the other column cannot hold.  64 leaves
#: room for a UUID (36) and for an issuer that names its subjects more
#: verbosely than Keycloak does.
OWNER_KEY_LENGTH = 64


def create_users_table(dialect: "SQLDialectBase") -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS sm_users``.

    ``id`` is ``VARCHAR(64)``, not a serial: the same text key is what every
    user-scoped column holds, so a Keycloak ``sub`` (36 characters) and a
    locally minted UUID share one column type across both identity systems.
    ``username`` is ``UNIQUE`` because a token resolves to an account through
    it, and two accounts sharing a handle would make ``resolve_token``
    ambiguous.  The constraint is emitted anonymously: PostgreSQL names it from
    the table, which is what keeps it unique when this database hosts another
    service's tables.
    """
    return CreateTableStatement(
        dialect=dialect,
        table=ColumnClauses.table(USERS_TABLE, dialect),
        columns=[
            ColumnClauses.definition(
                dialect, "id", VarCharType(dialect, length=OWNER_KEY_LENGTH),
                primary_key=True, not_null=True,
            ),
            ColumnClauses.definition(
                dialect, "username", VarCharType(dialect, length=64),
                not_null=True, unique=True,
            ),
            ColumnClauses.definition(
                dialect, "is_active", BooleanType(dialect),
                not_null=True, default=True,
            ),
            ColumnClauses.definition(
                dialect, "created_at", TimestampTzType(dialect), not_null=True
            ),
            ColumnClauses.definition(
                dialect, "updated_at", TimestampTzType(dialect), not_null=True
            ),
        ],
        if_not_exists=True,
    )


def create_tokens_table(dialect: "SQLDialectBase") -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS sm_api_tokens``.

    ``user_id`` is the same text owner key as every other user-scoped column,
    and ``RESTRICT``: the token is a credential with its own life, and deleting
    a user must not silently destroy it.
    """
    return CreateTableStatement(
        dialect=dialect,
        table=ColumnClauses.table(TOKENS_TABLE, dialect),
        columns=[
            ColumnClauses.definition(
                dialect, "id", PostgresSerialType(dialect), primary_key=True
            ),
            ColumnClauses.definition(
                dialect, "user_id", VarCharType(dialect, length=OWNER_KEY_LENGTH),
                not_null=True,
                references=(USERS_TABLE, "id"),
                on_delete=ReferentialAction.RESTRICT,
            ),
            ColumnClauses.definition(
                dialect, "token_hash", CharType(dialect, length=64),
                not_null=True, unique=True,
            ),
            ColumnClauses.definition(dialect, "label", VarCharType(dialect, length=64)),
            ColumnClauses.definition(dialect, "expires_at", TimestampTzType(dialect)),
            ColumnClauses.definition(dialect, "revoked_at", TimestampTzType(dialect)),
            ColumnClauses.definition(
                dialect, "created_at", TimestampTzType(dialect), not_null=True
            ),
            ColumnClauses.definition(
                dialect, "updated_at", TimestampTzType(dialect), not_null=True
            ),
        ],
        if_not_exists=True,
    )


def create_token_scopes_table(dialect: "SQLDialectBase") -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS sm_api_token_scopes``.

    ``api_token_id`` is ``CASCADE``: the scope rows are a child collection with
    no independent meaning, so they are garbage once the token is gone.

    The composite primary key is the one constraint in this schema whose name
    reaches the SQL.  It is derived from the table, because constraint names
    share one namespace with index names and a name written out by hand outlives
    the table it belongs to — keeping the old one blocked ``CREATE TABLE`` on the
    renamed table with "relation already exists".
    """
    return CreateTableStatement(
        dialect=dialect,
        table=ColumnClauses.table(SCOPES_TABLE, dialect),
        columns=[
            ColumnClauses.definition(
                dialect, "api_token_id", IntegerType(dialect),
                not_null=True,
                references=(TOKENS_TABLE, "id"),
                on_delete=ReferentialAction.CASCADE,
            ),
            ColumnClauses.definition(
                dialect, "scope", VarCharType(dialect, length=64), not_null=True
            ),
        ],
        table_constraints=[
            TableConstraint(
                dialect,
                branch=TablePrimaryKeyConstraint(dialect, ["api_token_id", "scope"]),
                name=f"pk_{SCOPES_TABLE}",
            )
        ],
        if_not_exists=True,
    )


def create_schedules_table(dialect: "SQLDialectBase") -> CreateTableStatement:
    """``CREATE TABLE IF NOT EXISTS sm_schedules``.

    ``user_id`` is the opaque text owner key (a token ``sub`` or a local UUID)
    and deliberately carries **no** foreign key to ``sm_users``.  Under a central
    authorization server the owner is an identity this service keeps no row
    for, so a reference would refuse every write; under the local system the
    key is still an account's ``id``, and attribution survives because
    ``close_account`` deactivates rather than deletes.
    """
    return CreateTableStatement(
        dialect=dialect,
        table=ColumnClauses.table(SCHEDULES_TABLE, dialect),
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


def create_tokens_user_index(dialect: "SQLDialectBase") -> CreateIndexStatement:
    """``CREATE INDEX IF NOT EXISTS ix_sm_api_tokens_user``."""
    return StatementClauses.create_index(
        dialect, f"ix_{TOKENS_TABLE}_user", TOKENS_TABLE, ["user_id"]
    )


def create_token_scopes_scope_index(dialect: "SQLDialectBase") -> CreateIndexStatement:
    """``CREATE INDEX IF NOT EXISTS ix_sm_api_token_scopes_scope``."""
    return StatementClauses.create_index(
        dialect, f"ix_{SCOPES_TABLE}_scope", SCOPES_TABLE, ["scope"]
    )


def create_schedules_user_index(dialect: "SQLDialectBase") -> CreateIndexStatement:
    """``CREATE INDEX IF NOT EXISTS ix_sm_schedules_user``."""
    return StatementClauses.create_index(
        dialect, f"ix_{SCHEDULES_TABLE}_user", SCHEDULES_TABLE, ["user_id"]
    )


def drop_users_table(dialect: "SQLDialectBase") -> DropTableStatement:
    """``DROP TABLE IF EXISTS sm_users``."""
    return StatementClauses.drop_table(dialect, USERS_TABLE)


def drop_tokens_table(dialect: "SQLDialectBase") -> DropTableStatement:
    """``DROP TABLE IF EXISTS sm_api_tokens``."""
    return StatementClauses.drop_table(dialect, TOKENS_TABLE)


def drop_token_scopes_table(dialect: "SQLDialectBase") -> DropTableStatement:
    """``DROP TABLE IF EXISTS sm_api_token_scopes``."""
    return StatementClauses.drop_table(dialect, SCOPES_TABLE)


def drop_schedules_table(dialect: "SQLDialectBase") -> DropTableStatement:
    """``DROP TABLE IF EXISTS sm_schedules``."""
    return StatementClauses.drop_table(dialect, SCHEDULES_TABLE)


#: The CREATE chain in dependency order, by the qualified name the resolver and
#: the CLI address each step by.  A referenced table is created before the one
#: pointing at it; indexes follow the tables they index.
CREATE_STATEMENTS: tuple[str, ...] = (
    f"{__name__}.create_users_table",
    f"{__name__}.create_tokens_table",
    f"{__name__}.create_token_scopes_table",
    f"{__name__}.create_schedules_table",
    f"{__name__}.create_tokens_user_index",
    f"{__name__}.create_token_scopes_scope_index",
    f"{__name__}.create_schedules_user_index",
)

#: Children before parents, so no statement has to rely on ``CASCADE``.
DROP_STATEMENTS: tuple[str, ...] = (
    f"{__name__}.drop_schedules_table",
    f"{__name__}.drop_token_scopes_table",
    f"{__name__}.drop_tokens_table",
    f"{__name__}.drop_users_table",
)
