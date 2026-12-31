# src/schedule_manager/models/impl/postgres/migration.py
"""Provisioning migration for the schedule-manager schema.

The statements are the named queries in
:mod:`schedule_manager.models.impl.postgres.schema`; this module only orders
them.  The backend CLI applies it, so the deploy step never issues DDL from the
application itself::

    python -m rhosocial.activerecord.backend.impl.postgres named-migration \
        schedule_manager.models.impl.postgres.migration.CreateSchema --direction up

``up`` and ``down`` are idempotent by construction: every CREATE is
``IF NOT EXISTS`` and every DROP is ``IF EXISTS``, which is the whole reason
this project has no migration history table.
"""

from __future__ import annotations

from rhosocial.activerecord.backend.migration import MigrationContext, NamedMigration
from rhosocial.activerecord.backend.named_expression import resolve_named_expression

from .schema import CREATE_STATEMENTS, DROP_STATEMENTS


class CreateSchema(NamedMigration):
    """Apply every CREATE named query, in dependency order."""

    version = "v001_create_schema"

    def up(self, ctx: MigrationContext) -> None:
        self.apply_steps(ctx, CREATE_STATEMENTS)

    def down(self, ctx: MigrationContext) -> None:
        self.apply_steps(ctx, DROP_STATEMENTS)

    @staticmethod
    def apply_steps(ctx: MigrationContext, steps: tuple[str, ...]) -> None:
        """Resolve each named query and apply it as DDL.

        Resolution goes through the resolver rather than a direct import, so the
        qualified names this migration carries are exactly the ones the CLI and
        the tests use — a renamed function fails here instead of being applied
        twice.
        """
        ctx.apply(
            tuple(resolve_named_expression(fqn, ctx.dialect) for fqn in steps)
        )
