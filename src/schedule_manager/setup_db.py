# src/schedule_manager/setup_db.py
"""Database schema setup.  Run as: ``schedule-manager-setup-db``.

The schema is the named queries in
:mod:`schedule_manager.models.impl.postgres.schema`, applied in order by
:mod:`schedule_manager.models.impl.postgres.migration`; this script supplies the
connection and hands the work to the PostgreSQL backend CLI.  It does not render
or execute DDL itself, so the deploy step and an operator running the CLI by hand
do exactly the same thing.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any

from .config import (
    configure_logging,
    get_child_environment,
    get_db_config,
    get_identity_config,
)


class SchemaDeploy:
    """Apply this service's named migrations through the backend CLI."""

    #: The backend whose dialect the named queries are written for.
    BACKEND = "rhosocial.activerecord.backend.impl.postgres"

    #: The named migration that applies ``CREATE_STATEMENTS`` in order.
    MIGRATION = "schedule_manager.models.impl.postgres.migration.CreateSchema"

    @staticmethod
    def environment(config: Any) -> dict[str, str]:
        """The CLI's connection variables, from this service's configuration.

        Passed through the environment rather than ``--password``: an argument
        is visible in the process list and in shell history, and the CLI already
        reads these names.
        """
        return {
            "POSTGRES_HOST": config.host,
            "POSTGRES_PORT": str(config.port),
            "POSTGRES_DATABASE": config.database,
            "POSTGRES_USER": config.username,
            "POSTGRES_PASSWORD": config.password,
        }

    def run(self, direction: str = "up") -> None:
        """Invoke ``named-migration`` for this service's provisioning step."""
        config = get_db_config()
        argv = [
            sys.executable,
            "-m",
            self.BACKEND,
            "named-migration",
            self.MIGRATION,
            "--direction",
            direction,
        ]
        subprocess.run(
            argv,
            # The child inherits this process's environment, with the connection
            # values resolved (and validated) by this service layered on top.
            env=get_child_environment(self.environment(config)),
            check=True,
        )


def main() -> None:
    configure_logging()
    try:
        SchemaDeploy().run()
        print("Schema ensured.  See the CLI output above for the applied steps.")
        if get_identity_config().is_agentplane:
            print(
                "Accounts and tokens come from the central identity system; the "
                "'user' / 'token' commands are not used in this mode."
            )
        else:
            print(
                "Next: schedule-manager user create --username <name> --password <secret>   "
                "(then: schedule-manager token issue --user <id>)"
            )
    except subprocess.CalledProcessError as exc:
        print(
            f"schedule-manager-setup-db failed: the backend CLI exited {exc.returncode}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
