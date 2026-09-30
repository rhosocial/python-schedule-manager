# tests/test_naming.py
"""Table names come from one configured prefix, not four literals."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")

#: One script, three values on stdout: prefix, schedule table, user table,
#: and the name the schema module derived.  Built by the subprocess because the
#: prefix is resolved once at import.
PROBE = """
from schedule_manager.tables import TABLES
from schedule_manager.models import Schedule, User
from schedule_manager.schema.schedules import TABLE_NAME
print(TABLES.prefix, Schedule.table_name(), User.table_name(), TABLE_NAME)
"""

INDEX_PROBE = """
from schedule_manager.tables import TABLES
print(TABLES.index("users", "username"))
"""


def _probe(script: str, prefix: str | None) -> list[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC
    if prefix is None:
        env.pop("SCHEDULE_TABLE_PREFIX", None)
    else:
        env["SCHEDULE_TABLE_PREFIX"] = prefix
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.split()


def test_the_default_prefix_keeps_the_existing_names() -> None:
    """A deployment that configures nothing must not change its schema."""
    assert _probe(PROBE, None) == [
        "sm",
        "sm_schedules",
        "sm_users",
        "sm_schedules",
    ]


def test_two_deployments_get_different_tables() -> None:
    """The reason the prefix is configuration at all.

    Two deployments sharing one PostgreSQL instance with a hardcoded prefix
    would either fail to create tables or, under IF NOT EXISTS, silently share
    schedules, principals and tokens -- so a revocation in one environment would
    take effect in the other.
    """
    dev = _probe(PROBE, "sm_dev")
    prod = _probe(PROBE, "sm_prod")

    assert dev[1] != prod[1], "table names must differ between deployments"
    assert dev[1] == "sm_dev_schedules"
    assert prod[1] == "sm_prod_schedules"


def test_the_schema_module_follows_the_model() -> None:
    """One source, so there is no second copy to fall out of step.

    ``schema.schedules.TABLE_NAME`` is derived from the model.  Were it a
    literal instead, changing the prefix would create one table and have the DDL
    build another, and the mismatch would surface only as a missing table at the
    first query.
    """
    values = _probe(PROBE, "sm_dev")
    assert values[1] == values[3] == "sm_dev_schedules"


def test_a_bad_prefix_is_refused_at_import() -> None:
    """Import time, with the name in the message -- not the first query."""
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC
    env["SCHEDULE_TABLE_PREFIX"] = "9bad"
    result = subprocess.run(
        [sys.executable, "-c", "import schedule_manager.tables"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        check=False,
    )
    assert result.returncode != 0
    assert "not a bare SQL identifier" in result.stderr


def test_index_names_are_namespaced_too() -> None:
    """PostgreSQL keeps every index in one schema-wide namespace.

    A shared index name does not merely clash: it takes down the second
    deployment's CREATE TABLE mid-deploy, surfacing as a startup crash in
    whichever one happened to run second.
    """
    assert _probe(INDEX_PROBE, "sm_a") == ["idx_sm_a_users_username"]
    assert _probe(INDEX_PROBE, "sm_b") == ["idx_sm_b_users_username"]