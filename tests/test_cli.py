"""CLI end-to-end tests.  Each case runs the real subprocess and checks the
JSON envelope, the exit code, and — for the isolation cases — that the database
really did not change.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from rhosocial.user.app.local.auth import (
    list_user_access_tokens_async,
    revoke_access_token_async,
)
from rhosocial.user.app.local.profile import update_identity_async

VENV_PYTHON = sys.executable


@pytest.fixture
async def account(tables, accounts):
    return await accounts.open_account("cli-user", label="cli")


def _run(*args: str, token: str | None = None, expect_exit: int = 0, env_extra=None):
    env = dict(os.environ)
    env.pop("SCHEDULE_TOKEN", None)
    env.pop("SCHEDULE_TOKEN_FILE", None)
    if token is not None:
        env["SCHEDULE_TOKEN"] = token
    if env_extra:
        env.update(env_extra)
    # The subprocess must reach the same database as the fixture, including
    # when the coordinates came from .env rather than the process environment.
    from schedule_manager.config import get_db_config

    database = get_db_config()
    env.update(
        {
            "SCHEDULE_DB_HOST": database.host,
            "SCHEDULE_DB_PORT": str(database.port),
            "SCHEDULE_DB_NAME": database.database,
            "SCHEDULE_DB_USER": database.username,
            "SCHEDULE_DB_PASSWORD": database.password,
        }
    )
    result = subprocess.run(
        [VENV_PYTHON, "-m", "schedule_manager.cli", *args],
        capture_output=True,
        text=True,
        # Generous, and measured rather than guessed: importing the CLI's
        # dependency tree costs about 12s in this environment, so a test that
        # drives five commands pays it five times.  The previous 60s budget was
        # the first thing to run out, and the failure read as a hang.
        timeout=180,
        env=env,
    )
    if result.returncode != expect_exit:
        print(f"STDOUT: {result.stdout}", file=sys.stderr)
        print(f"STDERR: {result.stderr}", file=sys.stderr)
    assert (
        result.returncode == expect_exit
    ), f"exit={result.returncode}, stderr={result.stderr}"
    return json.loads(result.stdout) if result.stdout.strip() else {}


# ── Authentication ───────────────────────────────────────────────────────────


class TestAuthentication:
    def test_describe_needs_no_token(self, tables):
        data = _run("--describe")
        assert data["name"] == "schedule-manager"
        assert "authentication" in data
        assert "41" in data["exit_codes"]

    def test_missing_token_is_rejected(self, tables):
        data = _run("list", expect_exit=41)
        assert data["status"] == "error"
        assert data["error"]["code"] == "UNAUTHENTICATED"

    def test_unknown_token_is_rejected(self, tables):
        data = _run("list", token="sm_nope", expect_exit=41)
        assert data["error"]["code"] == "UNAUTHENTICATED"

    def test_empty_token_is_rejected(self, tables):
        data = _run("list", token="   ", expect_exit=41)
        assert data["error"]["code"] == "UNAUTHENTICATED"

    def test_token_flag_works(self, tables, account):
        user, token = account
        data = _run("--token", token, "whoami")
        assert data["status"] == "ok"
        assert data["data"]["subject"] == str(user.id)

    async def test_revoked_token_is_rejected(self, tables, account):
        user, token = account
        record = (await list_user_access_tokens_async(user.id))[0]
        await revoke_access_token_async(record.id, user_id=user.id)
        data = _run("list", token=token, expect_exit=41)
        assert data["error"]["code"] == "UNAUTHENTICATED"

    async def test_deactivated_account_is_forbidden(self, tables, account):
        user, token = account
        await update_identity_async(user, status="disabled")
        data = _run("list", token=token, expect_exit=41)
        assert data["status"] == "error"

    def test_token_file_is_read(self, tables, account, tmp_path):
        user, token = account
        path = tmp_path / "token"
        path.write_text(token, encoding="utf-8")
        data = _run(
            "whoami", expect_exit=0, env_extra={"SCHEDULE_TOKEN_FILE": str(path)}
        )
        assert data["data"]["subject"] == str(user.id)

    def test_token_file_precedence(self, tables, account, tmp_path):
        user, token = account
        path = tmp_path / "token"
        path.write_text(token, encoding="utf-8")
        data = _run(
            "whoami",
            token="sm_wrong",
            env_extra={"SCHEDULE_TOKEN_FILE": str(path)},
        )
        assert data["data"]["subject"] == str(user.id)

    def test_missing_token_file_is_reported(self, tables):
        data = _run(
            "list", expect_exit=1, env_extra={"SCHEDULE_TOKEN_FILE": "/nonexistent/tok"}
        )
        assert data["error"]["code"] == "CONFIG_ERROR"
        assert "SCHEDULE_TOKEN_FILE" in data["error"]["message"]


# ── Business commands ────────────────────────────────────────────────────────


class TestCommands:
    def test_whoami(self, tables, account):
        user, token = account
        data = _run("whoami", token=token)
        assert data["data"]["user_id"] == user.id
        assert data["data"]["subject"] == str(user.id)
        assert "schedule.schedules:read" in data["data"]["scopes"]
        assert data["data"]["available_scopes"] == [
            "schedule.schedules:read",
            "schedule.schedules:write",
        ]

    def test_create_and_get(self, tables, account):
        _user, token = account
        created = _run("create", "--title", "CLI Test", "--priority", "2", token=token)
        assert created["status"] == "ok"
        sid = created["data"]["id"]

        got = _run("get", "--id", str(sid), token=token)
        assert got["data"]["title"] == "CLI Test"
        assert got["data"]["priority"] == 2

    def test_create_validation_error(self, tables, account):
        _user, token = account
        data = _run("create", "--title", "", token=token, expect_exit=40)
        assert data["error"]["code"] == "VALIDATION_ERROR"

    def test_get_not_found(self, tables, account):
        _user, token = account
        data = _run("get", "--id", "999999", token=token, expect_exit=20)
        assert data["error"]["code"] == "NOT_FOUND"

    def test_list_and_search(self, tables, account):
        _user, token = account
        _run("create", "--title", "List Item", token=token)
        listed = _run("list", token=token)
        assert listed["data"]["total"] >= 1
        found = _run("search", "--keyword", "List Item", token=token)
        # search reports has_more rather than a count; asserting on the page is
        # what the caller can actually rely on.
        assert len(found["data"]["items"]) >= 1
        assert found["data"]["has_more"] is False

    def test_update_and_complete(self, tables, account):
        _user, token = account
        sid = _run("create", "--title", "Toggle", token=token)["data"]["id"]
        updated = _run("update", "--id", str(sid), "--title", "Renamed", token=token)
        assert updated["data"]["title"] == "Renamed"
        done = _run("complete", "--id", str(sid), token=token)
        assert done["data"]["status"] == "completed"

    def test_delete(self, tables, account):
        _user, token = account
        sid = _run("create", "--title", "Bye", token=token)["data"]["id"]
        out = _run("delete", "--id", str(sid), token=token)
        assert out["data"]["deleted"]["id"] == sid
        _run("get", "--id", str(sid), token=token, expect_exit=20)

    def test_dry_run(self, tables, account):
        _user, token = account
        data = _run("create", "--title", "Dry", "--dry-run", token=token)
        assert data["data"]["dry_run"] is True

    def test_human_output(self, tables, account):
        _user, token = account
        result = subprocess.run(
            [VENV_PYTHON, "-m", "schedule_manager.cli", "--human", "whoami"],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "SCHEDULE_TOKEN": token},
        )
        assert result.returncode == 0
        assert "subject:" in result.stdout


# ── Isolation through the CLI ────────────────────────────────────────────────


class TestCLIIsolation:
    @pytest.fixture
    async def two_accounts(self, tables, accounts):
        alice, alice_token = await accounts.open_account("alice", label="a")
        bob, bob_token = await accounts.open_account("bob", label="b")
        return alice, alice_token, bob, bob_token

    def test_list_is_scoped(self, tables, two_accounts):
        _alice, alice_token, _bob, bob_token = two_accounts
        _run("create", "--title", "alice secret", token=alice_token)
        listed = _run("list", token=bob_token)
        assert listed["data"]["total"] == 0

    def test_cross_user_get_is_not_found(self, tables, two_accounts):
        _alice, alice_token, _bob, bob_token = two_accounts
        sid = _run("create", "--title", "alice secret", token=alice_token)["data"]["id"]
        data = _run("get", "--id", str(sid), token=bob_token, expect_exit=20)
        assert data["error"]["code"] == "NOT_FOUND"

    def test_cross_user_update_leaves_the_row_alone(self, tables, two_accounts):
        _alice, alice_token, _bob, bob_token = two_accounts
        sid = _run("create", "--title", "alice secret", token=alice_token)["data"]["id"]
        _run(
            "update",
            "--id",
            str(sid),
            "--title",
            "hijacked",
            token=bob_token,
            expect_exit=20,
        )
        got = _run("get", "--id", str(sid), token=alice_token)
        assert got["data"]["title"] == "alice secret"

    def test_cross_user_delete_leaves_the_row_alone(self, tables, two_accounts):
        _alice, alice_token, _bob, bob_token = two_accounts
        sid = _run("create", "--title", "alice secret", token=alice_token)["data"]["id"]
        _run("delete", "--id", str(sid), token=bob_token, expect_exit=20)
        assert _run("get", "--id", str(sid), token=alice_token)["status"] == "ok"

    def test_search_does_not_leak(self, tables, two_accounts):
        _alice, alice_token, _bob, bob_token = two_accounts
        _run("create", "--title", "confidential", token=alice_token)
        found = _run("search", "--keyword", "confidential", token=bob_token)
        assert found["data"]["items"] == []
        assert found["data"]["has_more"] is False
