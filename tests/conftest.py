"""Shared fixtures.

Two database modes, deliberately separate:

* **offline** -- an ``AsyncPostgresBackend`` constructed but never connected,
  with the dialect version pinned.  Enough to render SQL and exercise
  validation, so the isolation contract can be asserted without a database.
* **live** -- a real PostgreSQL connection.  Skipped, not failed, when the host
  is unreachable, so the offline suite stays runnable anywhere.

Identity is the deployment's identity system now.  The live fixture creates the
identity application's schema in the same database (the default identity
connection reuses the schedule connection) and hands tests an account factory
that mints real users and access tokens through ``rhosocial-user``.
"""

from __future__ import annotations

import os
import socket
from typing import AsyncIterator, Iterator

import pytest
from rhosocial.activerecord.backend.impl.postgres.backend import AsyncPostgresBackend
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig
from rhosocial.user.app.local.bootstrap import ASYNC_MODELS
from rhosocial.user.app.local.migrations import run_migrations_async
from rhosocial.user.schema import drop_all_async

from schedule_manager.config import get_db_config
from schedule_manager.models import Schedule

os.environ.setdefault("SCHEDULE_POOL_MIN", "0")

FAKE_CONNECTION = PostgresConnectionConfig(
    host="127.0.0.1", port=1, database="offline", username="offline", password="offline"
)

MODELS = (Schedule,)


@pytest.fixture
def offline_backend() -> Iterator[AsyncPostgresBackend]:
    """A dialect-only backend, attached for the duration of one test."""
    backend = AsyncPostgresBackend(connection_config=FAKE_CONNECTION)
    backend.dialect._version = (16, 0, 0)
    saved = {model: model.__backend__ for model in MODELS}
    for model in MODELS:
        model.__backend__ = backend
    try:
        yield backend
    finally:
        for model, previous in saved.items():
            model.__backend__ = previous


def _reachable(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@pytest.fixture(scope="session")
def db_config() -> PostgresConnectionConfig:
    config = get_db_config()
    if not _reachable(config.host, config.port):
        pytest.skip(f"PostgreSQL at {config.host}:{config.port} is unreachable")
    return config


@pytest.fixture
async def tables(db_config) -> AsyncIterator[AsyncPostgresBackend]:
    """Create both schemas for one test, then drop them.

    Drops before creating, not just after: a table left over from an earlier
    schema would survive ``CREATE TABLE IF NOT EXISTS``.
    """
    from schedule_manager.db import close_pool, connection, create_pool
    from schedule_manager.schema import create_all, drop_all

    pool = await create_pool(db_config)
    try:
        async with connection(pool) as backend:
            for model in ASYNC_MODELS:
                model.__backend__ = backend
            try:
                await drop_all(backend)
                await drop_all_async(backend)
                await create_all(backend)
                await run_migrations_async(backend)
                yield backend
            finally:
                await drop_all(backend)
                await drop_all_async(backend)
                for model in ASYNC_MODELS:
                    model.__backend__ = None
    finally:
        await close_pool(pool)


class Accounts:
    """Mint real identity rows through the bundled identity application."""

    async def open_account(
        self,
        username: str,
        *,
        scopes=None,
        password: str = "account password",
        label: str | None = None,
        expires_at=None,
    ):
        """Create a user with a password and one access token.

        Returns ``(user, plaintext_token)``, the shape the old local user model
        had, so tests keep reading naturally.
        """
        from rhosocial.user.app.local.auth import create_access_token_async
        from rhosocial.user.app.local.profile import create_user_async
        from rhosocial.user.identity.password import set_password_async

        from schedule_manager.scopes import SCOPES

        user = await create_user_async(
            username, f"{username}@example.io", display_name=username
        )
        await set_password_async(user, password)
        issued = await create_access_token_async(
            user,
            label or f"{username}-token",
            scopes=SCOPES if scopes is None else scopes,
        )
        return user, issued.raw_token


@pytest.fixture
def accounts() -> Accounts:
    return Accounts()


@pytest.fixture
def as_user():
    """Bind an identity for one test: ``with as_user(3): ...``."""
    from contextlib import contextmanager

    from schedule_manager.identity import reset_cli_subject, set_cli_subject

    @contextmanager
    def _bind(user_id: int):
        token = set_cli_subject(str(user_id), "sm_test")
        try:
            yield user_id
        finally:
            reset_cli_subject(token)

    return _bind
