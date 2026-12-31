"""Shared fixtures.

Two database modes, deliberately separate:

* **offline** — an ``AsyncPostgresBackend`` constructed but never connected, with
  the dialect version pinned.  Enough to render SQL and exercise validation, so
  the isolation contract can be asserted without a database.
* **live** — a real PostgreSQL connection.  Skipped, not failed, when the host is
  unreachable, so the offline suite stays runnable anywhere.

The standalone identity flow is exercised end to end on an in-memory SQLite
database (``tests/test_local_identity.py``): it is a *test* backend, not a
deployment one — ``rhosocial-activerecord-postgres`` remains the only supported
production backend — but it lets the library's real password, session and token
code run without a network.
"""

from __future__ import annotations

import os

import pytest
from rhosocial.activerecord.backend.impl.postgres.backend import AsyncPostgresBackend
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig
from rhosocial.user.models.identity.models import AsyncUser
from rhosocial.user.models.identity.password import AsyncPasswordAuth
from rhosocial.user.models.identity.profile import AsyncUserInfo
from rhosocial.user.models.identity.token import AsyncLocalToken

from schedule_manager.config import get_db_config
from schedule_manager.models import Schedule

#: A session secret the whole offline suite shares: the standalone assembly
#: builds its sign-in surface on first use, so a test that drives the app needs
#: one configured.  Never a deployment value — tests only.
os.environ.setdefault(
    "RHOSOCIAL_SCHEDULE_LOGIN_SESSION_SECRET", "offline-test-session-secret"
)
os.environ.setdefault("RHOSOCIAL_SCHEDULE_POOL_MIN", "0")

FAKE_CONNECTION = PostgresConnectionConfig(
    host="127.0.0.1", port=1, database="offline", username="offline", password="offline"
)

#: This service's own row plus the identity rows it reads on the request path.
MODELS = (Schedule, AsyncUser, AsyncUserInfo, AsyncPasswordAuth, AsyncLocalToken)


@pytest.fixture
def offline_backend() -> AsyncPostgresBackend:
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
    import socket

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@pytest.fixture(scope="session")
def db_config() -> PostgresConnectionConfig:
    """A live PostgreSQL connection, or a skip.

    Missing configuration is a skip too: the offline suite must stay runnable
    anywhere, and a checkout without database credentials is the normal case
    for a reader who only wants the contract tests.
    """
    from rhosocial.activerecord.backend.errors import DatabaseError

    try:
        config = get_db_config()
    except DatabaseError as exc:
        pytest.skip(f"no PostgreSQL configuration: {exc}")
    if not _reachable(config.host, config.port):
        pytest.skip(f"PostgreSQL at {config.host}:{config.port} is unreachable")
    return config


@pytest.fixture
async def tables(db_config):
    """Create every table for one test, then drop them, on a pooled connection.

    Drops before creating, not just after: a table left over from an earlier
    schema would survive ``CREATE TABLE IF NOT EXISTS`` and then break the
    ``user_id`` index.
    """
    from schedule_manager.db import close_pool, connection, create_pool
    from schedule_manager.models.impl.postgres import create_all, drop_all

    pool = await create_pool(db_config)
    try:
        async with connection(pool) as backend:
            await drop_all(backend)
            await create_all(backend)
            try:
                yield backend
            finally:
                await drop_all(backend)
    finally:
        await close_pool(pool)


@pytest.fixture
def as_user():
    """Bind an identity for one test: ``with as_user("5"): ...``.

    A text owner key, which is what both identity systems produce: a console
    ``sub`` or a local user id rendered as text.
    """
    from contextlib import contextmanager

    from schedule_manager.identity import reset_cli_identity, set_cli_principal

    class _Principal:
        def __init__(self, subject: str) -> None:
            self.subject = subject
            self.scopes = frozenset()
            self.claims = {}
            self.client_id = "self"
            self.expires_at = None

    @contextmanager
    def _bind(user_id):
        tokens = set_cli_principal(_Principal(str(user_id)), "local-test")
        try:
            yield user_id
        finally:
            reset_cli_identity(tokens)

    return _bind
