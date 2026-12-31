"""Backend wiring: one connection pool, one transaction scope per task.

Two problems this solves.

**``Model.configure()`` is per-class.** Each call constructs a new backend
instance and opens its own connection, so configuring four models yields four
connections and a transaction opened through one model does not cover
statements issued through another — they sit on different sessions and cannot
see each other's uncommitted work.

**A single shared connection is not enough either.** A public server handles
concurrent requests; one connection would interleave them and their transactions
would collide.

The answer is ``AsyncBackendPool``. ``pool.connection()`` acquires a backend for
the current task and publishes it on a ContextVar, and ``Model.backend()``
resolves that ContextVar *before* falling back to ``__backend__``
(``base/base.py:806-822``). So inside the context every model — ``Schedule``
and the ``rhosocial.user`` identity rows — resolves to the same connection,
different tasks get different connections, and the whole scope is released on
exit.

``Model.__backend__`` is still populated as the fallback for code that runs
outside any pool context (``setup_db``, mostly).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from rhosocial.activerecord.backend.impl.postgres.backend import AsyncPostgresBackend
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig
from rhosocial.activerecord.connection.pool import AsyncBackendPool, PoolConfig
from rhosocial.activerecord.connection.pool import (
    get_current_async_pool as _current_pool,
)
from rhosocial.user.models.identity.models import AsyncUser
from rhosocial.user.models.identity.password import AsyncPasswordAuth
from rhosocial.user.models.identity.profile import AsyncUserInfo
from rhosocial.user.models.identity.token import AsyncLocalToken

from .config import PoolConfigValues, get_db_config, get_pool_config
from .models import Schedule

#: The model classes every connection scope binds.  ``Schedule`` is this
#: service's own row; the identity rows are :mod:`rhosocial.user`'s and are
#: bound here so a query on either side of the same request sees one
#: connection (a token lookup and an ownership check must agree on what is
#: committed).
MODELS = (Schedule, AsyncUser, AsyncUserInfo, AsyncPasswordAuth, AsyncLocalToken)

async def create_pool(
    config: PostgresConnectionConfig | None = None,
    *,
    sizing: PoolConfigValues | None = None,
) -> AsyncBackendPool:
    """Build a connection pool.  Does not touch the models.

    Two jobs used to live here, and mixing them is what leaked connections:
    configuring the models (a *process-wide* binding rather than a per-coroutine
    one) and building the pool.  Only the second belongs here; the models are
    bound per coroutine by :func:`connection`, which is where they are used and
    therefore where they can be released.

    No server-version probe either.  ``AsyncBackendPool`` already calls
    ``introspect_and_adapt`` on every backend it connects
    (``AsyncBackendPool._create_backend``), so a connection that has been
    acquired is already adapted; a separate probe would be a second connection
    opened for an answer the pool had already obtained.
    """
    connection_config = config or get_db_config()

    # Sizing is injected when the process kind decides its own warmup default
    # (the CLI wants none); otherwise it is the settings value.
    values = sizing or get_pool_config()
    pool = await AsyncBackendPool.create(
        PoolConfig(
            min_size=values.min_size,
            max_size=values.max_size,
            backend_factory=lambda: AsyncPostgresBackend(
                connection_config=connection_config
            ),
        )
    )
    return pool


def current_pool() -> AsyncBackendPool | None:
    """Return the pool active in this task, if any."""
    return _current_pool()


@asynccontextmanager
async def connection(pool: AsyncBackendPool) -> AsyncIterator[AsyncPostgresBackend]:
    """Bind one pooled connection to the models for the duration of the block.

    This is the coroutine-scope boundary, and it is what ``rhosocial-activerecord``'s
    own FastAPI example does: acquire a connection, point the models at it,
    yield, and put them back.  A model operation outside this block has no
    business reaching the database, and there is no longer a process-wide
    binding for it to fall back on -- which is the point.

    Reentrant: a nested ``connection()`` reuses the outer connection rather than
    acquiring a second, because the pool's own context is already a ContextVar
    and the second acquire would deadlock against a pool at ``max_size``.

    The previous bindings are restored rather than cleared.  A caller that
    configured the models itself before entering would otherwise find them
    unbound on exit, and the next operation would fail with a less obvious
    error than the one that caused it.
    """
    async with pool.connection() as backend:
        previous = [(model, model.__backend__) for model in MODELS]
        for model in MODELS:
            model.__backend__ = backend
        try:
            yield backend
        finally:
            for model, prior in previous:
                model.__backend__ = prior


async def close_pool(pool: AsyncBackendPool | None) -> None:
    """Close the pool, if there is one."""
    if pool is not None and not pool.is_closed:
        await pool.close()
