"""Backend wiring: two pools, one transaction scope per task and pool.

Two problems this solves.

**``Model.configure()`` is per-class.** Each call constructs a new backend
instance and opens its own connection, so configuring four models yields four
connections and a transaction opened through one model does not cover
statements issued through another.

**A single shared connection is not enough either.** A public server handles
concurrent requests; one connection would interleave them.

The answer is ``AsyncBackendPool``. ``pool.connection()`` acquires a backend for
the current task and publishes it on a ContextVar, and ``Model.backend()``
resolves that ContextVar *before* falling back to ``__backend__``. So inside the
context every model of that set resolves to the same connection, different tasks
get different connections, and the scope is released on exit.

There are two pools because there are two databases. The schedule pool binds
this service's own models. The identity pool binds only the models the local
credential check reads: accounts, their profile status and their access tokens.
The identity application owns those tables; this service never creates them.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from rhosocial.activerecord.backend.impl.postgres.backend import AsyncPostgresBackend
from rhosocial.activerecord.backend.impl.postgres.config import PostgresConnectionConfig
from rhosocial.activerecord.connection.pool import (
    AsyncBackendPool,
    PoolConfig,
)
from rhosocial.activerecord.connection.pool import (
    get_current_async_pool as _current_pool,
)

from .config import get_db_config, get_identity_db_config, get_pool_config
from .models import Schedule

#: This service's own models, bound inside :func:`connection`.
MODELS = (Schedule,)


async def _build_pool(config: PostgresConnectionConfig) -> AsyncBackendPool:
    sizing = get_pool_config()
    return await AsyncBackendPool.create(
        PoolConfig(
            min_size=sizing.min_size,
            max_size=sizing.max_size,
            backend_factory=lambda: AsyncPostgresBackend(connection_config=config),
        )
    )


async def create_pool(
    config: PostgresConnectionConfig | None = None,
) -> AsyncBackendPool:
    """Build the pool for this service's own tables."""
    return await _build_pool(config or get_db_config())


async def create_identity_pool(
    config: PostgresConnectionConfig | None = None,
) -> AsyncBackendPool:
    """Build the pool for the identity application's tables."""
    return await _build_pool(config or get_identity_db_config())


def current_pool() -> AsyncBackendPool | None:
    """Return the pool active in this task, if any."""
    return _current_pool()


@asynccontextmanager
async def _bind(pool: AsyncBackendPool, models: tuple) -> AsyncIterator[object]:
    """Bind one pooled connection to *models* for the duration of the block.

    Reentrant: a nested call reuses the outer connection rather than acquiring
    a second, because the pool's own context is already a ContextVar.  Previous
    bindings are restored rather than cleared.
    """
    async with pool.connection() as backend:
        previous = [(model, model.__backend__) for model in models]
        for model in models:
            model.__backend__ = backend
        try:
            yield backend
        finally:
            for model, prior in previous:
                model.__backend__ = prior


@asynccontextmanager
async def connection(pool: AsyncBackendPool) -> AsyncIterator[AsyncPostgresBackend]:
    """Bind this service's models to one pooled connection."""
    async with _bind(pool, MODELS) as backend:
        yield backend


@asynccontextmanager
async def identity_connection(
    pool: AsyncBackendPool,
) -> AsyncIterator[AsyncPostgresBackend]:
    """Bind the identity models to one pooled identity connection.

    The models are imported here, not at module scope: an ``agentplane``
    deployment does not install the bundled identity application, and importing
    it eagerly would make this module unimportable there.  Only the ``local``
    credential check calls this.
    """
    from rhosocial.user.app.local.auth import AsyncUserAccessToken
    from rhosocial.user.app.local.profile import AsyncUserInfo
    from rhosocial.user.identity.models import AsyncUser

    models = (AsyncUser, AsyncUserInfo, AsyncUserAccessToken)
    async with _bind(pool, models) as backend:
        yield backend


async def close_pool(pool: AsyncBackendPool | None) -> None:
    """Close the pool, if there is one."""
    if pool is not None and not pool.is_closed:
        await pool.close()
