# src/schedule_manager/accounts.py
"""Account and credential management for the standalone identity system.

Users are not this service's rows: they live in ``rhosocial.user``
(``users`` / ``user_infos`` / ``password_auths``), and the bookkeeping this
service needs — create an account with a login name and password, deactivate
it, rotate its password, issue and revoke an opaque MCP token — is a thin
domain layer over the library's helpers.  Nothing here writes to a table of its
own, and nothing here re-implements a credential check: the verifier on the
request path is ``rhosocial.user.models.identity.token.AsyncLocalTokenVerifier``.

Every method is asynchronous because the library's twins are async and the CLI,
the server and the tests all run on one event loop.  There is no synchronous
twin to keep in step: ``rhosocial.user`` provides both tracks and this service
only consumes the async one.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from rhosocial.activerecord.backend.errors import IntegrityError
from rhosocial.user.models.identity.models import AsyncUser
from rhosocial.user.models.identity.password import set_password_async
from rhosocial.user.models.identity.profile import (
    DEFAULT_STATUS,
    AsyncProfileRecord,
    AsyncUserInfo,
)
from rhosocial.user.identity.session import (
    ACTIVE_STATUS,
    DISABLED_STATUS,
    AsyncSessionEpoch,
)
from rhosocial.user.models.identity.token import (
    AsyncLocalToken,
    AsyncLocalTokenIssuer,
    IssuedLocalToken,
    LocalTokenExpiry,
)

from .errors import AccountClosed, ScheduleManagerError, UsernameTaken

#: Domain part of the address a ``user_infos`` row requires when the operator
#: names none.  The library's profile table requires a unique address; an
#: account created from a CLI has no inbox to prove, so it gets a clearly
#: unverified one rather than an empty string.
DEFAULT_EMAIL_DOMAIN = "users.local"

#: PostgreSQL SQLSTATE for ``unique_violation``.
UNIQUE_VIOLATION = "23505"


class LocalAccounts:
    """The management operations a standalone deployment can perform.

    Authorised by local access to the database, never by a network call: whoever
    can run the CLI already holds the connection credentials.  The MCP surface
    exposes none of these — a tool that could list or deactivate accounts is a
    user dump, and no caller of this service may have one.
    """

    @staticmethod
    def email_for(username: str) -> str:
        """The default profile address of an account created by name."""
        return f"{username.strip()}@{DEFAULT_EMAIL_DOMAIN}"

    @classmethod
    async def create(
        cls,
        username: str,
        *,
        password: str | None = None,
        email: str | None = None,
        display_name: str | None = None,
        status: str = DEFAULT_STATUS,
    ) -> Any:
        """Create an identity row, its profile and (optionally) a password.

        The login name is ``user_infos.username`` and the account is the
        ``users`` row its ``user_id`` points at, exactly what the library's
        default username seam resolves.  A duplicate name surfaces as
        :class:`UsernameTaken` rather than as a driver exception, because the
        CLI reports it as a validation failure.
        """
        handle = (username or "").strip()
        if not handle:
            raise UsernameTaken("username must not be empty")
        try:
            user = await AsyncProfileRecord.create(
                handle,
                (email or cls.email_for(handle)).strip(),
                display_name=display_name,
                status=status,
            )
        except IntegrityError as exc:
            if cls.is_unique_violation(exc):
                raise UsernameTaken(f"username {handle!r} is already taken") from exc
            raise
        if password:
            await set_password_async(user, password)
        return user

    @classmethod
    async def find(cls, user_id: Any) -> Any | None:
        """The ``users`` row for a numeric or textual id, or ``None``."""
        parsed = cls.id_of(user_id)
        if parsed is None:
            return None
        return await AsyncUser.find_one(parsed)

    @classmethod
    async def find_by_username(cls, username: str) -> Any | None:
        """The ``users`` row whose profile carries *username*, or ``None``."""
        handle = (username or "").strip()
        if not handle:
            return None
        return await AsyncProfileRecord.by_username(handle, model=AsyncUserInfo)

    @classmethod
    async def profile_of(cls, user_id: Any) -> Any | None:
        """The ``user_infos`` row of an account, or ``None``."""
        parsed = cls.id_of(user_id)
        if parsed is None:
            return None
        return await AsyncProfileRecord.of(
            AsyncUser(id=parsed), model=AsyncUserInfo
        )

    @classmethod
    async def username_of(cls, user_id: str) -> str | None:
        """The login name behind an owner key, or ``None`` for a console key."""
        profile = await cls.profile_of(user_id)
        return None if profile is None else str(profile.username)

    @classmethod
    async def is_active(cls, user_id: str) -> bool:
        """Whether the account behind an owner key may still authenticate."""
        profile = await cls.profile_of(user_id)
        return profile is not None and str(profile.status) == ACTIVE_STATUS

    @classmethod
    async def list(cls) -> list[Any]:
        """Every profile row, oldest account first.

        Management only.  Ordered by ``user_id`` so repeated runs agree.
        """
        return list(
            await AsyncUserInfo.query()
            .order_by((AsyncUserInfo.c.user_id, "ASC"))
            .all()
        )

    @classmethod
    async def deactivate(cls, user_id: Any) -> Any:
        """Disable sign-in and retire every credential the account holds.

        Three writes, one statement each, in the library's order: the profile
        status is what the session and token verifiers read, the bumped
        ``session_epoch`` is what refuses a cookie signed under the old state,
        and every unrevoked token gets ``revoked_at``.  The account row is
        kept — historical attribution has to stay resolvable.
        """
        user = await cls.required(user_id)
        profile = await cls.profile_of(user.id)
        if profile is None:
            raise ScheduleManagerError(f"user {user.id} has no profile row")
        profile.status = DISABLED_STATUS
        await profile.save()
        await AsyncSessionEpoch.bump(user)
        await cls.revoke_tokens_of(user.id)
        return user

    @classmethod
    async def activate(cls, user_id: Any) -> Any:
        """Re-enable sign-in for a disabled account.

        The epoch is not moved: cookies issued before the deactivation already
        stopped matching it, and a fresh sign-in issues a new one.
        """
        user = await cls.required(user_id)
        profile = await cls.profile_of(user.id)
        if profile is None:
            raise ScheduleManagerError(f"user {user.id} has no profile row")
        profile.status = ACTIVE_STATUS
        await profile.save()
        return user

    @classmethod
    async def set_password(cls, user_id: Any, password: str) -> Any:
        """Rotate the account's password; every outstanding cookie is refused."""
        user = await cls.required(user_id)
        if not password:
            raise ValueError("password must not be empty")
        await set_password_async(user, password)
        return user

    @classmethod
    async def issue_token(
        cls,
        user_id: Any,
        scopes: tuple[str, ...],
        *,
        expires: str | None = None,
    ) -> IssuedLocalToken:
        """Mint an opaque token for an account, printing its value once.

        The account must exist and be active: a token for a disabled or missing
        account would be a credential that can never resolve, and issuing one
        would only mislead the operator.
        """
        user = await cls.required(user_id)
        if not await cls.is_active(str(user.id)):
            raise AccountClosed(f"user {user.id} is not active; refusing to issue")
        expires_at = LocalTokenExpiry.parse(expires)
        return await AsyncLocalTokenIssuer.issue(
            user.id, scopes, expires_at=expires_at
        )

    @classmethod
    async def revoke_token(
        cls,
        *,
        token_id: int | None = None,
        token: str | None = None,
    ) -> int:
        """Mark one token revoked; either the row id or the raw value identifies it."""
        return await AsyncLocalTokenIssuer.revoke(token_id=token_id, token=token)

    @classmethod
    async def revoke_tokens_of(cls, user_id: Any) -> int:
        """Revoke every unrevoked token an account owns."""
        parsed = cls.id_of(user_id)
        if parsed is None:
            return 0
        rows = list(
            await AsyncLocalToken.query()
            .where(AsyncLocalToken.c.user_id == parsed)
            .where(AsyncLocalToken.c.revoked_at.is_null())
            .all()
        )
        stamp = datetime.now(UTC)
        for row in rows:
            row.revoked_at = stamp
            await row.save()
        return len(rows)

    @classmethod
    async def list_tokens(cls, user_id: Any | None = None) -> list[Any]:
        """Token rows, never token values; optionally one account's."""
        query = AsyncLocalToken.query()
        if user_id is not None:
            parsed = cls.id_of(user_id)
            if parsed is None:
                return []
            query = query.where(AsyncLocalToken.c.user_id == parsed)
        return list(await query.order_by((AsyncLocalToken.c.id, "ASC")).all())

    @staticmethod
    def id_of(value: Any) -> int | None:
        """The numeric local user id behind an owner key, or ``None``.

        Console subjects are UUIDs, so a string that does not parse is not an
        error here: it is simply a key this service keeps no account for.
        """
        if value is None:
            return None
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return None

    @staticmethod
    def is_unique_violation(exc: BaseException) -> bool:
        """Whether ``exc`` is the database rejecting a duplicate login name.

        Matching on SQLSTATE rather than a constraint name: the name PostgreSQL
        generates moves with the table, while ``23505`` distinguishes a unique
        violation from every other integrity failure the same class covers.
        """
        if not isinstance(exc, IntegrityError):
            return False
        cause = exc.__cause__
        sqlstate = getattr(cause, "sqlstate", None)
        if sqlstate is not None:
            return sqlstate == UNIQUE_VIOLATION
        text = str(exc).lower()
        return "unique" in text and "violat" in text

    @classmethod
    async def required(cls, user_id: Any) -> Any:
        """The account row, or :class:`ScheduleManagerError` naming the id."""
        user = await cls.find(user_id)
        if user is None:
            raise ScheduleManagerError(f"user {user_id} not found")
        return user


__all__ = ["DEFAULT_EMAIL_DOMAIN", "UNIQUE_VIOLATION", "LocalAccounts"]
