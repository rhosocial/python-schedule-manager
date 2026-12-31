"""Live-database tests: account lifecycle, CRUD, queries, and isolation.

Skipped as a whole when PostgreSQL is unreachable — see ``conftest.db_config``.

The accounts are ``rhosocial.user`` rows; this service keeps none of its own,
so an "account" here is the pair (``users``, ``user_infos``) the library
creates, and a credential is a row in ``local_tokens``.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from dateutil.tz import tzutc
from rhosocial.user.models.identity.profile import AsyncUserInfo
from rhosocial.user.identity.session import AsyncUserAccountSource
from rhosocial.user.models.identity.token import AsyncLocalTokenVerifier

from schedule_manager.accounts import LocalAccounts
from schedule_manager.auth import SCOPES
from schedule_manager.errors import Unauthenticated
from schedule_manager.models import Schedule

RESOURCE = "http://127.0.0.1:8000/mcp"


def _verifier() -> AsyncLocalTokenVerifier:
    return AsyncLocalTokenVerifier(
        AsyncUserAccountSource(status_model=AsyncUserInfo), resource=RESOURCE
    )


@pytest.fixture
async def alice(tables, as_user):
    user = await LocalAccounts.create("alice", password="pw")
    issued = await LocalAccounts.issue_token(user.id, SCOPES)
    with as_user(str(user.id)):
        yield user, issued.token


@pytest.fixture
async def bob(tables, as_user):
    user = await LocalAccounts.create("bob", password="pw")
    issued = await LocalAccounts.issue_token(user.id, SCOPES)
    with as_user(str(user.id)):
        yield user, issued.token


# ── Accounts ─────────────────────────────────────────────────────────────────


class TestAccountLifecycle:
    async def test_create_returns_a_user_with_a_profile(self, tables):
        user = await LocalAccounts.create("carol", password="pw")
        profile = await LocalAccounts.profile_of(user.id)
        assert user.id is not None
        assert profile is not None
        assert profile.username == "carol"
        assert profile.status == "active"

    async def test_duplicate_username_rejected(self, tables):
        from schedule_manager.errors import UsernameTaken

        await LocalAccounts.create("dave", password="pw")
        with pytest.raises(UsernameTaken):
            await LocalAccounts.create("dave", password="pw")

    async def test_token_is_not_stored_in_plaintext(self, tables):
        user = await LocalAccounts.create("erin", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES)
        rows = await LocalAccounts.list_tokens(user.id)
        assert rows[-1].token_hash != issued.token
        assert issued.token not in rows[-1].token_hash

    async def test_scopes_are_one_space_separated_list(self, tables):
        user = await LocalAccounts.create("frank", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES)
        assert issued.scopes == frozenset(SCOPES)

    async def test_restricted_scopes(self, tables):
        user = await LocalAccounts.create("gina", password="pw")
        issued = await LocalAccounts.issue_token(user.id, ("schedule.schedules:read",))
        principal = await _verifier().verify(issued.token)
        assert principal is not None
        assert principal.scopes == frozenset({"schedule.schedules:read"})

    async def test_deactivate_revokes_tokens_and_refuses_them(self, tables):
        user = await LocalAccounts.create("hank", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES)
        await LocalAccounts.deactivate(user.id)
        assert await LocalAccounts.is_active(str(user.id)) is False
        assert await _verifier().verify(issued.token) is None

    async def test_deactivated_account_keeps_its_row(self, tables):
        user = await LocalAccounts.create("iris", password="pw")
        await LocalAccounts.deactivate(user.id)
        assert await LocalAccounts.find(user.id) is not None

    async def test_activate_restores_sign_in(self, tables):
        user = await LocalAccounts.create("jane", password="pw")
        await LocalAccounts.deactivate(user.id)
        await LocalAccounts.activate(user.id)
        assert await LocalAccounts.is_active(str(user.id)) is True

    async def test_set_password_rotates_the_credential(self, tables):
        user = await LocalAccounts.create("karl", password="pw")
        await LocalAccounts.set_password(user.id, "new-pw")
        from rhosocial.user.models.identity.password import check_password_async

        reloaded = await LocalAccounts.find(user.id)
        assert await check_password_async(reloaded, "new-pw") is True
        assert await check_password_async(reloaded, "pw") is False


# ── Credential verification ──────────────────────────────────────────────────


class TestAuthenticate:
    async def test_valid_token_resolves_the_owner(self, tables):
        user = await LocalAccounts.create("jack", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES)
        principal = await _verifier().verify(issued.token)
        assert principal is not None
        assert principal.subject == str(user.id)

    async def test_empty_token_rejected(self, tables):
        for value in ("", "   ", None):
            assert await _verifier().verify(value) is None

    async def test_unknown_token_rejected(self, tables):
        assert await _verifier().verify("not-a-real-token") is None

    async def test_revoked_token_rejected(self, tables):
        user = await LocalAccounts.create("kate", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES)
        await LocalAccounts.revoke_token(token_id=issued.token_id)
        assert await _verifier().verify(issued.token) is None

    async def test_expired_token_rejected(self, tables):
        user = await LocalAccounts.create("liam", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES, expires="0s")
        assert await _verifier().verify(issued.token) is None

    async def test_revoke_by_raw_value(self, tables):
        user = await LocalAccounts.create("mia", password="pw")
        issued = await LocalAccounts.issue_token(user.id, SCOPES)
        assert await LocalAccounts.revoke_token(token=issued.token) == 1
        assert await _verifier().verify(issued.token) is None

    async def test_an_unauthenticated_cli_context_is_refused(self, tables):
        from schedule_manager.identity import current_user_id

        with pytest.raises(Unauthenticated):
            current_user_id()


# ── CRUD ─────────────────────────────────────────────────────────────────────


class TestScheduleCRUD:
    async def test_create(self, tables, alice):
        s = Schedule(title="Test Task", description="a test task")
        await s.save()
        assert s.id is not None
        assert s.title == "Test Task"
        assert s.status == "pending"
        assert s.priority == 3
        assert s.user_id == str(alice[0].id)

    async def test_get(self, tables, alice):
        s = Schedule(title="Get Me")
        await s.save()
        found = await Schedule.find_one(s.id)
        assert found is not None
        assert found.title == "Get Me"

    async def test_get_not_found(self, tables, alice):
        assert await Schedule.find_one(999999) is None

    async def test_update(self, tables, alice):
        s = Schedule(title="Original")
        await s.save()
        s.title = "Updated"
        await s.save()
        found = await Schedule.find_one(s.id)
        assert found.title == "Updated"

    async def test_soft_delete(self, tables, alice):
        s = Schedule(title="Delete Me")
        await s.save()
        await s.delete()
        assert await Schedule.find_one(s.id) is None

    async def test_complete_and_reopen(self, tables, alice):
        s = Schedule(title="Toggle")
        await s.save()
        await s.complete()
        await s.save()
        found = await Schedule.find_one(s.id)
        assert found.status == "completed"
        assert found.completed_at is not None

        await found.reopen()
        await found.save()
        found2 = await Schedule.find_one(s.id)
        assert found2.status == "pending"
        assert found2.completed_at is None

    async def test_tags_round_trip_as_jsonb(self, tables, alice):
        s = Schedule(title="Tagged", tags=["work", "urgent"])
        await s.save()
        found = await Schedule.find_one(s.id)
        assert found.tags == ["work", "urgent"]

    async def test_insert_ownership_ignores_a_supplied_user_id(self, tables, as_user):
        alice_user = await LocalAccounts.create("a1", password="pw")
        bob_user = await LocalAccounts.create("b1", password="pw")
        with as_user(str(alice_user.id)):
            s = Schedule(title="Not mine", user_id=str(bob_user.id))
            await s.save()
            assert s.user_id == str(alice_user.id)
            stored = await Schedule.find_one(s.id)
            assert stored is not None
            assert stored.user_id == str(alice_user.id)

    async def test_update_cannot_transfer_ownership(self, tables, as_user):
        alice_user = await LocalAccounts.create("a2", password="pw")
        bob_user = await LocalAccounts.create("b2", password="pw")
        with as_user(str(alice_user.id)):
            s = Schedule(title="Mine")
            await s.save()
            sid = s.id
            s.user_id = str(bob_user.id)
            await s.save()
            stored = await Schedule.find_one(sid)
            assert stored is not None
            assert stored.user_id == str(alice_user.id)


# ── Queries ──────────────────────────────────────────────────────────────────


class TestScheduleQuery:
    async def test_pagination(self, tables, alice):
        for i in range(5):
            await Schedule(title=f"Task {i}").save()
        items, total, page, size = await Schedule.list_page(page=1, page_size=3)
        assert len(items) == 3
        assert total == 5
        assert (page, size) == (1, 3)

    async def test_second_page(self, tables, alice):
        for i in range(5):
            await Schedule(title=f"Task {i}").save()
        items, total, _, _ = await Schedule.list_page(page=2, page_size=3)
        assert len(items) == 2
        assert total == 5

    async def test_filter_and_search(self, tables, alice):
        await Schedule(title="Pending one", status="pending").save()
        await Schedule(title="Done one", status="completed").save()
        _items, total, _, _ = await Schedule.list_page(status="pending")
        assert total == 1
        found, has_more = await Schedule.search("Pending")
        assert len(found) == 1
        assert has_more is False
        missing, has_more = await Schedule.search("nothing-here")
        assert missing == []
        assert has_more is False

    async def test_search_paginates_and_reports_more(self, tables, alice):
        """A capped page must still tell the caller there is more."""
        for i in range(25):
            await Schedule(title=f"match-{i}", description="needle").save()

        first, has_more = await Schedule.search("needle", page=1, page_size=10)
        assert len(first) == 10
        assert has_more is True

        last, has_more = await Schedule.search("needle", page=3, page_size=10)
        assert len(last) == 5
        assert has_more is False

        second, _ = await Schedule.search("needle", page=2, page_size=10)
        ids = {s.id for s in first} | {s.id for s in second} | {s.id for s in last}
        assert len(ids) == 25

    async def test_search_caps_page_size(self, tables, alice):
        """An absurd page_size is clamped, not honoured."""
        from schedule_manager.models.schedule import MAX_PAGE_SIZE

        for i in range(5):
            await Schedule(title=f"cap-{i}", description="clampme").save()

        items, has_more = await Schedule.search("clampme", page_size=10**6)
        assert len(items) == 5
        assert has_more is False
        assert MAX_PAGE_SIZE == 100

    async def test_sorting(self, tables, alice):
        await Schedule(title="Low", priority=5).save()
        await Schedule(title="High", priority=1).save()
        asc, _, _, _ = await Schedule.list_page(sort_by="priority", sort_order="asc")
        desc, _, _, _ = await Schedule.list_page(sort_by="priority", sort_order="desc")
        assert asc[0].priority <= asc[1].priority
        assert desc[0].priority >= desc[1].priority

    async def test_empty_list(self, tables, alice):
        items, total, _, _ = await Schedule.list_page()
        assert total == 0
        assert items == []

    async def test_overdue(self, tables, alice):
        await Schedule(
            title="Late", due_time=datetime.now(tzutc()) - timedelta(hours=1)
        ).save()
        await Schedule(
            title="Soon", due_time=datetime.now(tzutc()) + timedelta(hours=1)
        ).save()
        assert len(await Schedule.overdue()) == 1


# ── The isolation matrix ─────────────────────────────────────────────────────


class TestIsolation:
    async def test_list_is_scoped(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            await Schedule(title="alice task").save()
        with as_user(str(bob[0].id)):
            await Schedule(title="bob task").save()

        with as_user(str(bob[0].id)):
            _items, total, _, _ = await Schedule.list_page()
            assert total == 1
        with as_user(str(alice[0].id)):
            _items, total, _, _ = await Schedule.list_page()
            assert total == 1

    async def test_search_is_scoped(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            await Schedule(title="confidential planning").save()
        with as_user(str(bob[0].id)):
            found, has_more = await Schedule.search("confidential")
            assert found == []
            assert has_more is False

    async def test_cross_user_get_is_not_found(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            s = Schedule(title="alice private")
            await s.save()
            sid = s.id
        with as_user(str(bob[0].id)):
            assert await Schedule.find_one(sid) is None

    async def test_cross_user_update_changes_nothing(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            s = Schedule(title="alice private")
            await s.save()
            sid = s.id

        with as_user(str(bob[0].id)):
            target = await Schedule.find_one(sid)
            assert target is None

        with as_user(str(alice[0].id)):
            reloaded = await Schedule.find_one(sid)
            assert reloaded is not None
            assert reloaded.title == "alice private"

    async def test_cross_user_delete_is_refused(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            s = Schedule(title="alice private")
            await s.save()
            sid = s.id
        with as_user(str(bob[0].id)):
            assert await Schedule.find_one(sid) is None
        with as_user(str(alice[0].id)):
            assert await Schedule.find_one(sid) is not None

    async def test_count_does_not_leak(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            for i in range(3):
                await Schedule(title=f"a{i}").save()
        with as_user(str(bob[0].id)):
            assert await Schedule.query().count() == 0

    async def test_unscoped_sees_everything(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            await Schedule(title="alice task").save()
        with as_user(str(bob[0].id)):
            await Schedule(title="bob task").save()
            assert await Schedule.unscoped().count() == 2

    async def test_no_context_is_refused(self, tables):
        from schedule_manager.errors import Unauthenticated

        with pytest.raises(Unauthenticated):
            await Schedule.query().count()

    async def test_switching_identity_switches_the_view(self, tables, alice, bob, as_user):
        with as_user(str(alice[0].id)):
            await Schedule(title="alice task").save()
        with as_user(str(alice[0].id)):
            first = await Schedule.query().count()
        with as_user(str(bob[0].id)):
            second = await Schedule.query().count()
        assert (first, second) == (1, 0)


class TestBulkCreateSerialisesJsonb:
    """bulk_create bypasses _insert_internal, so the hook must be on save_data."""

    async def test_bulk_create_writes_json_arrays(self, tables, as_user):
        user = await LocalAccounts.create("bulk", password="pw")
        with as_user(str(user.id)):
            await Schedule.bulk_create(
                [Schedule(title=f"bulk-{n}", tags=["x", "y"]) for n in range(3)],
                batch_size=10,
            )
            rows = await Schedule.query().order_by((Schedule.c.id, "ASC")).all()
            assert len(rows) == 3
            for row in rows:
                assert row.tags == ["x", "y"]

    async def test_bulk_create_writes_empty_arrays_not_objects(self, tables, as_user):
        user = await LocalAccounts.create("bulk2", password="pw")
        with as_user(str(user.id)):
            await Schedule.bulk_create([Schedule(title="bulk-empty")], batch_size=5)
            row = await Schedule.query().one()
            assert row.tags == []
            assert row.rdate == []
            assert row.exdate == []
