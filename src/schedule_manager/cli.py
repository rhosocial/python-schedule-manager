"""CLI for schedule management — LLM-optimized design.

All output is JSON by default (envelope structure). Use --human for human-readable.
All parameters are named (--key value). No interactive prompts.

Identity comes from a bearer token (``--token`` / ``RHOSOCIAL_SCHEDULE_TOKEN`` /
``RHOSOCIAL_SCHEDULE_TOKEN_FILE``).  The same credential a remote MCP client
sends in the ``Authorization`` header is accepted here, so one token works on
both surfaces, and it is verified by the same object the server uses.

Account and token management is authorised by local access to the database, not
by a token: whoever can run this process already holds the connection
credentials.  The commands create and edit rows in ``rhosocial.user`` — never in
a table of this service's own — and they exist only under the standalone
identity system.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime
from typing import Any

from pydantic import ValidationError
from rhosocial.activerecord.backend.errors import DatabaseError
from rhosocial.activerecord.connection.pool import AsyncBackendPool

from .accounts import LocalAccounts
from .auth import SCOPES, ScopeVocabulary
from .config import (
    configure_logging,
    get_cli_pool_config,
    get_identity_config,
    get_server_config,
    get_token,
)
from .credentials import CredentialSources
from .db import close_pool, connection, create_pool
from .errors import (
    ScheduleManagerError,
    UsernameTaken,
)
from .identity import (
    current_cli_principal,
    current_user_id,
    set_cli_principal,
)
from .models import Schedule

# ── Exit codes ───────────────────────────────────────────────────────────────

EXIT_OK = 0
EXIT_GENERAL = 1
EXIT_ARGS = 2
EXIT_NOT_FOUND = 20
EXIT_VALIDATION = 40
EXIT_UNAUTHENTICATED = 41
EXIT_FORBIDDEN = 42


# ── Output helpers ───────────────────────────────────────────────────────────

def _ok(data: Any) -> None:
    print(json.dumps({"status": "ok", "data": data}, ensure_ascii=False, default=str))
    sys.exit(EXIT_OK)


def _err(code: str, message: str, exit_code: int = EXIT_GENERAL) -> None:
    print(json.dumps({"status": "error", "error": {"code": code, "message": message}}, ensure_ascii=False))
    sys.exit(exit_code)


def _human(data: dict) -> str:
    lines = []
    for k, v in data.items():
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v) if v else "(empty)"
        elif isinstance(v, bool):
            v = "yes" if v else "no"
        elif v is None:
            v = "-"
        lines.append(f"  {k}: {v}")
    return "\n".join(lines)


def _emit(data: dict) -> None:
    if getattr(_ARGS, "human", False):
        print(_human(data))
        sys.exit(EXIT_OK)
    _ok(data)


def _parse_datetime(s: str | None) -> datetime | None:
    if s is None:
        return None
    try:
        return datetime.fromisoformat(s)
    except (ValueError, TypeError) as e:
        _err("INVALID_INPUT", f"Invalid datetime '{s}': {e}", EXIT_ARGS)


def _schedule_dict(s: Schedule) -> dict:
    return {
        "id": s.id,
        "title": s.title,
        "description": s.description,
        "status": s.status,
        "priority": s.priority,
        "start_time": s.start_time.isoformat() if s.start_time else None,
        "due_time": s.due_time.isoformat() if s.due_time else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "location": s.location,
        "tags": s.tags or [],
        "rrule": s.rrule,
        "rdate": s.rdate or [],
        "exdate": s.exdate or [],
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
        "is_overdue": s.is_overdue,
    }


def _profile_dict(profile: Any, *, active: bool | None = None) -> dict:
    return {
        "user_id": profile.user_id,
        "username": profile.username,
        "email": profile.email,
        "display_name": profile.display_name,
        "status": profile.status,
        "active": str(profile.status) == "active" if active is None else active,
    }


# ── Init ─────────────────────────────────────────────────────────────────────

#: Parsed arguments the helpers need before ``_run`` threads them through.
#: A mutable container rather than a rebinding module global: assignment is what
#: ``global`` exists for, and this only ever has its attributes set.
_ARGS = argparse.Namespace(human=False)

#: Management commands provision and revoke credentials, so they cannot require
#: one — that is circular.  They are authorised by local access instead: whoever
#: can run this process already holds the database credentials in the
#: environment.  Never expose them over the network.
MANAGEMENT_COMMANDS = frozenset({"user", "token"})


async def _init(args: argparse.Namespace) -> AsyncBackendPool | None:
    """Build the pool, configure logging, and read the token.

    Returns the pool rather than storing it, so that closing it has exactly one
    owner: ``_run``.

    **Authentication does not happen here.**  It is a database query, and every
    database query belongs inside :func:`~schedule_manager.db.connection`, which
    is what binds the models to a connection.
    """
    try:
        # A CLI process is short-lived and uses one connection, so it asks for
        # the sizing without warmup connections; the settings value applies if
        # the operator set one.
        pool = await create_pool(sizing=get_cli_pool_config())
        configure_logging()
    except DatabaseError as e:
        _err("CONFIG_ERROR", str(e), EXIT_GENERAL)
        return None

    if args.command in MANAGEMENT_COMMANDS:
        return pool

    try:
        token = getattr(args, "token", None) or get_token()
    except DatabaseError as e:
        _err("CONFIG_ERROR", str(e), EXIT_GENERAL)
        return None
    if not token:
        _err(
            "UNAUTHENTICATED",
            "no bearer token. Pass --token, or set "
            "RHOSOCIAL_SCHEDULE_TOKEN / RHOSOCIAL_SCHEDULE_TOKEN_FILE "
            "(see .env.example).",
            EXIT_UNAUTHENTICATED,
        )
        return None
    return pool


def _sources() -> Any:
    """The credential source the deployment's identity system names.

    No pool: the caller already holds a connection for the command, and the
    source resolves inside it.  This is the same constructor the server uses,
    so one credential is judged by exactly one implementation.
    """
    identity = get_identity_config()
    return CredentialSources.from_identity(
        identity,
        resource=identity.resource_url(get_server_config().public_url),
        pool=lambda: None,
        connection=connection,
    )


async def _authenticate(token: str) -> bool:
    """Bind the CLI identity, inside the command's connection scope.

    A console token is verified against the cached JWKS and a standalone one
    against ``rhosocial.user``'s ``local_tokens`` row plus its account state.
    An unknown, revoked, expired or disabled-account credential is one answer:
    the caller is not authenticated.
    """
    try:
        principal = await _sources().verify(token)
    except Exception:  # noqa: BLE001 - a refusal is a 41, not a traceback
        principal = None
    if principal is None:
        _err(
            "UNAUTHENTICATED",
            "the bearer token was refused: unknown, revoked, expired, or its "
            "account is disabled",
            EXIT_UNAUTHENTICATED,
        )
        return False
    set_cli_principal(principal, token)
    return True


# ── Commands ─────────────────────────────────────────────────────────────────

async def _cmd_whoami(args: argparse.Namespace) -> None:
    identity = get_identity_config()
    principal = current_cli_principal()
    user_id = current_user_id()
    granted = sorted(principal.scopes) if principal is not None else []
    if identity.is_agentplane:
        # No local account to read: the subject is the owner key, and the
        # display name is whatever the console directory put in the token.
        claims = getattr(principal, "claims", {}) or {}
        username = next(
            (
                str(claims[name])
                for name in ("name", "preferred_username", "email")
                if claims.get(name)
            ),
            user_id,
        )
        data = {
            "user_id": user_id,
            "username": username,
            "is_active": True,
            "scopes": granted,
            "available_scopes": list(SCOPES),
        }
        _emit(data)
        return
    profile = await LocalAccounts.profile_of(user_id)
    data = {
        "user_id": user_id,
        "username": None if profile is None else str(profile.username),
        "is_active": False if profile is None else str(profile.status) == "active",
        "scopes": granted,
        "available_scopes": list(SCOPES),
    }
    if profile is not None:
        data["email"] = profile.email
    if getattr(args, "human", False):
        print(_human(data))
        sys.exit(EXIT_OK)
    _ok(data)


async def _cmd_create(args: argparse.Namespace) -> None:
    if args.dry_run:
        _ok({"dry_run": True, "would_create": {"title": args.title, "status": args.status or "pending", "priority": args.priority or 3}})
        return
    try:
        s = Schedule(
            title=args.title,
            description=args.description,
            status=args.status or "pending",
            priority=args.priority or 3,
        )
    except ValidationError as e:
        _err("VALIDATION_ERROR", str(e), EXIT_VALIDATION)
        return
    if args.start_time:
        s.start_time = _parse_datetime(args.start_time)
    if args.due_time:
        s.due_time = _parse_datetime(args.due_time)
    if args.location:
        s.location = args.location
    if args.tags:
        s.tags = [t.strip() for t in args.tags.split(",")]
    if args.rrule:
        s.rrule = args.rrule
    try:
        await s.save()
    except ValidationError as e:
        _err("VALIDATION_ERROR", str(e), EXIT_VALIDATION)
        return
    _emit(_schedule_dict(s))


async def _cmd_get(args: argparse.Namespace) -> None:
    s = await Schedule.find_one(args.id)
    if s is None:
        _err("NOT_FOUND", f"Schedule {args.id} not found", EXIT_NOT_FOUND)
        return
    _emit(_schedule_dict(s))


async def _cmd_update(args: argparse.Namespace) -> None:
    s = await Schedule.find_one(args.id)
    if s is None:
        _err("NOT_FOUND", f"Schedule {args.id} not found", EXIT_NOT_FOUND)
        return
    if args.title is not None:
        s.title = args.title
    if args.description is not None:
        s.description = args.description
    if args.status is not None:
        s.status = args.status
    if args.priority is not None:
        s.priority = args.priority
    if args.start_time is not None:
        s.start_time = _parse_datetime(args.start_time)
    if args.due_time is not None:
        s.due_time = _parse_datetime(args.due_time)
    if args.location is not None:
        s.location = args.location
    if args.tags is not None:
        s.tags = [t.strip() for t in args.tags.split(",")]
    if args.dry_run:
        _ok({"dry_run": True, "would_update": _schedule_dict(s)})
        return
    try:
        await s.save()
    except ValidationError as e:
        _err("VALIDATION_ERROR", str(e), EXIT_VALIDATION)
        return
    _emit(_schedule_dict(s))


async def _cmd_delete(args: argparse.Namespace) -> None:
    s = await Schedule.find_one(args.id)
    if s is None:
        _err("NOT_FOUND", f"Schedule {args.id} not found", EXIT_NOT_FOUND)
        return
    if args.dry_run:
        _ok({"dry_run": True, "would_delete": {"id": s.id, "title": s.title}})
        return
    await s.delete()
    data = {"deleted": {"id": args.id}}
    if getattr(args, "human", False):
        print(_human(data))
        sys.exit(EXIT_OK)
    _ok(data)


async def _cmd_complete(args: argparse.Namespace) -> None:
    s = await Schedule.find_one(args.id)
    if s is None:
        _err("NOT_FOUND", f"Schedule {args.id} not found", EXIT_NOT_FOUND)
        return
    await s.complete()
    if args.dry_run:
        _ok({"dry_run": True, "would_complete": _schedule_dict(s)})
        return
    await s.save()
    _emit(_schedule_dict(s))


async def _cmd_list(args: argparse.Namespace) -> None:
    items, total, page, page_size = await Schedule.list_page(
        page=args.page,
        page_size=args.page_size,
        status=args.status,
        priority=args.priority,
        keyword=args.keyword,
        sort_by=args.sort_by,
        sort_order=args.sort_order,
    )
    _emit({
        "items": [_schedule_dict(s) for s in items],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size if page_size > 0 else 0,
    })


async def _cmd_search(args: argparse.Namespace) -> None:
    items, has_more = await Schedule.search(
        args.keyword, page=args.page, page_size=args.page_size
    )
    _emit(
        {
            "items": [_schedule_dict(s) for s in items],
            "has_more": has_more,
            "page": args.page,
            "page_size": args.page_size,
        }
    )


# ── Management commands (rhosocial.user) ─────────────────────────────────────


async def _cmd_user_create(args: argparse.Namespace) -> None:
    try:
        user = await LocalAccounts.create(
            args.username,
            password=args.password,
            email=args.email,
            display_name=args.display_name,
        )
    except UsernameTaken as e:
        _err("VALIDATION_ERROR", str(e), EXIT_VALIDATION)
        return
    profile = await LocalAccounts.profile_of(user.id)
    data = {"created": {"user_id": user.id}}
    if profile is not None:
        data["created"].update(_profile_dict(profile))
    data["password_notice"] = (
        "the password is stored as a scrypt hash; sign in at /auth/login"
    )
    _emit(data)


async def _cmd_user_list(args: argparse.Namespace) -> None:
    profiles = await LocalAccounts.list()
    items = [_profile_dict(profile) for profile in profiles]
    _emit({"items": items, "total": len(items)})


async def _cmd_user_show(args: argparse.Namespace) -> None:
    profile = await LocalAccounts.profile_of(args.id)
    if profile is None:
        _err("NOT_FOUND", f"User {args.id} not found", EXIT_NOT_FOUND)
        return
    _emit(_profile_dict(profile))


async def _cmd_user_deactivate(args: argparse.Namespace) -> None:
    if await LocalAccounts.find(args.id) is None:
        _err("NOT_FOUND", f"User {args.id} not found", EXIT_NOT_FOUND)
        return
    await LocalAccounts.deactivate(args.id)
    _emit({"deactivated": {"user_id": args.id}})


async def _cmd_user_activate(args: argparse.Namespace) -> None:
    try:
        user = await LocalAccounts.activate(args.id)
    except ScheduleManagerError as e:
        _err("NOT_FOUND", str(e), EXIT_NOT_FOUND)
        return
    _emit({"activated": {"user_id": user.id}})


async def _cmd_user_set_password(args: argparse.Namespace) -> None:
    try:
        user = await LocalAccounts.set_password(args.id, args.password)
    except (ScheduleManagerError, ValueError) as e:
        _err("VALIDATION_ERROR", str(e), EXIT_VALIDATION)
        return
    _emit({"password_set": {"user_id": user.id}})


async def _cmd_token_issue(args: argparse.Namespace) -> None:
    try:
        scopes = ScopeVocabulary.normalise(
            ScopeVocabulary.from_csv(args.scope) or SCOPES
        )
        issued = await LocalAccounts.issue_token(
            args.user, scopes, expires=args.expires
        )
    except (ScheduleManagerError, UsernameTaken, ValueError) as e:
        _err("VALIDATION_ERROR", str(e), EXIT_VALIDATION)
        return
    _emit(
        {
            "user_id": issued.user_id,
            "token_id": issued.token_id,
            "token": issued.token,
            "scopes": sorted(issued.scopes),
            "expires_at": (
                issued.expires_at.isoformat() if issued.expires_at else None
            ),
            "token_notice": "shown once; only its SHA-256 digest is stored",
        }
    )


async def _cmd_token_revoke(args: argparse.Namespace) -> None:
    changed = await LocalAccounts.revoke_token(
        token_id=args.token_id, token=args.token
    )
    if not changed:
        _err("NOT_FOUND", "no token matched", EXIT_NOT_FOUND)
        return
    _emit({"revoked": changed})


async def _cmd_token_list(args: argparse.Namespace) -> None:
    rows = await LocalAccounts.list_tokens(args.user)
    items = [
        {
            "id": row.id,
            "user_id": row.user_id,
            "scopes": sorted((row.scopes or "").split()),
            "token_hash_prefix": (row.token_hash or "")[:8],
            "revoked": row.revoked_at is not None,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        }
        for row in rows
    ]
    _emit({"items": items, "total": len(items)})


# ── Describe ─────────────────────────────────────────────────────────────────


def _describe() -> None:
    schema = {
        "name": "schedule-manager",
        "version": "0.2.0",
        "description": "Schedule management CLI for LLM tool calling",
        "output_format": "JSON envelope: {\"status\": \"ok\"|\"error\", \"data\": ..., \"error\": ...}",
        "authentication": {
            "identity_system": get_identity_config().system,
            "how": "Business commands require a bearer token via --token, "
                   "RHOSOCIAL_SCHEDULE_TOKEN, or RHOSOCIAL_SCHEDULE_TOKEN_FILE. "
                   "Remote MCP clients send the same token in the Authorization "
                   "header. Management commands ('user', 'token') are exempt: they "
                   "edit rhosocial.user rows and are authorised by local access to "
                   "the database rather than by a token. They exist only under "
                   "RHOSOCIAL_SCHEDULE_IDENTITY_SYSTEM=local.",
            "scope": "Tokens resolve to exactly one user. Every command sees only that user's schedules; "
                     "another user's id reads as NOT_FOUND rather than FORBIDDEN, so ids cannot be probed.",
            "whoami": "Run 'whoami' to see the current user.",
        },
        "exit_codes": {
            "0": "success",
            "1": "general error (including configuration problems)",
            "2": "argument error",
            "20": "resource not found (including another user's schedule)",
            "40": "validation error",
            "41": "unauthenticated (missing, unknown, revoked, or expired token, disabled account)",
            "42": "forbidden (identity mode refuses the command)",
        },
        "global_options": {
            "--token": "Bearer token. Defaults to $RHOSOCIAL_SCHEDULE_TOKEN, then $RHOSOCIAL_SCHEDULE_TOKEN_FILE.",
            "--human": "Output human-readable text instead of JSON",
            "--describe": "Show this schema",
            "--help": "Show help",
        },
        "commands": {
            "whoami": {
                "description": "Show the authenticated user and the token's scopes",
                "params": {},
                "examples": ["schedule-manager whoami"],
            },
            "create": {
                "description": "Create a new schedule owned by the authenticated user",
                "params": {
                    "title": {"type": "string", "required": True, "description": "Schedule title (non-empty)"},
                    "description": {"type": "string", "required": False, "description": "Detailed description"},
                    "status": {"type": "string", "required": False, "default": "pending", "enum": ["pending", "in_progress", "completed", "cancelled"]},
                    "priority": {"type": "integer", "required": False, "default": 3, "min": 1, "max": 5, "description": "1=highest, 5=lowest"},
                    "start_time": {"type": "string", "required": False, "format": "iso8601", "description": "Start datetime"},
                    "due_time": {"type": "string", "required": False, "format": "iso8601", "description": "Deadline"},
                    "location": {"type": "string", "required": False, "description": "Location"},
                    "tags": {"type": "string", "required": False, "description": "Comma-separated tags"},
                    "rrule": {"type": "string", "required": False, "description": "RFC 5545 recurrence rule"},
                },
                "examples": [
                    "schedule-manager create --title 'Team standup' --priority 3",
                    "schedule-manager create --title 'Deploy v2' --due-time '2026-09-10T14:00:00' --tags 'deploy,critical'",
                ],
            },
            "get": {
                "description": "Get one of the authenticated user's schedules by ID",
                "params": {
                    "id": {"type": "integer", "required": True, "description": "Schedule ID"},
                },
                "examples": ["schedule-manager get --id 1"],
            },
            "update": {
                "description": "Update one of the authenticated user's schedules (only provided fields are changed)",
                "params": {
                    "id": {"type": "integer", "required": True, "description": "Schedule ID"},
                    "title": {"type": "string", "required": False},
                    "description": {"type": "string", "required": False},
                    "status": {"type": "string", "required": False, "enum": ["pending", "in_progress", "completed", "cancelled"]},
                    "priority": {"type": "integer", "required": False, "min": 1, "max": 5},
                    "start_time": {"type": "string", "required": False, "format": "iso8601"},
                    "due_time": {"type": "string", "required": False, "format": "iso8601"},
                    "location": {"type": "string", "required": False},
                    "tags": {"type": "string", "required": False, "description": "Comma-separated tags"},
                },
                "examples": [
                    "schedule-manager update --id 1 --status completed",
                    "schedule-manager update --id 1 --title 'Updated title' --priority 1",
                ],
            },
            "delete": {
                "description": "Soft-delete one of the authenticated user's schedules",
                "params": {
                    "id": {"type": "integer", "required": True},
                },
                "examples": ["schedule-manager delete --id 1"],
            },
            "complete": {
                "description": "Mark one of the authenticated user's schedules as completed",
                "params": {
                    "id": {"type": "integer", "required": True},
                },
                "examples": ["schedule-manager complete --id 1"],
            },
            "list": {
                "description": "List the authenticated user's schedules with pagination, filtering, and sorting",
                "params": {
                    "page": {"type": "integer", "required": False, "default": 1, "min": 1},
                    "page_size": {"type": "integer", "required": False, "default": 20, "min": 1, "max": 100},
                    "status": {"type": "string", "required": False, "enum": ["pending", "in_progress", "completed", "cancelled"]},
                    "priority": {"type": "integer", "required": False, "min": 1, "max": 5},
                    "keyword": {"type": "string", "required": False, "description": "Search keyword (matches title and description)"},
                    "sort_by": {"type": "string", "required": False, "default": "due_time", "enum": ["due_time", "created_at", "updated_at", "priority", "title"]},
                    "sort_order": {"type": "string", "required": False, "default": "asc", "enum": ["asc", "desc"]},
                },
                "examples": [
                    "schedule-manager list",
                    "schedule-manager list --status pending --sort-by priority --sort-order asc",
                    "schedule-manager list --keyword meeting --page 2 --page-size 10",
                ],
            },
            "search": {
                "description": "Search the authenticated user's schedules by keyword (matches title and description)",
                "params": {
                    "keyword": {"type": "string", "required": True, "description": "Search term"},
                    "page": {"type": "integer", "required": False, "default": 1, "min": 1},
                    "page_size": {"type": "integer", "required": False, "default": 20, "min": 1, "max": 100},
                },
                "examples": ["schedule-manager search --keyword deadline"],
            },
            "user create": {
                "description": "Management: create an account with a login name and a password",
                "params": {
                    "username": {"type": "string", "required": True},
                    "password": {"type": "string", "required": True},
                    "email": {"type": "string", "required": False, "description": "Defaults to <username>@users.local"},
                    "display_name": {"type": "string", "required": False},
                },
                "examples": ["schedule-manager user create --username alice --password '...'"],
            },
            "user list": {
                "description": "Management: list accounts (no credential is ever printed)",
                "params": {},
                "examples": ["schedule-manager user list"],
            },
            "user show": {
                "description": "Management: one account's profile and status",
                "params": {"id": {"type": "integer", "required": True}},
                "examples": ["schedule-manager user show --id 1"],
            },
            "user deactivate": {
                "description": "Management: disable sign-in, retire sessions and revoke every token. Schedules are kept.",
                "params": {"id": {"type": "integer", "required": True}},
                "examples": ["schedule-manager user deactivate --id 1"],
            },
            "user activate": {
                "description": "Management: re-enable sign-in for a disabled account",
                "params": {"id": {"type": "integer", "required": True}},
                "examples": ["schedule-manager user activate --id 1"],
            },
            "user set-password": {
                "description": "Management: rotate the password; every outstanding session cookie stops working",
                "params": {
                    "id": {"type": "integer", "required": True},
                    "password": {"type": "string", "required": True},
                },
                "examples": ["schedule-manager user set-password --id 1 --password '...'"],
            },
            "token issue": {
                "description": "Management: mint an opaque token for an account. Prints it once.",
                "params": {
                    "user": {"type": "integer", "required": True},
                    "scope": {"type": "string", "required": False, "description": f"Comma-separated; one of {', '.join(SCOPES)}"},
                    "expires": {"type": "string", "required": False, "description": "30m, 12h, 7d, 4w, or an ISO-8601 instant"},
                },
                "examples": ["schedule-manager token issue --user 1 --scope schedule.schedules:read --expires 7d"],
            },
            "token revoke": {
                "description": "Management: revoke a token by row id or by its raw value",
                "params": {
                    "token_id": {"type": "integer", "required": False},
                    "token": {"type": "string", "required": False},
                },
                "examples": ["schedule-manager token revoke --token-id 3"],
            },
            "token list": {
                "description": "Management: list token rows. Shows only the first 8 hex characters of each digest.",
                "params": {
                    "user": {"type": "integer", "required": False, "description": "Restrict to one account"},
                },
                "examples": ["schedule-manager token list --user 1"],
            },
        },
    }
    print(json.dumps(schema, indent=2, ensure_ascii=False))
    sys.exit(EXIT_OK)


# ── CLI parser ───────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    dry_run_parent = argparse.ArgumentParser(add_help=False)
    dry_run_parent.add_argument("--dry-run", action="store_true", help="Preview action without executing")

    parser = argparse.ArgumentParser(
        prog="schedule-manager",
        description="Schedule management CLI for LLM tool calling. Default output is JSON. Business commands require a bearer token.",
        epilog="Examples:\n"
               "  schedule-manager whoami\n"
               "  schedule-manager create --title 'Team standup' --priority 3\n"
               "  schedule-manager list --status pending --sort-by priority\n"
               "  schedule-manager search --keyword deadline\n"
               "  schedule-manager user create --username alice --password '...'\n"
               "  schedule-manager token issue --user 1 --expires 7d\n"
               "  schedule-manager --describe\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--human", action="store_true", help="Output human-readable text")
    parser.add_argument("--describe", action="store_true", help="Output machine-readable JSON schema and exit")
    parser.add_argument("--token", help="Bearer token. Falls back to $RHOSOCIAL_SCHEDULE_TOKEN then $RHOSOCIAL_SCHEDULE_TOKEN_FILE.")

    sub = parser.add_subparsers(dest="command")

    p_who = sub.add_parser("whoami", help="Show the authenticated user")
    p_who.set_defaults(func=_cmd_whoami)

    p_create = sub.add_parser("create", parents=[dry_run_parent], help="Create a new schedule")
    p_create.add_argument("--title", required=True, help="Schedule title (non-empty)")
    p_create.add_argument("--description", "-d", help="Detailed description")
    p_create.add_argument("--status", choices=["pending", "in_progress", "completed", "cancelled"])
    p_create.add_argument("--priority", type=int, choices=range(1, 6), help="Priority 1-5 (default: 3)")
    p_create.add_argument("--start-time", help="ISO 8601 start time")
    p_create.add_argument("--due-time", help="ISO 8601 deadline")
    p_create.add_argument("--location", help="Location")
    p_create.add_argument("--tags", help="Comma-separated tags")
    p_create.add_argument("--rrule", help="RFC 5545 recurrence rule")
    p_create.set_defaults(func=_cmd_create)

    p_get = sub.add_parser("get", help="Get a schedule by ID")
    p_get.add_argument("--id", type=int, required=True, help="Schedule ID")
    p_get.set_defaults(func=_cmd_get)

    p_update = sub.add_parser("update", parents=[dry_run_parent], help="Update a schedule (only provided fields change)")
    p_update.add_argument("--id", type=int, required=True, help="Schedule ID")
    p_update.add_argument("--title", help="New title")
    p_update.add_argument("--description", "-d", help="New description")
    p_update.add_argument("--status", choices=["pending", "in_progress", "completed", "cancelled"])
    p_update.add_argument("--priority", type=int, choices=range(1, 6))
    p_update.add_argument("--start-time", help="New ISO 8601 start time")
    p_update.add_argument("--due-time", help="New ISO 8601 deadline")
    p_update.add_argument("--location", help="New location")
    p_update.add_argument("--tags", help="New comma-separated tags")
    p_update.set_defaults(func=_cmd_update)

    p_delete = sub.add_parser("delete", parents=[dry_run_parent], help="Soft-delete a schedule")
    p_delete.add_argument("--id", type=int, required=True, help="Schedule ID")
    p_delete.set_defaults(func=_cmd_delete)

    p_complete = sub.add_parser("complete", parents=[dry_run_parent], help="Mark a schedule as completed")
    p_complete.add_argument("--id", type=int, required=True, help="Schedule ID")
    p_complete.set_defaults(func=_cmd_complete)

    p_list = sub.add_parser("list", help="List schedules with pagination, filtering, sorting")
    p_list.add_argument("--page", type=int, default=1, help="Page number (default: 1)")
    p_list.add_argument("--page-size", type=int, default=20, help="Items per page (default: 20)")
    p_list.add_argument("--status", choices=["pending", "in_progress", "completed", "cancelled"])
    p_list.add_argument("--priority", type=int, choices=range(1, 6))
    p_list.add_argument("--keyword", "-k", help="Search keyword")
    p_list.add_argument("--sort-by", default="due_time", choices=["due_time", "created_at", "updated_at", "priority", "title"])
    p_list.add_argument("--sort-order", default="asc", choices=["asc", "desc"])
    p_list.set_defaults(func=_cmd_list)

    p_search = sub.add_parser("search", help="Search schedules by keyword")
    p_search.add_argument("--keyword", "-k", required=True, help="Search term")
    p_search.add_argument("--page", type=int, default=1, help="Page number (1-based)")
    p_search.add_argument(
        "--page-size", type=int, default=20, help="Items per page (max 100)"
    )
    p_search.set_defaults(func=_cmd_search)

    p_user = sub.add_parser("user", help="Management: accounts in rhosocial.user")
    user_sub = p_user.add_subparsers(dest="user_command")

    p_ucreate = user_sub.add_parser("create", help="Create an account with a password")
    p_ucreate.add_argument("--username", required=True)
    p_ucreate.add_argument("--password", required=True)
    p_ucreate.add_argument("--email")
    p_ucreate.add_argument("--display-name")
    p_ucreate.set_defaults(func=_cmd_user_create)

    p_ulist = user_sub.add_parser("list", help="List accounts")
    p_ulist.set_defaults(func=_cmd_user_list)

    p_ushow = user_sub.add_parser("show", help="Show one account")
    p_ushow.add_argument("--id", type=str, required=True, help="User id (integer key)")
    p_ushow.set_defaults(func=_cmd_user_show)

    p_udeact = user_sub.add_parser("deactivate", help="Disable sign-in and revoke every token")
    p_udeact.add_argument("--id", type=str, required=True, help="User id (integer key)")
    p_udeact.set_defaults(func=_cmd_user_deactivate)

    p_uact = user_sub.add_parser("activate", help="Re-enable sign-in")
    p_uact.add_argument("--id", type=str, required=True, help="User id (integer key)")
    p_uact.set_defaults(func=_cmd_user_activate)

    p_upass = user_sub.add_parser("set-password", help="Rotate an account's password")
    p_upass.add_argument("--id", type=str, required=True, help="User id (integer key)")
    p_upass.add_argument("--password", required=True)
    p_upass.set_defaults(func=_cmd_user_set_password)

    p_token = sub.add_parser("token", help="Management: opaque MCP credentials")
    token_sub = p_token.add_subparsers(dest="token_command")

    p_tissue = token_sub.add_parser("issue", help="Mint a token for an account")
    p_tissue.add_argument("--user", type=str, required=True, help="User id (integer key)")
    p_tissue.add_argument("--scope", help=f"Comma-separated; one of {', '.join(SCOPES)}")
    p_tissue.add_argument("--expires", help="30m, 12h, 7d, 4w, or an ISO-8601 instant")
    p_tissue.set_defaults(func=_cmd_token_issue)

    p_trevoke = token_sub.add_parser("revoke", help="Revoke a token")
    p_trevoke.add_argument("--token-id", type=int)
    p_trevoke.add_argument("--token")
    p_trevoke.set_defaults(func=_cmd_token_revoke)

    p_tlist = token_sub.add_parser("list", help="List tokens (digests only)")
    p_tlist.add_argument("--user", type=str, help="Restrict to one account")
    p_tlist.set_defaults(func=_cmd_token_list)

    return parser


# ── Main ─────────────────────────────────────────────────────────────────────

async def _run(args: argparse.Namespace) -> None:
    if not args.command:
        _err("MISSING_COMMAND", "No command specified. Use --help for usage.", EXIT_ARGS)
    if args.command in MANAGEMENT_COMMANDS:
        attr = "user_command" if args.command == "user" else "token_command"
        if not getattr(args, attr, None):
            _err(
                "MISSING_COMMAND",
                f"'{args.command}' needs a subcommand. Use --help.",
                EXIT_ARGS,
            )
    _ARGS.__dict__.update(vars(args))
    if args.command in MANAGEMENT_COMMANDS and get_identity_config().is_agentplane:
        # These commands edit accounts and credentials in rhosocial.user, which
        # exist only under the standalone identity system.  Refusing here rather
        # than failing later keeps the message about the deployment instead of
        # about a missing table.
        _err(
            "IDENTITY_MODE",
            "'user' and 'token' manage local accounts, which exist only under "
            "RHOSOCIAL_SCHEDULE_IDENTITY_SYSTEM=local. Accounts and tokens come "
            "from the central identity system when it is 'agentplane'.",
            EXIT_FORBIDDEN,
        )
    pool = await _init(args)
    if pool is None:
        return
    try:
        # One connection for the whole command: every model resolves to it, and
        # the command's transactions all live inside this scope.  Authentication
        # is inside it too, because it is a query and there is no other scope to
        # be in.
        async with connection(pool):
            if args.command not in MANAGEMENT_COMMANDS:
                try:
                    token = getattr(args, "token", None) or get_token()
                except DatabaseError as e:
                    _err("CONFIG_ERROR", str(e), EXIT_GENERAL)
                    return
                if not await _authenticate(token):
                    return
            await args.func(args)
    finally:
        await close_pool(pool)


def main() -> None:
    # Before anything else: the ORM logs every statement at DEBUG, and those
    # lines would land on the same stream as the JSON envelope.
    configure_logging()
    parser = _build_parser()
    args = parser.parse_args()
    try:
        if args.describe:
            _describe()
            return
        asyncio.run(_run(args))
    except KeyboardInterrupt:
        sys.exit(EXIT_GENERAL)
    except SystemExit:
        raise
    except ScheduleManagerError as exc:
        _err("SCHEDULE_MANAGER_ERROR", str(exc), EXIT_GENERAL)
    except DatabaseError as exc:
        _err("CONFIG_ERROR", str(exc), EXIT_GENERAL)
    except Exception as exc:  # noqa: BLE001 - the envelope is the contract here
        # A traceback on stdout would break every caller that parses JSON.
        print(f"unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        _err("INTERNAL_ERROR", f"{type(exc).__name__}: {exc}", EXIT_GENERAL)


if __name__ == "__main__":
    main()
