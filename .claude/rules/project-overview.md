# Project Overview

## Purpose

A schedule/task management system that exposes its functionality through:
1. **MCP tools over Streamable HTTP** — for LLM tool calling via the official
   `mcp` Python SDK, authenticated with a bearer token
2. **CLI commands** — same token, presented with `--token` /
   `RHOSOCIAL_SCHEDULE_TOKEN`

A standalone deployment also serves a **browser sign-in page** on its own origin
(the library's `LocalLoginSurface`), so a human can sign in with a username and
password without a central identity provider.

Both token surfaces share one credential source and one scoping mechanism
(`UserScopedQuery`), so a token behaves identically on either.

## Identity

Every operation resolves a credential to exactly one identity before touching
data:

| Transport | Token arrives as |
|---|---|
| Streamable HTTP | `Authorization: Bearer <token>` header |
| CLI | `--token`, `RHOSOCIAL_SCHEDULE_TOKEN`, or `..._TOKEN_FILE` |
| Browser (local mode) | a signed, host-only session cookie set by `/auth/login` |

The identity system is chosen once, at deployment
(`RHOSOCIAL_SCHEDULE_IDENTITY_SYSTEM`), and never per request:

- **`local`** — this service signs people in itself. Accounts, profiles and
  passwords are `rhosocial.user` rows (`users` / `user_infos` /
  `password_auths`); MCP callers present an opaque token from the library's
  `local_tokens` table, stored as a SHA-256 digest and revoked rather than
  deleted. The sign-in page and its session verifier are the library's.
- **`agentplane`** — a central OIDC issuer's JWTs, verified locally against a
  cached JWKS (signature, issuer, audience, expiry; no request-path round trip
  to the issuer). No local row is read and no local identity is constructed at
  all; the `user` / `token` management commands are refused.

The SDK's `AuthContextMiddleware` validates the header and publishes the result
on a request-scoped ContextVar; the CLI binds the same principal explicitly.
Both are read by `identity.current_user_id()`, which is the only place identity
is obtained. It returns an opaque **text** key: the token's `sub` under
`agentplane`, the local user id rendered as text under `local`. Every
user-scoped column (`sm_schedules.user_id`) is that same `VARCHAR(64)` type, so
there is no projection table between the two systems.

## Core Concepts

- **Schedule** — a task or event with title, description, status, priority,
  timing and recurrence. Owned by one text key; `sm_schedules` is the only table
  this service defines.
- **Identity** — `users` (+ `session_epoch`), `user_infos` (username / status),
  `password_auths` and `local_tokens`, all owned by `rhosocial.user`. The
  service creates them through the library's named queries, qualified to its
  own schema, and manages them through `LocalAccounts`.
- Uses PostgreSQL with JSONB for tags/rdate/exdate fields
- Soft delete via `deleted_at` timestamp (never hard-deletes)
- Auto-managed `created_at`/`updated_at` timestamps
- Scope vocabulary is closed: `schedule.schedules:read`, `schedule.schedules:write`
  (`<app_id>.<resource>:<action>`, with `app_id` matching the published manifest)

## Dependencies

Every sibling below is a `git+https` direct reference in `pyproject.toml` (refs
are listed in `AGENTS.md`), never a bare package name and never a local path.

- `rhosocial-activerecord` — ORM (ActiveRecord pattern, Python)
- `rhosocial-activerecord-postgres` — PostgreSQL backend (psycopg3)
- `rhosocial-user` — identity rows, credentials, sessions, tokens, sign-in surface
- `rhosocial-agentplane[mcp]` — MCP assembly, scope gate, JWKS verifier
- `mcp[cli]` — Official MCP Python SDK v2 with `MCPServer`
- `python-dateutil` — RFC 5545 RRULE parsing
- `rhosocial-webui` — shared design system served at `/static/webui`
