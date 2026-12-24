# Project Overview

## Purpose

A schedule/task management system that exposes its functionality through:
1. **MCP tools over Streamable HTTP** — for LLM tool calling via the official
   `mcp` Python SDK, authenticated with a bearer token
2. **CLI commands** — same token, presented with `--token` / `SCHEDULE_TOKEN`

Both surfaces share one credential source and one scoping mechanism
(`UserScopedQuery`), so a token behaves identically on either.

## Identity

Every operation resolves a token to exactly one identity before touching data:

| Transport | Token arrives as |
|---|---|
| Streamable HTTP | `Authorization: Bearer <token>` header |
| CLI | `--token`, `SCHEDULE_TOKEN`, or `SCHEDULE_TOKEN_FILE` |

The identity system is chosen once, at deployment
(`SCHEDULE_IDENTITY_SYSTEM`), and never per request:

- **`local`** — this service's own opaque random tokens, stored as SHA-256
  digests, revoked rather than deleted. Accounts live in `sm_users`.
- **`agentplane`** — a central OIDC issuer's JWTs, verified locally against a
  cached JWKS (signature, issuer, audience, expiry; no request-path round trip
  to the issuer). `sm_users` / `sm_api_tokens` are not read at all, and the
  `user` / `token` management commands are refused.

The SDK's `AuthContextMiddleware` validates the header and publishes the result
on a request-scoped ContextVar; the CLI binds the same principal explicitly.
Both are read by `identity.current_user_id()`, which is the only place identity
is obtained. It returns an opaque **text** key: the token's `sub` under
`agentplane`, the `sm_users.id` UUID under `local`. Every user-scoped column
(`sm_schedules.user_id`, `sm_api_tokens.user_id`) is that same `VARCHAR(64)`
type, so there is no projection table between the two systems.

## Core Concepts

- **Schedule** — A task or event with title, description, status, priority, timing, and recurrence
- **User** — account holder; `is_active` is its single "is it live" flag
- **ApiToken** — one bearer credential, invalidated by `revoked_at`
- **ApiTokenScope** — one granted scope per row, composite primary key
- Uses PostgreSQL with JSONB for tags/rdate/exdate fields
- Soft delete via `deleted_at` timestamp (never hard-deletes)
- Auto-managed `created_at`/`updated_at` timestamps
- Scope vocabulary is closed: `schedule.schedules:read`, `schedule.schedules:write`
  (`<app_id>.<resource>:<action>`, with `app_id` matching the published manifest)

## Dependencies

- `rhosocial-activerecord` — ORM (ActiveRecord pattern, Python)
- `rhosocial-activerecord-postgres` — PostgreSQL backend (psycopg3)
- `mcp[cli]` — Official MCP Python SDK v2 with FastMCP
- `python-dateutil` — RFC 5545 RRULE parsing
