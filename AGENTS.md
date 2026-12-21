# Schedule Manager

Schedule management system exposing MCP tools and CLI commands for LLM tool calling.
Multi-user: every request carries a bearer token, and every read is scoped to the
user that token resolves to.

## Tech Stack

- Python 3.12+
- `rhosocial-activerecord` ORM (ActiveRecord pattern)
- `rhosocial-activerecord-postgres` (PostgreSQL backend via psycopg3)
- `mcp[cli]` v2 (MCPServer) — Streamable HTTP transport
- `python-dateutil` for RFC 5545 RRULE parsing

## Architecture

```
src/schedule_manager/
??? config.py       # DB, identity DB, server and token configuration (env vars, .env fallback)
??? db.py           # two pools: this service's tables and the identity application's
??? errors.py       # domain exceptions
??? identity.py     # current_subject(): the only place identity is read
??? auth.py         # per-tool scope table + one-resolution-per-request memo
??? credentials.py  # credential source for the selected identity system
??? scopes.py       # the closed scope vocabulary, defined once
??? models/
?   ??? base.py     # UserScopedQuery / UserOwnedMixin / JsonbListMixin
?   ??? schedule.py # Schedule
??? schema/         # hand-written PostgreSQL DDL (IF NOT EXISTS; no migrations)
?   ??? _column.py  # column() / create_index() helpers
?   ??? schedules.py
?   ??? __init__.py # create_all() / drop_all()
??? mcp_server.py   # Streamable HTTP MCP server
??? cli.py          # CLI entry point
??? setup_db.py     # schema bootstrap
```

The identity tables (users, credentials, access tokens) belong to the identity
application and are created by its own migrations. This service connects to the
identity database read-only and never creates, migrates or writes those tables.

## Hard rules

These are load-bearing. Changing one without reading the reasoning can open a
cross-user data leak.

1. **Identity is never a tool or command argument.** No `user_id` parameter
   anywhere. It comes from the bearer token, resolved at the start of each
   operation.

2. **No MCP tool may enumerate across users.** The identity application's
   models are deliberately *not* user-scoped, because its own management
   commands need cross-user reads. They must never be exposed as tools here.
   The same applies to `Schedule.unscoped()`.

3. **Do not query `sm_schedules` with `CTEQuery`, `SetOperationQuery` or
   `backend.execute`.** Those bypass `Model.query()` and are the only path that
   can miss the user filter. The identity tables are read only through the
   identity application's own credential helper, never by ad-hoc SQL.

4. **Scopes are enforced per tool, not globally.** `AuthSettings.required_scopes`
   is deliberately empty -- the SDK's requirement is all-or-nothing, which would
   lock a read-only token out of reads too. The check lives in
   `_ScopeEnforcement` at the ASGI layer, because only there can a 403 be
   produced; a `ServerMiddleware` would surface as a JSON-RPC error under a 200.
   A token that cannot be resolved is passed through untouched so the SDK owns
   every 401. The scope vocabulary is defined **once**, in `scopes.py`.

5. **This service stores no credential.** Accounts, password hashes, sessions
   and access-token digests belong to the identity application. Do not add a
   user, password or token column here.

6. **Use `db.create_pool()` / `db.connection()` for domain data and
   `db.create_identity_pool()` / `db.identity_connection()` for identity reads,
   not `Model.configure()`.** `Model.configure()` is per-class and opens a
   separate connection for each model, so a transaction opened through one model
   does not cover statements issued through another. The pool publishes the
   backend on a ContextVar that `Model.backend()` reads before `__backend__`.

7. **Account and token management is the identity application's job.** Use
   `rar-user` against the identity database; this CLI only authenticates a
   caller and manages that caller's schedules.

8. **The identity system is chosen at deployment.** `SCHEDULE_IDENTITY_SYSTEM`
   is `local` (opaque access tokens) or `agentplane` (Keycloak JWTs); never a
   per-request header or argument, and never a second user store.

9. **Every table this service owns is prefixed `sm_`.** The database may be
   shared with other services. A table name is declared once, on the model
   (`table_name()`); index names are derived from it because PostgreSQL puts
   every index in one namespace.

## Rules

See `.claude/rules/` for detailed conventions:
- `project-overview.md` — architecture and purpose
- `code-style.md` — Python coding conventions
- `database-conventions.md` — model and DDL patterns
- `testing.md` — test framework and patterns
