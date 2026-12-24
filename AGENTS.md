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
├── config.py       # DB + server + identity-system configuration (env vars, .env)
├── db.py           # shared backend wiring — see the note below
├── errors.py       # Unauthenticated / AccountClosed / UsernameTaken
├── identity.py     # current_user_id(): the only place identity is read (a text key)
├── auth.py         # which scope each MCP tool needs (MCP_TOOL_SCOPES)
├── credentials.py  # credential source of the selected identity system
├── models/         # ActiveRecord models
│   ├── base.py     # UserScopedQuery / UserOwnedMixin / JsonbListMixin
│   ├── user.py     # User + UserAccountMixin
│   ├── token.py    # ApiToken + ApiTokenScope
│   └── schedule.py # Schedule
├── schema/         # PostgreSQL DDL as named queries (IF NOT EXISTS; no migrations)
│   ├── _column.py  # ColumnClauses / StatementClauses builders
│   ├── queries.py  # one named expression per statement (CLI-executable)
│   ├── migrations.py # CreateSchema: applies them in order
│   └── __init__.py # ordering metadata + programmatic apply for tests
├── mcp_server.py   # Streamable HTTP MCP server
├── cli.py          # CLI entry point
└── setup_db.py     # schema bootstrap
```

## Hard rules

These are load-bearing. Changing one without reading the reasoning can open a
cross-user data leak.

1. **Identity is never a tool or command argument.** No `user_id` parameter
   anywhere. It comes from the bearer token, resolved at the start of each
   operation.

2. **No MCP tool may enumerate across users.** `User` and `ApiToken` are
   deliberately *not* user-scoped models, because management commands need
   cross-user reads. Exposing them as tools would be a full user dump. The same
   applies to `Schedule.unscoped()`.

3. **Do not query `sm_schedules`, `sm_users`, `sm_api_tokens` or
   `sm_api_token_scopes` with `CTEQuery`, `SetOperationQuery` or
   `backend.execute`.** Those bypass `Model.query()` and are the only path that
   can miss the user filter. There is no hand-written SQL in the application at
   all — the schema is assembled in `schema/` — so this rule has nothing to route
   around.

4. **The MCP assembly is agentplane's `build_mcp_app`, and scopes are enforced
   per tool.** `MCPServer(auth=auth_settings(issuer, resource),
   token_verifier=<the one source>)` plus `build_mcp_app(server,
   config=ServiceConfig(...), verifier=<the same source>,
   resolve_projection=False, transport_security=...)`. The RFC 9728 document,
   the per-tool 403 with its `scope=` challenge and the request-body cap all
   come from that assembly — do not hand-write a second gate, and do not set
   `AuthSettings.required_scopes` (the SDK's requirement is all-or-nothing,
   which would lock a read-only token out of reads too). The tool map is
   `auth.MCP_TOOL_SCOPES`; `whoami` is declared as needing `NO_SCOPE`, because
   agentplane's policy refuses a tool name absent from the map. In `local` mode
   the protected-resource endpoint answers **404**: there is no authorization
   server to advertise, and a document naming one would send a client to a host
   that cannot issue for it.

   A credential that does not resolve is passed through untouched so the SDK
   owns every 401. The gate resolves it through the deployment's source
   (`credentials.py`), which is what keeps `agentplane` mode off the account
   tables. The scope vocabulary is defined **once**, in `models/user.py`.

5. **`sm_api_tokens` stores only a SHA-256 digest.** There is no plaintext
   column and none may be added. Tokens are 256-bit random secrets, so a slow
   password hash buys nothing; if a token is ever given a low entropy, revisit
   that.

6. **Use `db.create_pool()` and `db.connection()`, not `Model.configure()`.**
   `Model.configure()` is per-class and opens a separate connection for each
   model it is called on, so a transaction opened through one model does not
   cover statements issued through another. A single shared connection is not
   the answer either — concurrent requests would interleave on it. The pool
   publishes the backend on a ContextVar that `Model.backend()` reads before
   `__backend__`, so every model resolves to the same connection inside the
   context while different tasks get different connections.

7. **Management commands need no token.** `user open` provisions the first
   token, so requiring one would be circular. `user` and `token` are authorised
   by local access — whoever can run the process already holds the database
   credentials in its environment. They must never be exposed over the network,
   they exist only under `SCHEDULE_IDENTITY_SYSTEM=local`, and the server
   startup never invokes them.

8. **The identity system is chosen at deployment; the row owner is a text key.**
   `SCHEDULE_IDENTITY_SYSTEM` is `local` (this service's own opaque tokens,
   bound by construction, revocation immediate) or `agentplane` (a central
   OIDC issuer's JWTs, verified locally against a cached JWKS with no
   request-path round trip to the issuer). `sm_users.id`,
   `sm_api_tokens.user_id` and `sm_schedules.user_id` are one `VARCHAR(64)`
   type in both modes: the token's `sub` under `agentplane`, a locally minted
   UUID under `local`. There is no projection table mapping one onto the other,
   and `whoami` reports the key rather than a directory name: a standalone
   deployment reads its own `sm_users` row, while a console deployment keeps no
   local row to read.

9. **Every table is prefixed `sm_`.** The database may be shared with other
   services, and `users` / `schedules` are names another service will also want.
   A table name is declared once, on the model (`table_name()`), and `schema/`
   reads it back rather than repeating the string; index names are derived from
   the table name for the same reason — PostgreSQL puts every index in one
   namespace, so a colliding index name takes down the whole provisioning
   migration. Adding a table without the prefix is a cross-service outage
   waiting for someone else's deploy.

10. **`agentplane` mode never reads this service's account tables on the
    request path.** The credential check is the JWT alone, and `whoami` answers
    from the token. `sm_users` and `sm_api_tokens` exist for `local` mode and
    its management commands; a deployment without them must still serve every
    tool.

## Rules

See `.claude/rules/` for detailed conventions:
- `project-overview.md` — architecture and purpose
- `code-style.md` — Python coding conventions
- `database-conventions.md` — model and DDL patterns
- `testing.md` — test framework and patterns
