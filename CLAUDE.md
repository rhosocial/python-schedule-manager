# Schedule Manager

Schedule management system exposing MCP tools and CLI commands for LLM tool calling.
Multi-user: every request carries a bearer token, and every read is scoped to the
user that token resolves to. A standalone deployment also serves a browser
sign-in page on its own origin; a console deployment trusts the central issuer
and constructs no local identity at all.

## Tech Stack

- Python 3.12+
- `rhosocial-activerecord` ORM (ActiveRecord pattern)
- `rhosocial-activerecord-postgres` (PostgreSQL backend via psycopg3)
- `rhosocial-user` — identity rows, password credentials, signed sessions and
  opaque tokens (including the mountable sign-in surface)
- `rhosocial-agentplane[mcp]` — the MCP assembly, scope gate, JWKS verifier
- `mcp[cli]` v2 (MCPServer) — Streamable HTTP transport
- `python-dateutil` for RFC 5545 RRULE parsing
- FastAPI/Jinja2/Babel + `rhosocial-webui` only for the standalone sign-in page

## Architecture

```
src/schedule_manager/
├── config.py       # DB + schema + server + identity + sign-in configuration
├── db.py           # shared backend wiring — see the note below
├── errors.py       # Unauthenticated / AccountClosed / UsernameTaken
├── identity.py     # current_user_id(): the only place identity is read (a text key)
├── auth.py         # scope vocabulary + which tool needs which scope
├── accounts.py     # LocalAccounts: rhosocial.user rows (create, deactivate, tokens)
├── credentials.py  # one credential source per identity system (+ pooled adapter)
├── local_login.py  # LocalIdentity: the library's sign-in surface, mounted
├── models/         # ActiveRecord models this service owns
│   ├── base.py     # UserScopedQuery / UserOwnedMixin / JsonbListMixin
│   └── schedule.py # Schedule
├── schema/         # PostgreSQL DDL as named queries (IF NOT EXISTS; no migrations)
│   ├── _column.py  # ColumnClauses / StatementClauses builders
│   ├── queries.py  # one named expression per statement (CLI-executable)
│   ├── migrations.py # CreateSchema: applies them in order
│   └── __init__.py # ordering metadata + programmatic apply for tests
├── templates/      # base.html: the shell the library's login page extends
├── mcp_server.py   # Streamable HTTP MCP server (+ surface gateway in local mode)
├── cli.py          # CLI entry point
└── setup_db.py     # schema bootstrap
```

## Hard rules

These are load-bearing. Changing one without reading the reasoning can open a
cross-user data leak.

1. **Identity is never a tool or command argument.** No `user_id` parameter
   anywhere. It comes from the verified credential, resolved at the start of each
   operation.

2. **No MCP tool may enumerate across users.** `LocalAccounts` is management
   code for the CLI only; exposing it as a tool would be a full user dump. The same
   applies to `Schedule.unscoped()`.

3. **Do not query `sm_schedules`, or `rhosocial.user`'s `users` / `user_infos` /
   `password_auths` / `local_tokens` with `CTEQuery`, `SetOperationQuery` or
   `backend.execute`.** Those bypass `Model.query()` and are the only path that
   can miss the user filter. There is no hand-written SQL on the request path —
   the schema is assembled in `schema/` — so this rule has nothing to route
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
   owns every 401. The scope vocabulary is defined **once**, in `auth.py`.

5. **`local_tokens` stores only a SHA-256 digest.** There is no plaintext column
   and none may be added. Tokens are 256-bit random secrets, so a slow password
   hash buys nothing; if a token is ever given a low entropy, revisit that.
   The table itself belongs to `rhosocial.user` — this service does not define
   a copy of it.

6. **Use `db.create_pool()` and `db.connection()`, not `Model.configure()`.**
   `Model.configure()` is per-class and opens a separate connection for each
   model it is called on, so a transaction opened through one model does not
   cover statements issued through another. A single shared connection is not
   the answer either — concurrent requests would interleave on it. The pool
   publishes the backend on a ContextVar that `Model.backend()` reads before
   `__backend__`, so every model (this service's `Schedule` and the identity
   rows) resolves to the same connection inside the context while different
   tasks get different connections.

7. **Management commands need no token.** `user create` provisions the first
   account, so requiring one would be circular. `user` and `token` are authorised
   by local access — whoever can run the process already holds the database
   credentials in its environment. They must never be exposed over the network,
   they exist only under `RHOSOCIAL_SCHEDULE_IDENTITY_SYSTEM=local`, and the
   server startup never invokes them. They edit `rhosocial.user` rows through
   `LocalAccounts`; there is no `sm_users` and no `sm_api_tokens` to provision.

8. **The identity system is chosen at deployment; the row owner is a text key.**
   `RHOSOCIAL_SCHEDULE_IDENTITY_SYSTEM` is `local` (the library's opaque tokens
   and signed sessions, bound by construction, revocation immediate) or
   `agentplane` (a central OIDC issuer's JWTs, verified locally against a cached
   JWKS with no request-path round trip to the issuer). `sm_schedules.user_id`
   is one `VARCHAR(64)` column in both modes: the token's `sub` under
   `agentplane`, the local user id rendered as text under `local`. There is no
   projection table mapping one onto the other, and `whoami` reports the key
   rather than a directory name: a standalone deployment reads its own
   `user_infos` row, while a console deployment constructs no local identity and
   keeps no local row to read.

9. **Identity tables are `rhosocial.user`'s; the schema is this service's.**
   `users`, `user_infos`, `password_auths` and `local_tokens` are created by the
   library's named queries with `schema=` — one definition, not a copy that
   drifts the first time the library adds a column — and their foreign keys are
   qualified to the same schema (`REFERENCES "<schema>"."users"(...)`).
   `sm_schedules` keeps its `sm_` prefix because it is this service's own row;
   the schema (default `schedule`, `RHOSOCIAL_SCHEDULE_DB_SCHEMA`) is what keeps
   both out of another service's way. Table names are read off the models and
   never repeated in `schema/`.

10. **`agentplane` mode constructs nothing local.** No sign-in surface, no
    password seam, no local token verifier, no `get_login_config()` read. The
    credential check is the JWT alone, and `whoami` answers from the token. The
    `local` rows exist for standalone deployments and their management commands;
    a console deployment must serve every tool without them.

## Rules

See `.claude/rules/` for detailed conventions:
- `project-overview.md` — architecture and purpose
- `code-style.md` — Python coding conventions
- `database-conventions.md` — model and DDL patterns
- `testing.md` — test framework and patterns
