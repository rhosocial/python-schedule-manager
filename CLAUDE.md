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

Every sibling is a `git+https` direct reference in `pyproject.toml`, never a
bare package name and never a local path, so CI, the image and a developer's
venv resolve the same branch:

| distribution | ref |
|---|---|
| `rhosocial-activerecord` | `feature/backend-suggestions` |
| `rhosocial-activerecord-postgres` | `feature/backend-suggestions` |
| `rhosocial-agentplane[mcp]` | `main` |
| `rhosocial-user` | `main` |
| `rhosocial-webui` (`web` extra) | `main` |

The two ORM refs move together: a core/postgres mismatch fails at import.
`rhosocial-user` and `rhosocial-webui` live in private repositories, so a
workflow that installs them needs the checkout-credential rewrite described
under "Identity and dependency direction".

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
├── permissions.py  # human-readable scope declarations + six-language locale negotiation
├── permissions_web.py  # /admin/permissions: read-only browser surface, both identity modes
├── locales/        # six UN working languages for the permission page
├── models/         # ActiveRecord models this service owns
│   ├── base.py     # UserScopedQuery / UserOwnedMixin / JsonbListMixin
│   ├── schedule.py # Schedule
│   └── impl/       # the dialect-specific half of the models
│       └── postgres/
│           ├── schema.py    # ColumnClauses / StatementClauses + one named query per statement
│           ├── migration.py # CreateSchema: applies them in order
│           └── __init__.py  # ordering metadata + programmatic apply for tests
├── templates/      # base.html shell + permissions.html declaration page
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
   the schema is assembled in `models/impl/postgres/schema.py` — so this rule
   has nothing to route around.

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
   never repeated in `models/impl/postgres/schema.py`.

10. **`agentplane` mode constructs nothing local.** No sign-in surface, no
    password seam, no local token verifier, no `get_login_config()` read. The
    credential check is the JWT alone, and `whoami` answers from the token. The
    `local` rows exist for standalone deployments and their management commands;
    a console deployment must serve every tool without them.

## Identity and dependency direction

Identity is agentplane's capability, not this service's private assembly. Under
the family norm a domain application injects four things and nothing else — the
row owner (`(issuer, subject)` → this application's row), the scope table, the
evidence threshold, and the action binding — while a deployment picks one of the
framework's two full implementations (`ConsoleIdentityProvider`,
`LocalIdentityProvider`) at assembly time. The framework does not ship
`identity/` yet, so this service still wires its own credential source per mode
in `credentials.py`; when it lands, that wiring becomes an injection and the four
pieces stay where they are. `_Assembly` in `mcp_server.py` is the only place that
branches on the mode, and the only place that decides whether a local identity is
constructed at all. Tools, `identity.current_user_id()` and the CLI see a
principal, never a mode.

The evidence threshold this service injects is **none**: no action here needs a
fresh or strong re-authentication, because no action here hands out a credential.

- **Dependency direction is one way**: `rhosocial.user` (library) ←
  `rhosocial-agentplane` ← this service. `rhosocial.user` must never import
  agentplane or a domain application. This service must never import
  `rhosocial.agentplane_console`: the console consumes the framework, it is not
  something a domain application depends on.
- **No request-path round trip**: authorization is decided here (the scope table
  plus `UserScopedQuery`); a credential is judged locally — JWKS in
  `agentplane` mode, `local_tokens` plus the account row in `local` mode. No
  request path calls the issuer or the console.
- **`rhosocial-user` is a direct dependency for now**: `local` is the default
  mode and its identity rows are part of the schema this service provisions, so
  `db.py`, `models/impl/postgres/schema.py`, `accounts.py` and `local_login.py`
  import it
  (the last three at module level). The norm is that a domain application
  declares only agentplane and receives `rhosocial.user` through agentplane's
  `local-identity` extra; that extra does not exist yet, so the declaration stays
  and moves out when it lands.
- **Checkout credentials in CI**: a workflow that installs the private siblings
  rewrites the GitHub URL before `pip install`, reusing the one token secret that
  workflow defines and inventing no second one:
  `git config --global url."https://x-access-token:${TOKEN}@github.com/".insteadOf "https://github.com/"`.
  A public sibling needs no rewrite. This repository has no workflows yet; when
  it gets them, that step is what lets `pip install -e ".[dev]"` resolve
  `pyproject.toml` as written, so no sibling is ever checked out by local path.
- **No User Task mechanism.** Nothing an Agent can ask for here needs a human's
  own session: schedules are edited by the user who owns them, and accounts and
  tokens are provisioned by the operator's CLI, which is not reachable as a tool.
  If such an action ever appears (browser-side token rotation is the obvious
  candidate), it is built as a User Task — one action, one read-only target, the
  Agent's bounded intent marked unverified, a TTL, and completion read back from
  the task row — never as a delegated / authorization link.

## Permission declaration

This service defines permissions (`schedule.schedules:read` and
`schedule.schedules:write`), so it declares them twice from one source.

1. **Machine-readable**: `ScheduleManifest.permissions` is generated from
   `auth.SCOPES` and published at `/.well-known/agent-app.json`. A new scope is
   added to `auth.py` first, then declared in `permissions.py`; the manifest
   takes its six-language labels from that same catalogue, so neither the names
   nor the translations live in a second list.
2. **Human-readable**: `GET /admin/permissions`, mounted on this service's own
   origin in both identity modes:
   - `local` verifies the host-only signed session cookie from
     `LocalLoginSurface` through that surface's own `session_verifier`; an
     unsigned-in browser is sent to `/auth/login?next=/admin/permissions`.
   - `agentplane` verifies the shared access-token cookie
     (`<BRAND>_SCHEDULE_IDENTITY_ACCESS_COOKIE`, default `RHOSOCIAL_ACCESS`)
     through the same `JwtTokenVerifier` / cached JWKS as the MCP gate — no
     issuer or console round trip, no local account table; an unsigned-in
     browser gets `401`.
   - **Access policy**: no admin scope exists in `auth.SCOPES`, so any
     signed-in browser account may read the page. It is read-only, performs no
     query of its own (only the shared verifier checks the account row in
     `local` mode), displays no credential and never calls the console.
   - Each scope row shows what it allows, the suggested holder, the risk and
     the tools enforcing it (derived from `auth.TOOL_SCOPES`). The page also
     names this application, related systems (issuer / sign-in / console from
     config), and states explicitly that it does not enumerate other
     applications of the deployment (no registry exists).
   - **Honesty about enforcement**: scopes are enforced only on MCP tools by
     agentplane's assembly; CLI commands authenticate but are authorised by
     local access and do not check scopes. The `user` / `token` management
     commands likewise are not named scopes. The page says so rather than
     claiming a CLI scope gate that does not exist.
   - UI strings and scope sentences ship in the six UN working languages
     (`en` / `zh_CN` / `ar` / `fr` / `ru` / `es`) under `locales/`; Arabic
     renders `<html dir="rtl">`.
3. **Same source**: the page and the manifest read the same scope table and the
   same tool map. `tests/test_permissions.py` asserts every scope has a
   declaration, every tool maps to a declared scope, no declaration is an
   orphan, all six catalogues load and the page renders (including Arabic RTL).
4. **Deployment consistency**: where a deployment provisions the issuer's
   client-scope catalogue, it is generated from the manifest — never hand-written
   in a realm file or a deploy script.

## Rules

See `.claude/rules/` for detailed conventions:
- `project-overview.md` — architecture and purpose
- `code-style.md` — Python coding conventions
- `database-conventions.md` — model and DDL patterns
- `testing.md` — test framework and patterns
