# src/schedule_manager/tables.py
"""Table and index names, in one place.

Replaces four hardcoded ``sm_`` literals. Those were not a naming choice so much
as an accident of a single deployment: two deployments of this service sharing a
PostgreSQL instance — dev/staging/prod, or one per tenant — would either fail to
create tables or, under ``IF NOT EXISTS``, **silently share schedules,
principals and tokens** with whichever came up first.  A revocation in one
environment would take effect in the other.

The prefix is therefore configuration, validated at import, and every model and
every DDL builder reads its name from here.  The schema modules already derive
``TABLE_NAME`` from the model rather than repeating the string, so there is one
place to change and no second copy to fall out of step.

`rhosocial-mcpserver` is not a dependency for the naming itself — that would put
an MCP resource-server library in the path of a service that has no reason to
talk MCP — so the resolver is imported from the core library, where the same
implementation already lives for the authorization server's benefit.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv
from rhosocial.activerecord.backend.naming import MAX_IDENTIFIER_BYTES, TableNamespace

__all__ = ["BARE", "DEFAULT_PREFIX", "MAX_IDENTIFIER_BYTES", "TABLES", "TableNamespace"]

DEFAULT_PREFIX = "sm"

#: Bare table names.  Declared here so a model and its DDL cannot be handed
#: different spellings, and so renaming is one edit rather than a grep.
BARE = {
    "schedules": "schedules",
    "users": "users",
    "api_tokens": "api_tokens",
    "api_token_scopes": "api_token_scopes",
}


def _prefix() -> str:
    """The configured prefix, or the default.

    Read once at import because model ``__table_name__`` is a class attribute:
    it is evaluated when the class is defined, so a value that changed later
    would leave half the process naming one table and half another.  Reading it
    late is a bug this design cannot express.
    """
    if not os.environ.get("DOTENV_LOADED"):
        load_dotenv()
        os.environ["DOTENV_LOADED"] = "1"
    return os.environ.get("SCHEDULE_TABLE_PREFIX", DEFAULT_PREFIX)


#: Resolved once.  A bad prefix raises here, at import, with the name in the
#: message -- rather than on the first query, by which time a client is retrying.
TABLES = TableNamespace(_prefix())