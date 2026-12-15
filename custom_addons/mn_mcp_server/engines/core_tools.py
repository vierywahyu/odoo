# -*- coding: utf-8 -*-
"""Shared constants and helpers for every mn_mcp_server area (no Odoo import: test_meta checks).

* ``INTERNAL``  the module-private sentinel object. Server code that must pass a lock (the append-only audit, the
  retention purge, the demo loader) calls ``rec.with_context(**internal_ctx())``; the check is ``is_internal(env)``
  = ``env.context.get(MCP_INTERNAL) is INTERNAL``. An RPC client sends JSON values only, never this object, so no
  client can pass a lock. Import it from HERE only (``from ..engines import core_tools as T``).
* ``ROLES`` / ``group_list(*roles)``: the four groups of plan §4 (``mn_mcp_server.group_mcp_<role>``).
* ``TOOL_NAME_RE``: the MCP tool-name pattern (``^[a-zA-Z0-9_-]{1,64}$``).
"""
import re

#: the context key of the internal bypass; its value must be the INTERNAL object itself
MCP_INTERNAL = "mn_mcp_internal"


class _Internal:
    __slots__ = ()

    def __repr__(self):
        return "<mn_mcp_server INTERNAL>"

    def __bool__(self):
        return True


INTERNAL = _Internal()


def internal_ctx(**extra):
    """``rec.with_context(**internal_ctx())``: server code passes an mn_mcp_server lock this way and no other."""
    out = {MCP_INTERNAL: INTERNAL}
    out.update(extra)
    return out


def is_internal(env):
    return env.context.get(MCP_INTERNAL) is INTERNAL


def flag(env, key):
    """A server-only context flag: True only when ``key`` carries the INTERNAL object itself."""
    return env.context.get(key) is INTERNAL


#: plan §4: user (own keys), approver (decides requests), auditor (reads audit, no secrets), manager (everything)
ROLES = ("user", "approver", "auditor", "manager")


def group_list(*roles):
    return ",".join("mn_mcp_server.group_mcp_%s" % r for r in roles)


ALL_GROUPS = group_list(*ROLES)
MANAGER_GROUPS = group_list("manager")
READ_GROUPS = group_list("auditor", "manager")

#: MCP tool names (2025-11-25 spec): letters, digits, underscore, hyphen; 1..64
TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

#: the main endpoint and the alias (plan D4)
MAIN_PATH = "/mn_mcp"
ALIAS_PATH = "/mcp"

#: plan D4: the URLs served ONLY while Enterprise's native MCP is absent (the 19.0 paths and the bare root
#: well-knowns). Everything else lives under /mn_mcp or carries the /mn_mcp suffix and is always served.
ALIAS_URLS = frozenset({
    "/mcp",
    "/mcp/oauth/authorize", "/mcp/oauth/token", "/mcp/oauth/revoke", "/mcp/oauth/register",
    "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp",
    "/.well-known/openid-configuration",
})
#: a route another module registers on one of these paths means "the native MCP server is here"
NATIVE_CLAIM_URLS = frozenset({"/mcp"})
OWN_MODULE = "mn_mcp_server"


def owning_module(python_module):
    """``odoo.addons.<name>.controllers.x`` -> ``<name>`` ('' when not an addon)."""
    parts = (python_module or "").split(".")
    return parts[2] if len(parts) > 2 and parts[:2] == ["odoo", "addons"] else ""


def native_route_claimed(pairs, own=OWN_MODULE, urls=NATIVE_CLAIM_URLS):
    """``pairs`` = iterable of (url, owning module). True when a module other than ours serves a native MCP URL."""
    return any(url in urls and module and module != own for url, module in pairs)


def native_module_installed(installed, candidates):
    """True when one of the configured native-MCP module names is installed (no name is hard-coded)."""
    names = {c.strip() for c in candidates if c and c.strip()}
    return bool(names & set(installed))


def sql_bulk_insert(cr, table, columns, rows, page=1000):
    """Plain INSERT of many rows (the demo audit history). ``rows`` = list of tuples matching ``columns``. Returns the
    new ids. Callers must flush the ORM first and invalidate the model after."""
    ids = []
    cols = ", ".join('"%s"' % c for c in columns)
    ph = "(" + ", ".join(["%s"] * len(columns)) + ")"
    for i in range(0, len(rows), page):
        chunk = rows[i:i + page]
        cr.execute('INSERT INTO "%s" (%s) VALUES %s RETURNING id' % (table, cols, ", ".join([ph] * len(chunk))),
                   [v for row in chunk for v in row])
        ids += [r[0] for r in cr.fetchall()]
    return ids
