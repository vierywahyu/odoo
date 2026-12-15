# -*- coding: utf-8 -*-
"""19.0.x -> 20.0.5.0.0, before the module's data loads (plan D2: same technical name, keep every model and field).

* The 19.0 groups were ``noupdate``: clear the flag so the 20.0 ``security/groups.xml`` can give them their
  privilege and implications (members are kept: same xmlids, same rows).
* ``mn.mcp.audit.user_id`` was a stored related field (it followed the key); it becomes a plain column frozen at
  the call. The column and its values stay as they are.
* Nothing is dropped. Safe to run twice and safe on a database that never had the module (no-op).
"""
import logging

_logger = logging.getLogger(__name__)


def _table_exists(cr, table):
    cr.execute("SELECT 1 FROM information_schema.tables WHERE table_name = %s", (table,))
    return bool(cr.fetchone())


def migrate(cr, version):
    if not version:
        return
    cr.execute("""UPDATE ir_model_data SET noupdate = false
                  WHERE module = 'mn_mcp_server' AND model = 'res.groups'
                    AND name IN ('group_mcp_user', 'group_mcp_manager')""")
    if _table_exists(cr, "mn_mcp_audit"):
        cr.execute("ALTER TABLE mn_mcp_audit ADD COLUMN IF NOT EXISTS company_id integer")
        cr.execute("ALTER TABLE mn_mcp_audit ADD COLUMN IF NOT EXISTS prev_hash varchar")
        cr.execute("ALTER TABLE mn_mcp_audit ADD COLUMN IF NOT EXISTS row_hash varchar")
        # lane L1 governance: the session of each call (mn.mcp.session is created by the module update)
        cr.execute("ALTER TABLE mn_mcp_audit ADD COLUMN IF NOT EXISTS session_id integer")
    if _table_exists(cr, "mn_mcp_api_key"):
        # lane L4: per-key "In-chat views" (MCP Apps); 19 keys follow the client's capability
        cr.execute("ALTER TABLE mn_mcp_api_key ADD COLUMN IF NOT EXISTS ui_views varchar")
        cr.execute("UPDATE mn_mcp_api_key SET ui_views = 'auto' WHERE ui_views IS NULL")
    _logger.info("mn_mcp_server pre-migrate from %s done", version)
