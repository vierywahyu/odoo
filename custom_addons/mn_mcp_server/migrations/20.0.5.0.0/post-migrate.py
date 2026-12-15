# -*- coding: utf-8 -*-
"""19.0.x -> 20.0.5.0.0, after the module's data loads.

* Fill ``mn_mcp_audit.company_id`` from the key, then chain every existing audit row (oldest first, per company)
  with ``engines/hashchain.py`` through ``mn.mcp.audit._mcp_backfill_chain()``: history is hashed as it stands,
  nothing in it is rewritten.
* Mint ``mn_mcp.confirm_secret`` if the 19.0 database never had one.
* Keep 19.0 behaviour for outbound webhooks: a database that had active webhooks gets ``mn_mcp.external_calls`` on
  (a fresh 20.0 install starts with the simulator, plan D9).
"""
import logging
import secrets

from odoo import SUPERUSER_ID, api

_logger = logging.getLogger(__name__)


def migrate(cr, version):
    if not version:
        return
    env = api.Environment(cr, SUPERUSER_ID, {})
    cr.execute("""UPDATE mn_mcp_audit a SET company_id = k.company_id FROM mn_mcp_api_key k
                  WHERE a.api_key_id = k.id AND a.company_id IS NULL AND k.company_id IS NOT NULL""")
    chained = env["mn.mcp.audit"]._mcp_backfill_chain()
    params = env["ir.config_parameter"].sudo()
    if not params.get_str("mn_mcp.confirm_secret"):
        params.set_str("mn_mcp.confirm_secret", secrets.token_urlsafe(48))
    cr.execute("SELECT count(*) FROM mn_mcp_webhook WHERE active")
    if cr.fetchone()[0] and not params.get_str("mn_mcp.external_calls"):
        params.set_bool("mn_mcp.external_calls", True)
    _logger.info("mn_mcp_server post-migrate from %s: %s audit rows chained", version, chained)
