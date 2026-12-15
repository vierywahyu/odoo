# -*- coding: utf-8 -*-
"""Lane L4 fields on keys and OAuth clients: tool bundles and the per-key "In-chat views" switch."""
from odoo import _, fields, models
from odoo.exceptions import AccessError

UI_MODES = [
    ("auto", "When the client supports them"),
    ("always", "Always"),
    ("off", "Off"),
]


class McpApiKeyAgentux(models.Model):
    _inherit = "mn.mcp.api_key"

    bundle_ids = fields.Many2many("mn.mcp.bundle", "mn_mcp_bundle_key_rel", "key_id", "bundle_id",
                                  string="Tool bundles",
                                  help="Empty = every tool. Otherwise the key sees only the tools of these bundles "
                                       "(plus odoo_find_tools) and a call to any other tool is refused.")
    ui_views = fields.Selection(UI_MODES, string="In-chat views", default="auto", required=True,
                                help="MCP Apps: show Odoo lists, pivots, charts and record cards inside the chat. "
                                     "'When the client supports them' follows the capability a 2026-07-28 client "
                                     "sends with each request; older clients send it only once, at the "
                                     "handshake, so choose 'Always' for them. Text is always sent as well.")

    def write(self, vals):
        # a bundle narrows what a key may do: only a manager changes it (a user could otherwise widen their own key)
        if "bundle_ids" in vals and not self.env.su \
                and not self.env.user.has_group("mn_mcp_server.group_mcp_manager"):
            raise AccessError(_("Only an MCP manager can change the tool bundles of a key."))
        return super().write(vals)

    def _mcp_bundles(self):
        """Active bundles of this key and of the OAuth client it was minted for (union)."""
        self.ensure_one()
        bundles = self.bundle_ids
        tokens = self.env["mn.mcp.oauth.token"].sudo().search([("api_key_id", "=", self.id)], limit=1)
        if tokens:
            bundles |= tokens.client_id_ref.bundle_ids
        return bundles.filtered("active")


class McpOAuthClientAgentux(models.Model):
    _inherit = "mn.mcp.oauth.client"

    bundle_ids = fields.Many2many("mn.mcp.bundle", "mn_mcp_bundle_client_rel", "client_id", "bundle_id",
                                  string="Tool bundles",
                                  help="Empty = every tool. Applies to every token issued to this client.")
