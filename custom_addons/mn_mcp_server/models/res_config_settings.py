# -*- coding: utf-8 -*-
from odoo import fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    mcp_enabled = fields.Boolean(string="Enable MCP endpoint",
        config_parameter="mn_mcp.enabled", default=True,
        help="Master switch. When OFF, /mn_mcp (and the /mcp alias) returns 503.")
    mcp_public_url = fields.Char(
        string="Public MCP URL",
        config_parameter="mn_mcp.public_url",
        help="Public HTTPS base URL of this Odoo, e.g. https://erp.mycompany.com . "
             "Set it when Odoo is behind a reverse proxy or a different public "
             "domain: the 'Connect to Claude' instructions and the OAuth issuer use it. "
             "Leave empty to use this server's base URL.")
    mcp_default_model_ids = fields.Many2many(
        "ir.model", string="Default allowed models",
        help="Models pre-selected when you create a new API key. "
             "Leave empty to start new keys with no models.")
    mcp_max_records = fields.Integer(
        string="Max records per call",
        config_parameter="mn_mcp.max_records",
        default=100,
        help="Hard cap on records returned by search / read.")
    mcp_audit_retention_days = fields.Integer(
        string="Audit retention (days)",
        config_parameter="mn_mcp.audit_retention",
        default=90)

    # --- Confirm before write -----------------------------------------
    mcp_confirm_enabled = fields.Boolean(
        string="Ask before destructive actions",
        config_parameter="mn_mcp.confirm_enabled", default=True,
        help="The AI must get a human's confirmation before deleting records, "
             "editing in bulk, or calling a model method. Odoo's access rules "
             "stop it doing what the user may not do; this stops it doing "
             "something the user could do but did not mean to.")
    mcp_confirm_write_over = fields.Integer(
        string="Confirm updates over N records",
        config_parameter="mn_mcp.confirm_write_over", default=10,
        help="Updating more than this many records at once needs confirmation. "
             "0 means confirm every update.")
    mcp_confirm_create_over = fields.Integer(
        string="Confirm bulk create over N records",
        config_parameter="mn_mcp.confirm_create_over", default=20)
    mcp_confirm_execute = fields.Boolean(
        string="Confirm arbitrary method calls",
        config_parameter="mn_mcp.confirm_execute", default=True,
        help="odoo_execute and odoo_run_server_action can do anything the "
             "model allows, so they are confirmed by default.")

    # --- Self-service portal ------------------------------------------
    mcp_self_service = fields.Boolean(
        string="Let users issue their own keys",
        config_parameter="mn_mcp.self_service", default=False,
        help="Opens /my/mcp for anyone in the MCP User group. They pick a "
             "label; everything else comes from the template below, so a user "
             "can never widen their own key.")
    mcp_self_models = fields.Char(
        string="Models a self-service key may reach",
        config_parameter="mn_mcp.self_models",
        help="Comma-separated. '*' means everything that user can already see.")
    mcp_self_read = fields.Boolean(string="Self-service: read",
        config_parameter="mn_mcp.self_read", default=True)
    mcp_self_write = fields.Boolean(string="Self-service: update",
        config_parameter="mn_mcp.self_write", default=False)
    mcp_self_create = fields.Boolean(string="Self-service: create",
        config_parameter="mn_mcp.self_create", default=False)
    mcp_self_unlink = fields.Boolean(string="Self-service: delete",
        config_parameter="mn_mcp.self_unlink", default=False,
        help="Off by default, and it should usually stay off. A key a user "
             "issued for themselves is the last one that should be able to "
             "delete anything.")
    mcp_self_quota = fields.Integer(string="Self-service daily quota",
        config_parameter="mn_mcp.self_quota", default=500)
    mcp_self_rate = fields.Integer(string="Self-service rate (per minute)",
        config_parameter="mn_mcp.self_rate", default=30)
    mcp_self_max_keys = fields.Integer(string="Keys per user",
        config_parameter="mn_mcp.self_max_keys", default=3)

    # --- External calls (plan D9) -----------------------------------------
    mcp_external_calls = fields.Boolean(
        string="External calls",
        config_parameter="mn_mcp.external_calls", default=False,
        help="Off: webhooks and other outbound calls are answered by the built-in "
             "simulator and nothing leaves this server. Switch on once the target "
             "URLs are configured.")

    # The default-models list is stored as a CSV config parameter; load/save it
    # through a friendly model picker.
    def get_values(self):
        res = super().get_values()
        csv = self.env["ir.config_parameter"].sudo().get_str("mn_mcp.default_models", "")
        names = [m.strip() for m in csv.split(",") if m.strip()]
        models = self.env["ir.model"].search([("model", "in", names)]) if names else self.env["ir.model"]
        res["mcp_default_model_ids"] = [(6, 0, models.ids)]
        return res

    def set_values(self):
        super().set_values()
        csv = ",".join(sorted(self.mcp_default_model_ids.mapped("model")))
        self.env["ir.config_parameter"].sudo().set_str("mn_mcp.default_models", csv)
