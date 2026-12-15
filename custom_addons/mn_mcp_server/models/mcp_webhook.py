# -*- coding: utf-8 -*-
"""Security webhooks: POST to an external URL on auth_fail / over_quota / forbidden / error.

Delivery goes through ``mn.mcp.connector._mcp_call()`` (plan D9): simulated until external calls are switched on.
"""
from odoo import _, fields, models


class McpWebhook(models.Model):
    _name = "mn.mcp.webhook"
    _description = "MCP security webhook"
    _order = "active desc, name"

    name = fields.Char(required=True, copy=False)
    url = fields.Char(required=True,
        help="POST target, e.g. a Slack incoming-webhook URL.")
    event_types = fields.Char(
        default="auth_fail,forbidden,over_quota,error",
        help="Comma-separated audit statuses to fire on.")
    active = fields.Boolean(default=True)
    secret = fields.Char(help="If set, sent as X-MCP-Signature header.", groups="mn_mcp_server.group_mcp_manager")
    last_fired = fields.Datetime(readonly=True)
    fire_count = fields.Integer(readonly=True)
    last_error = fields.Char(readonly=True)
    company_id = fields.Many2one("res.company", default=lambda s: s.env.company, index=True)

    def fire(self, payload):
        Connector = self.env["mn.mcp.connector"]
        for w in self.sudo().search([("active", "=", True)]):
            evt = payload.get("status")
            allowed = [e.strip() for e in (w.event_types or "").split(",") if e.strip()]
            if allowed and evt not in allowed:
                continue
            res = Connector._mcp_call("webhook", w.url, payload,
                                      headers={"X-MCP-Signature": w.secret} if w.secret else None)
            if res["ok"]:
                w.write({"last_fired": fields.Datetime.now(), "fire_count": w.fire_count + 1,
                         "last_error": _("Simulated: external calls are off in Settings")
                         if res["simulated"] else False})
            else:
                w.write({"last_error": res["error"] or str(res["status"])})
