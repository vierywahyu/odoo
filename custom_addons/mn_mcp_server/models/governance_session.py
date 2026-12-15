# -*- coding: utf-8 -*-
"""One AI conversation as the server sees it (lane L1, plan §2): key + client + session/trace header + a 30 minute
idle window. Every audit row carries ``session_id``; the change journal groups by it, so "undo this session" means
"undo what that conversation changed".

The session is resolved once per HTTP request and kept in the per-request meta
(``request.httprequest.environ["mn_mcp.meta"]``, written by the transport); engine calls without a request (tests,
server code) fall back to key + client within the window.
"""
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import UserError
from odoo.http import request

from ..engines import core_tools as T

IDLE_MINUTES = 30
SESSION_HEADER = "Mcp-Session-Id"


def _meta():
    """The per-request MCP meta dict, or None outside an HTTP request."""
    try:
        return request.httprequest.environ.setdefault("mn_mcp.meta", {}) if request else None
    except Exception:  # noqa: BLE001 - no request bound to this thread
        return None


def _session_header():
    try:
        return ((request.httprequest.headers.get(SESSION_HEADER) or "").strip()[:120]) if request else ""
    except Exception:  # noqa: BLE001
        return ""


class McpSession(models.Model):
    _name = "mn.mcp.session"
    _description = "MCP session"
    _order = "last_seen desc, id desc"

    name = fields.Char(compute="_compute_name", store=True)
    api_key_id = fields.Many2one("mn.mcp.api_key", string="API key", required=True, ondelete="cascade", index=True)
    user_id = fields.Many2one("res.users", string="Runs as", readonly=True, index=True)
    company_id = fields.Many2one("res.company", readonly=True, index=True)
    client_name = fields.Char(string="Client", readonly=True, index=True)
    external_ref = fields.Char(string="Session header", readonly=True, index=True,
                               help="Mcp-Session-Id sent by the client, when it sends one.")
    started_at = fields.Datetime(readonly=True, default=fields.Datetime.now)
    last_seen = fields.Datetime(readonly=True, default=fields.Datetime.now, index=True)
    call_count = fields.Integer(string="Calls", readonly=True)
    is_open = fields.Boolean(string="Open", compute="_compute_is_open",
                             help="A session closes after %s minutes without a call." % IDLE_MINUTES)
    journal_ids = fields.One2many("mn.mcp.journal", "session_id", string="Changes")
    journal_count = fields.Integer(string="Changes made", compute="_compute_journal_count")
    audit_ids = fields.One2many("mn.mcp.audit", "session_id", string="Calls made")

    @api.depends("api_key_id", "client_name", "started_at")
    def _compute_name(self):
        for rec in self:
            rec.name = "%s · %s · %s" % (rec.api_key_id.name or "?", rec.client_name or _("unknown client"),
                                         fields.Datetime.to_string(rec.started_at) or "")

    def _compute_is_open(self):
        edge = fields.Datetime.now() - timedelta(minutes=IDLE_MINUTES)
        for rec in self:
            rec.is_open = bool(rec.last_seen and rec.last_seen >= edge)

    def _compute_journal_count(self):
        for rec in self:
            rec.journal_count = len(rec.journal_ids)

    # ------------------------------------------------------------------ resolve
    @api.model
    def _mcp_touch(self, key, client_name="", external_ref=""):
        """The open session of (key, header or client) within the idle window, else a new one."""
        now = fields.Datetime.now()
        domain = [("api_key_id", "=", key.id), ("last_seen", ">=", now - timedelta(minutes=IDLE_MINUTES))]
        if external_ref:
            domain.append(("external_ref", "=", external_ref))
        else:
            domain += [("external_ref", "=", False), ("client_name", "=", client_name or False)]
        Session = self.sudo()
        found = Session.search(domain, order="last_seen desc, id desc", limit=1)
        if found:
            self.env.cr.execute("UPDATE mn_mcp_session SET last_seen = %s WHERE id = %s", (now, found.id))
            found.invalidate_recordset(["last_seen"])
            return found
        return Session.create({"api_key_id": key.id, "user_id": key.user_id.id, "company_id": key.company_id.id,
                               "client_name": client_name or False, "external_ref": external_ref or False,
                               "started_at": now, "last_seen": now})

    @api.model
    def _mcp_current(self, key):
        """The session of this call (resolved once per HTTP request)."""
        key = key.sudo()
        meta = _meta()
        if meta is not None and meta.get("session_id") and meta.get("session_key") == key.id:
            found = self.sudo().browse(meta["session_id"]).exists()
            if found:
                return found
        session = self._mcp_touch(key, (meta or {}).get("client_name") or "", _session_header())
        if meta is not None:
            meta["session_id"], meta["session_key"] = session.id, key.id
        return session

    # ------------------------------------------------------------------ actions
    def action_undo_session(self):
        self.ensure_one()
        rows = self.journal_ids.filtered(lambda r: r.undo_state == "none")
        if not rows:
            raise UserError(_("Nothing to undo in this session."))
        return rows._mcp_undo_action()

    def action_open_journal(self):
        self.ensure_one()
        return {"type": "ir.actions.act_window", "name": _("Changes"), "res_model": "mn.mcp.journal",
                "view_mode": "list,form", "domain": [("session_id", "=", self.id)]}


class McpAuditSession(models.Model):
    _inherit = "mn.mcp.audit"

    # additive 20.0 field, outside the hashed payload (CHAIN_FIELDS is the foundation's): it groups, never proves
    session_id = fields.Many2one("mn.mcp.session", string="Session", readonly=True, index=True, ondelete="set null")

    @api.model_create_multi
    def create(self, vals_list):
        Key = self.env["mn.mcp.api_key"].sudo()
        Session = self.env["mn.mcp.session"]
        for vals in vals_list:
            if vals.get("api_key_id") and not vals.get("session_id"):
                key = Key.browse(vals["api_key_id"]).exists()
                if key:
                    vals["session_id"] = Session._mcp_current(key).id
        records = super().create(vals_list)
        counts = {}
        for rec in records:
            if rec.session_id:
                counts[rec.session_id.id] = counts.get(rec.session_id.id, 0) + 1
        for sid, n in counts.items():
            self.env.cr.execute("UPDATE mn_mcp_session SET call_count = COALESCE(call_count, 0) + %s WHERE id = %s",
                                (n, sid))
        if counts:
            self.env["mn.mcp.session"].invalidate_model(["call_count"])
        # journal rows of this request wait for their audit row (the transport writes it after the call)
        meta = _meta()
        pending = (meta or {}).pop("journal_ids", None)
        if pending and records:
            self.env["mn.mcp.journal"].sudo().browse(pending).exists().with_context(
                **T.internal_ctx()).write({"audit_id": records[-1].id})
        return records
