# -*- coding: utf-8 -*-
"""Approvals inside Odoo (lane L1, plan wedge 1, §2, §3).

* ``mn.mcp.approval.rule``: model x operation x count / amount x company / team -> allow, confirm (the MRTR guard),
  approver or deny. Matching is ``engines/policy.decide`` (lowest sequence wins, then the strictest outcome).
* ``mn.mcp.approval.request``: the AI's call, frozen: tool, arguments (JSON) and their SHA-256 digest
  (``policy.args_digest``), a preview of the exact records and the field diff, the approvers. Locked: only the
  INTERNAL state machine writes (pending -> approved / denied / expired; approved -> executed / failed / expired),
  never back; mail and activity bookkeeping is the only other write. Hash-chained per company at create.
* The requester never decides (``policy.can_decide``, also when they are in the approver group). A decision names the
  digest the approver saw: a digest of other arguments is refused. An approved call runs ONCE, as the requester, with
  the stored arguments (row lock + state check), and keeps a short result summary.
"""
import json
from datetime import timedelta

from markupsafe import Markup, escape

from odoo import _, api, fields, models
from odoo.exceptions import UserError

from ..engines import core_tools as T
from ..engines import policy

OPERATIONS = ("read", "write", "create", "unlink", "method", "action")
#: state machine: from -> allowed next states
TRANSITIONS = {"pending": {"approved", "denied", "expired"}, "approved": {"executed", "failed", "expired"}}
#: fields a non-INTERNAL write may touch on a request (mail.thread / activity bookkeeping)
_MAIL_PREFIXES = ("message_", "activity_", "website_message")
PREVIEW_ROWS = 50


class McpApprovalRule(models.Model):
    _name = "mn.mcp.approval.rule"
    _description = "MCP approval rule"
    _order = "sequence, id"

    name = fields.Char(required=True, translate=True)
    sequence = fields.Integer(default=10, help="Lowest first; at equal sequence the strictest outcome wins.")
    active = fields.Boolean(default=True)
    model_name = fields.Char(string="Model", required=True, default="*",
                             help="Technical model name (sale.order), or * for every model.")
    op_read = fields.Boolean(string="Read")
    op_write = fields.Boolean(string="Write")
    op_create = fields.Boolean(string="Create")
    op_unlink = fields.Boolean(string="Delete")
    op_method = fields.Boolean(string="Method call")
    op_action = fields.Boolean(string="Server action")
    min_count = fields.Integer(string="From record count", help="0 = any number of records.")
    amount_field = fields.Char(string="Amount field", help="Numeric field compared with the minimum amount.")
    min_amount = fields.Float(string="From amount")
    amount_mode = fields.Selection([("max", "Largest record"), ("sum", "Sum of the records")],
                                   string="Amount of", default="max", required=True)
    company_id = fields.Many2one("res.company", string="Company", help="Empty = every company.")
    team_group_ids = fields.Many2many("res.groups", "mn_mcp_approval_rule_team_rel", "rule_id", "group_id",
                                      string="Only for members of", help="Empty = every user.")
    outcome = fields.Selection([("allow", "Allow"), ("confirm", "Confirm in the chat"),
                                ("approver", "Needs an approver"), ("deny", "Deny")],
                               required=True, default="confirm")
    approver_user_ids = fields.Many2many("res.users", "mn_mcp_approval_rule_user_rel", "rule_id", "user_id",
                                         string="Approvers")
    approver_group_id = fields.Many2one("res.groups", string="Approver group",
                                        default=lambda s: s.env.ref("mn_mcp_server.group_mcp_approver",
                                                                    raise_if_not_found=False))
    expiry_minutes = fields.Integer(string="Expires after (minutes)", default=60)
    note = fields.Text()
    operation_summary = fields.Char(string="Operations", compute="_compute_operation_summary")

    _expiry_positive = models.Constraint("CHECK (expiry_minutes >= 0)", "The expiry cannot be negative.")
    _count_positive = models.Constraint("CHECK (min_count >= 0)", "The record count cannot be negative.")

    def _operations(self):
        self.ensure_one()
        return [op for op in OPERATIONS if self["op_%s" % op]]

    @api.depends(*("op_%s" % op for op in OPERATIONS))
    def _compute_operation_summary(self):
        labels = {op: self._fields["op_%s" % op].string for op in OPERATIONS}
        for rec in self:
            ops = rec._operations()
            rec.operation_summary = ", ".join(labels[o] for o in ops) if ops else _("Any")

    @api.constrains("amount_field", "min_amount")
    def _check_amount(self):
        for rec in self:
            if rec.min_amount and not rec.amount_field:
                raise UserError(_("A minimum amount needs the amount field it applies to."))

    def _mcp_engine_rule(self):
        self.ensure_one()
        return {"id": self.id, "sequence": self.sequence, "model": (self.model_name or "*").strip() or "*",
                "operations": set(self._operations()), "min_count": self.min_count or None,
                "amount_field": (self.amount_field or "").strip() or None,
                "min_amount": self.min_amount if (self.amount_field or "").strip() else None,
                "amount_mode": self.amount_mode, "company_ids": self.company_id.ids,
                "team_ids": self.team_group_ids.ids, "outcome": self.outcome,
                "approver_user_ids": self.approver_user_ids.ids, "approver_group_ids": self.approver_group_id.ids,
                "expiry_minutes": self.expiry_minutes}


class McpApprovalRequest(models.Model):
    _name = "mn.mcp.approval.request"
    _description = "MCP approval request"
    _inherit = ["mail.thread", "mail.activity.mixin", "mn.mcp.chained.mixin"]
    _order = "id desc"
    _mcp_chain_name = "approval"
    _mcp_chain_fields = ("name", "api_key_id", "user_id", "session_id", "rule_id", "tool_name", "model_name",
                         "args_json", "args_digest", "expires_at")

    name = fields.Char(string="Reference", readonly=True, copy=False, default="/")
    api_key_id = fields.Many2one("mn.mcp.api_key", string="API key", required=True, readonly=True,
                                 ondelete="restrict", index=True)
    user_id = fields.Many2one("res.users", string="Requested by", required=True, readonly=True, index=True)
    company_id = fields.Many2one("res.company", readonly=True, index=True)
    session_id = fields.Many2one("mn.mcp.session", string="Session", readonly=True, ondelete="set null")
    rule_id = fields.Many2one("mn.mcp.approval.rule", string="Rule", readonly=True, ondelete="set null")
    tool_name = fields.Char(string="Tool", readonly=True)
    model_name = fields.Char(string="Model", readonly=True, index=True)
    operation = fields.Char(readonly=True)
    record_count = fields.Integer(string="Records", readonly=True)
    args_json = fields.Text(string="Arguments", readonly=True)
    args_digest = fields.Char(string="Arguments digest", readonly=True, index=True,
                              help="SHA-256 of the tool and its canonical arguments. A decision names it.")
    preview_json = fields.Text(readonly=True)
    preview_html = fields.Html(string="Preview", compute="_compute_preview_html", sanitize=False)
    reason = fields.Char(readonly=True)
    state = fields.Selection([("pending", "Waiting"), ("approved", "Approved"), ("denied", "Denied"),
                              ("expired", "Expired"), ("executed", "Executed"), ("failed", "Failed")],
                             default="pending", required=True, readonly=True, index=True, tracking=True)
    approver_user_ids = fields.Many2many("res.users", "mn_mcp_approval_request_user_rel", "request_id", "user_id",
                                         string="Named approvers", readonly=True)
    approver_group_id = fields.Many2one("res.groups", string="Approver group", readonly=True)
    decided_by_id = fields.Many2one("res.users", string="Decided by", readonly=True)
    decided_at = fields.Datetime(readonly=True)
    decision_note = fields.Text(readonly=True)
    expires_at = fields.Datetime(string="Expires", readonly=True, index=True)
    executed_at = fields.Datetime(readonly=True)
    result_summary = fields.Text(string="Result", readonly=True)
    can_decide = fields.Boolean(compute="_compute_can_decide")

    # ------------------------------------------------------------------ lock
    @api.model_create_multi
    def create(self, vals_list):
        if not T.is_internal(self.env):
            raise UserError(_("Approval requests are created by the MCP server only."))
        Seq = self.env["ir.sequence"].sudo()
        for vals in vals_list:
            if vals.get("name", "/") == "/":
                vals["name"] = Seq.next_by_code("mn.mcp.approval.request") or "/"
        records = super().create(vals_list)
        records._mcp_chain_link()
        return records

    def write(self, vals):
        if not T.is_internal(self.env) and any(not k.startswith(_MAIL_PREFIXES) for k in vals):
            raise UserError(_("An approval request is locked: decide it with Approve or Deny."))
        return super().write(vals)

    def unlink(self):
        if not T.is_internal(self.env):
            raise UserError(_("Approval requests are kept: they cannot be deleted."))
        return super().unlink()

    def _mcp_set_state(self, new_state, **vals):
        self.ensure_one()
        if new_state not in TRANSITIONS.get(self.state, ()):
            raise UserError(_("A request in state %(old)s cannot become %(new)s.", old=self.state, new=new_state))
        self.sudo().with_context(**T.internal_ctx()).write(dict(vals, state=new_state))

    def _mcp_lock_row(self):
        self.ensure_one()
        self.env.cr.execute("SELECT id FROM mn_mcp_approval_request WHERE id = %s FOR UPDATE", (self.id,))
        self.invalidate_recordset()

    # ------------------------------------------------------------------ display
    def _preview(self):
        try:
            return json.loads(self.preview_json or "{}")
        except ValueError:
            return {}

    @api.depends("preview_json")
    def _compute_preview_html(self):
        for rec in self:
            prev = rec._preview()
            body = Markup("")
            for row in prev.get("rows") or []:
                changes = row.get("changes") or row.get("values") or {}
                cells = Markup("").join(
                    Markup("<li><b>%s</b>: %s &#8594; %s</li>") % (
                        name, json.dumps(pair[0], ensure_ascii=False) if isinstance(pair, list) else "",
                        json.dumps(pair[1] if isinstance(pair, list) else pair, ensure_ascii=False))
                    for name, pair in sorted(changes.items()))
                body += Markup("<tr><td>%s</td><td>%s</td><td><ul class='mb-0'>%s</ul></td></tr>") % (
                    row.get("id") or "", row.get("name") or "", cells)
            more = ""
            if prev.get("truncated"):
                more = Markup("<p class='text-muted'>%s</p>") % _("Only the first %s records are shown.",
                                                                   PREVIEW_ROWS)
            rec.preview_html = Markup(
                "<p>%s</p><table class='table table-sm o_mcp_preview'><thead><tr><th>%s</th><th>%s</th>"
                "<th>%s</th></tr></thead><tbody>%s</tbody></table>%s") % (
                prev.get("summary") or "", escape(_("Id")), escape(_("Record")), escape(_("Change")), body, more)

    @api.depends_context("uid")
    def _compute_can_decide(self):
        for rec in self:
            rec.can_decide = rec.state == "pending" and rec._mcp_can_decide(self.env.user)[0]

    # ------------------------------------------------------------------ rules of the decision
    def _mcp_can_decide(self, user):
        self.ensure_one()
        group = self.approver_group_id
        member = bool(group) and group in user.sudo().all_group_ids
        return policy.can_decide(self.user_id.id, user.id, self.approver_user_ids.ids, member)

    def _mcp_expired_now(self):
        return bool(self.expires_at and fields.Datetime.now() >= self.expires_at)

    @api.model
    def _mcp_refusal_text(self, key):
        return {
            "self_approval_forbidden": _("the requester cannot decide their own request"),
            "not_an_approver": _("you are not an approver of this request"),
            "approver_unknown": _("no approver"),
            "digest_mismatch": _("the arguments digest does not match this request"),
            "tampered": _("the stored arguments no longer match their digest"),
            "expired": _("the request has expired"),
            "not_pending": _("the request is no longer waiting for a decision"),
            "bad_decision": _("the decision must be approve or deny"),
        }.get(key, key)

    def _mcp_decide(self, decision, user, digest, note=None):
        """approve / deny as ``user``, naming the digest they saw. ``{"ok", "state", "reason_key", "reason"}``."""
        self.ensure_one()
        req = self.sudo()
        req._mcp_lock_row()

        def refuse(key):
            return {"ok": False, "state": req.state, "reason_key": key, "reason": self._mcp_refusal_text(key)}

        if decision not in ("approve", "deny"):
            return refuse("bad_decision")
        if req.state == "pending" and req._mcp_expired_now():
            req._mcp_set_state("expired")
            req._mcp_close_activities()
            return refuse("expired")
        if req.state != "pending":
            return refuse("not_pending")
        allowed, why = req._mcp_can_decide(user)
        if not allowed:
            return refuse(why)
        if not digest or digest != req.args_digest:
            return refuse("digest_mismatch")
        try:
            stored = json.loads(req.args_json or "{}")
        except ValueError:
            stored = None
        if stored is None or policy.args_digest(req.tool_name, stored) != req.args_digest:
            return refuse("tampered")
        now = fields.Datetime.now()
        new_state = "approved" if decision == "approve" else "denied"
        req._mcp_set_state(new_state, decided_by_id=user.id, decided_at=now, decision_note=note or False)
        req._mcp_close_activities()
        req.message_post(body=_("%(state)s by %(user)s.", state=dict(self._fields["state"].selection)[new_state],
                                user=user.name), author_id=user.partner_id.id)
        if new_state == "approved":
            req._mcp_execute()
        req._mcp_notify([req.user_id])
        return {"ok": True, "state": req.state, "reason_key": new_state, "reason": ""}

    def _mcp_execute(self):
        """Run the approved call ONCE, as the requester, with the stored arguments."""
        self.ensure_one()
        req = self.sudo()
        req._mcp_lock_row()
        if req.state != "approved":
            return False
        key = req.api_key_id
        if key.state != "active" or key.user_id != req.user_id:
            req._mcp_set_state("failed", executed_at=fields.Datetime.now(),
                               result_summary=_("The API key is no longer active for the requester."))
            return False
        arguments = json.loads(req.args_json or "{}")
        result, error = self.env["mn.mcp.engine"]._mcp_gov_run_approved(req, arguments)
        if error:
            req._mcp_set_state("failed", executed_at=fields.Datetime.now(), result_summary=error[:2000])
            return False
        text = ""
        if isinstance(result, dict):
            content = result.get("structuredContent")
            text = json.dumps(content, default=str) if content is not None else \
                " ".join(c.get("text", "") for c in result.get("content") or [] if isinstance(c, dict))
        req._mcp_set_state("executed", executed_at=fields.Datetime.now(), result_summary=(text or "ok")[:2000])
        return True

    # ------------------------------------------------------------------ notifications
    def _mcp_approvers(self):
        self.ensure_one()
        users = self.approver_user_ids
        if self.approver_group_id:
            users |= self.approver_group_id.sudo().all_user_ids
        return users.filtered(lambda u: u.active and not u.share and u != self.user_id)[:20]

    def _mcp_notify(self, users):
        payload = {"id": self.id, "name": self.name, "state": self.state, "tool": self.tool_name}
        for user in users:
            if hasattr(user, "_bus_send"):
                user.sudo()._bus_send("mn_mcp.approval", payload)

    def _mcp_announce(self):
        """Approver activities + a bus push, right after the request is created."""
        todo = self.env.ref("mail.mail_activity_data_todo", raise_if_not_found=False)
        for req in self.sudo():
            approvers = req._mcp_approvers()
            for user in approvers:
                if todo:
                    req.activity_schedule(
                        "mail.mail_activity_data_todo", user_id=user.id, date_deadline=fields.Date.context_today(req),
                        summary=_("AI approval: %(tool)s on %(model)s (%(n)s records)", tool=req.tool_name,
                                  model=req.model_name or "-", n=req.record_count))
            req._mcp_notify(approvers)

    def _mcp_close_activities(self):
        self.sudo().activity_ids.unlink()

    # ------------------------------------------------------------------ UI
    def action_approve(self):
        return self._mcp_ui_decide("approve")

    def action_deny(self):
        return self._mcp_ui_decide("deny")

    def _mcp_ui_decide(self, decision):
        self.ensure_one()
        res = self._mcp_decide(decision, self.env.user, self.sudo().args_digest)
        if not res["ok"]:
            raise UserError(_("Not possible: %s.") % res["reason"])
        return True

    # ------------------------------------------------------------------ cron
    @api.model
    def _cron_expire(self):
        """MCP: expire approval requests whose window has passed."""
        due = self.sudo().search([("state", "in", ("pending", "approved")),
                                  ("expires_at", "<=", fields.Datetime.now())], limit=500)
        for req in due:
            req._mcp_set_state("expired")
            req._mcp_close_activities()
        return len(due)

    # ------------------------------------------------------------------ status for the AI
    def _mcp_status(self):
        self.ensure_one()
        req = self.sudo()
        if req.state in ("pending", "approved") and req._mcp_expired_now():
            req._mcp_set_state("expired")
            req._mcp_close_activities()
        prev = req._preview()
        return {"request_id": req.id, "name": req.name, "state": req.state, "tool": req.tool_name,
                "model": req.model_name or "", "record_count": req.record_count, "args_digest": req.args_digest,
                "expires_at": fields.Datetime.to_string(req.expires_at) or "",
                "decided_by": req.decided_by_id.name or "", "decided_at": fields.Datetime.to_string(req.decided_at)
                or "", "result_summary": req.result_summary or "", "summary": prev.get("summary") or "",
                "preview": (prev.get("rows") or [])[:20]}

    @api.model
    def _mcp_new(self, key, env, name, arguments, call, decision, preview, session):
        """Create (or find the pending twin of) a request for this exact call."""
        digest = policy.args_digest(name, arguments)
        twin = self.sudo().search([("api_key_id", "=", key.id), ("args_digest", "=", digest),
                                   ("state", "=", "pending")], limit=1)
        if twin and not twin._mcp_expired_now():
            return twin
        expiry = decision.expiry_minutes if decision.expiry_minutes is not None else policy.DEFAULT_EXPIRY_MINUTES
        group_ids = decision.approvers.get("group_ids") or []
        req = self.sudo().with_context(**T.internal_ctx(), mail_create_nolog=True).create({
            "api_key_id": key.id, "user_id": key.user_id.id, "company_id": key.company_id.id or False,
            "session_id": session.id if session else False, "rule_id": decision.rule_id or False,
            "tool_name": name, "model_name": call.get("model") or False, "operation": call.get("operation"),
            "record_count": call.get("count") or 0,
            "args_json": policy.canonical_json(arguments), "args_digest": digest,
            "preview_json": json.dumps(preview, ensure_ascii=False, default=str),
            "reason": (decision.reason or {}).get("key") or False,
            "approver_user_ids": [(6, 0, decision.approvers.get("user_ids") or [])],
            "approver_group_id": group_ids[0] if group_ids else False,
            "expires_at": fields.Datetime.now() + timedelta(minutes=expiry),
        })
        req._mcp_announce()
        return req
