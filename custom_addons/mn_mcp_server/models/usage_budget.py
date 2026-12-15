# -*- coding: utf-8 -*-
"""Budgets per key, user or company (plan wedge 6, lane L5): a call or estimated-token cap per day or month that
warns, then blocks.

* counting: ``mn.mcp.engine._mcp_after_call`` -> ``_mcp_count(key, result)``: one atomic ``UPDATE`` per applicable
  budget (the counter restarts when the period key changes: "2026-12-06" / "2026-12", in the company's timezone).
  Only tool calls that ran are counted (a blocked call is not); tokens are ``engines/tokens.estimate`` of the result,
  the same estimator as the audit column.
* checking: ``mn.mcp.engine._mcp_policy`` (after governance's own rules) -> ``_mcp_check(key, name)``: a ``block``
  budget at or over its cap returns a tool error result (``isError``) naming the budget, the figures and when it
  resets; nothing runs.
* warning: the first time a period crosses ``warn_pct`` (or the cap) the people to tell get a bus notification and an
  activity on the budget: ``notify_user_ids``, else the key owner's manager when HR is installed (soft link), else the
  MCP managers of the company. Once per period.
"""
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from ..engines import tokens as TK
from ..engines import usage as U


class McpBudget(models.Model):
    _name = "mn.mcp.budget"
    _description = "MCP usage budget"
    _inherit = ["mail.thread", "mail.activity.mixin"]
    _order = "sequence, id"

    name = fields.Char(required=True, tracking=True)
    active = fields.Boolean(default=True)
    sequence = fields.Integer(default=10)
    scope = fields.Selection([("key", "API key"), ("user", "User"), ("company", "Company")],
                             required=True, default="key", tracking=True)
    api_key_id = fields.Many2one("mn.mcp.api_key", string="Key", ondelete="cascade", index=True)
    user_id = fields.Many2one("res.users", string="User", ondelete="cascade", index=True,
                              help="Every key of this user counts against the budget.")
    company_id = fields.Many2one("res.company", required=True, default=lambda s: s.env.company, index=True)
    period = fields.Selection([("day", "Per day"), ("month", "Per month")], required=True, default="day",
                              tracking=True)
    cap_kind = fields.Selection([("calls", "Calls"), ("tokens", "Estimated tokens")], string="Cap on",
                                required=True, default="calls", tracking=True)
    cap = fields.Integer(required=True, default=1000, tracking=True)
    warn_pct = fields.Integer(string="Warn at (%)", default=80, tracking=True)
    action = fields.Selection([("warn", "Warn only"), ("block", "Warn, then block")], required=True,
                              default="block", tracking=True)
    notify_user_ids = fields.Many2many("res.users", "mn_mcp_budget_notify_rel", "budget_id", "user_id",
                                       string="Tell",
                                       help="Who gets the warning. Empty: the key owner's manager when HR is "
                                            "installed, otherwise the MCP managers of the company.")
    # counters (written by SQL in _mcp_count; reset by a new period key)
    period_key = fields.Char(readonly=True, copy=False)
    used_calls = fields.Integer(readonly=True, copy=False)
    used_tokens = fields.Integer(readonly=True, copy=False)
    warned_key = fields.Char(readonly=True, copy=False, help="Period already warned (near the cap).")
    blocked_key = fields.Char(readonly=True, copy=False, help="Period already reported at the cap.")
    used = fields.Integer(compute="_compute_state", string="Used this period")
    used_pct = fields.Float(compute="_compute_state", string="Used (%)")
    state = fields.Selection([("ok", "Within budget"), ("warn", "Near the cap"), ("block", "At the cap")],
                             compute="_compute_state")

    _cap_positive = models.Constraint("CHECK (cap > 0)", "The cap must be above zero.")
    _warn_range = models.Constraint("CHECK (warn_pct >= 0 AND warn_pct <= 100)", "Warn at must be 0 to 100 %.")

    @api.constrains("scope", "api_key_id", "user_id")
    def _check_scope(self):
        for rec in self:
            if rec.scope == "key" and not rec.api_key_id:
                raise ValidationError(_("A key budget needs a key."))
            if rec.scope == "user" and not rec.user_id:
                raise ValidationError(_("A user budget needs a user."))

    # ------------------------------------------------------------------ periods
    def _mcp_tz(self):
        self.ensure_one()
        company = self.company_id or self.api_key_id.company_id
        return company.partner_id.tz or "UTC"

    def _mcp_period(self):
        """(start_utc, key) of the current period of this budget."""
        self.ensure_one()
        return U.period_start(fields.Datetime.now(), self.period, self._mcp_tz())

    def _mcp_used(self):
        self.ensure_one()
        _start, key = self._mcp_period()
        if self.period_key != key:
            return 0
        return self.used_tokens if self.cap_kind == "tokens" else self.used_calls

    @api.depends("period_key", "used_calls", "used_tokens", "cap", "warn_pct", "cap_kind", "period")
    def _compute_state(self):
        for rec in self:
            used = rec._mcp_used() if rec.id else 0
            rec.used = used
            rec.used_pct = round(100.0 * used / rec.cap, 1) if rec.cap else 0.0
            rec.state = U.budget_state(used, rec.cap, rec.warn_pct)

    # ------------------------------------------------------------------ lookup
    @api.model
    def _mcp_for_key(self, key):
        """The active budgets a call through ``key`` counts against."""
        return self.sudo().search([
            "|", "|",
            "&", ("scope", "=", "key"), ("api_key_id", "=", key.id),
            "&", ("scope", "=", "user"), ("user_id", "=", key.user_id.id),
            "&", ("scope", "=", "company"), ("company_id", "=", key.company_id.id),
        ])

    # ------------------------------------------------------------------ check (pre-call)
    @api.model
    def _mcp_check(self, key, name):
        """``None`` (go on) or a tool error result when a blocking budget of ``key`` is spent."""
        for budget in self._mcp_for_key(key).filtered(lambda b: b.action == "block"):
            used = budget._mcp_used()
            if U.budget_state(used, budget.cap, budget.warn_pct) == U.STATE_BLOCK:
                budget._mcp_notify(used, "block")
                return budget._mcp_block_result(name, used)
        return None

    def _mcp_block_result(self, name, used):
        self.ensure_one()
        start, key = self._mcp_period()
        step = timedelta(days=32) if self.period == "month" else timedelta(days=1, hours=2)
        nxt = U.period_start(start + step, self.period, self._mcp_tz())
        resets = fields.Datetime.to_string(nxt[0]).replace(" ", "T") + "Z"
        kind = dict(self._fields["cap_kind"]._description_selection(self.env))[self.cap_kind]
        text = _("Budget '%(budget)s' is spent: %(used)s of %(cap)s %(kind)s used this period. The call to "
                 "%(tool)s did not run. It resets at %(resets)s (UTC); an MCP manager can raise the cap.",
                 budget=self.name, used=used, cap=self.cap, kind=kind.lower(), tool=name or "?", resets=resets)
        return {
            "content": [{"type": "text", "text": text}],
            "isError": True,
            # details in _meta, not structuredContent: the official SDK validates structuredContent against the
            # tool's outputSchema even when isError is set (sdk client/index.js), and this shape is not the tool's
            "_meta": {"mn_mcp/budget": {
                "error": "budget_exceeded", "budget": self.name, "budget_id": self.id, "scope": self.scope,
                "period": self.period, "period_key": key, "cap_kind": self.cap_kind, "used": used, "cap": self.cap,
                "resets_at": resets, "tool": name,
            }},
        }

    # ------------------------------------------------------------------ count (post-call)
    @api.model
    def _mcp_count(self, key, result):
        budgets = self._mcp_for_key(key)
        if not budgets:
            return
        tokens = TK.estimate(result) if result is not None else 0
        cr = self.env.cr
        budgets.flush_recordset()
        for budget in budgets:
            _start, pkey = budget._mcp_period()
            cr.execute("""UPDATE mn_mcp_budget
                             SET used_calls = (CASE WHEN period_key = %(k)s THEN used_calls ELSE 0 END) + 1,
                                 used_tokens = (CASE WHEN period_key = %(k)s THEN used_tokens ELSE 0 END) + %(t)s,
                                 period_key = %(k)s
                           WHERE id = %(id)s
                       RETURNING used_calls, used_tokens""", {"k": pkey, "t": tokens, "id": budget.id})
            calls, toks = cr.fetchone()
            budget.invalidate_recordset()
            used = toks if budget.cap_kind == "tokens" else calls
            state = U.budget_state(used, budget.cap, budget.warn_pct)
            if state != U.STATE_OK:
                budget._mcp_notify(used, state)

    # ------------------------------------------------------------------ notify
    def _mcp_recipients(self):
        self.ensure_one()
        if self.notify_user_ids:
            return self.notify_user_ids
        owners = self.api_key_id.user_id or self.user_id
        if owners and "hr.employee" in self.env:  # soft link: HR is not a dependency
            employees = self.env["hr.employee"].sudo().search([("user_id", "in", owners.ids)])
            managers = employees.mapped("parent_id.user_id")
            if managers:
                return managers
        group = self.env.ref("mn_mcp_server.group_mcp_manager", raise_if_not_found=False)
        users = group.sudo().all_user_ids if group else self.env["res.users"]
        return users.filtered(lambda u: not u.share and u.active and self.company_id in u.company_ids
                              and u.id != self.env.ref("base.user_root").id)

    def _mcp_notify(self, used, state):
        """Bus notification + activity, once per period and state (``warned_key`` / ``blocked_key``)."""
        self.ensure_one()
        _start, pkey = self._mcp_period()
        column = "blocked_key" if state == U.STATE_BLOCK else "warned_key"
        if self[column] == pkey:
            return False
        self.env.cr.execute("UPDATE mn_mcp_budget SET %s = %%s WHERE id = %%s" % column, (pkey, self.id))
        self.invalidate_recordset()
        title = _("MCP budget at the cap") if state == U.STATE_BLOCK else _("MCP budget nearly spent")
        message = _("%(budget)s: %(used)s of %(cap)s used this period (%(pct)s%%).", budget=self.name, used=used,
                    cap=self.cap, pct=round(100.0 * used / self.cap) if self.cap else 0)
        if self.action == "block" and state != U.STATE_BLOCK:
            message += " " + _("Calls will be refused at the cap.")
        users = self._mcp_recipients()
        todo = self.env.ref("mail.mail_activity_data_todo", raise_if_not_found=False)
        for user in users:
            user._bus_send("simple_notification", {"type": "warning", "title": title, "message": message,
                                                   "sticky": state == U.STATE_BLOCK})
            if todo:
                self.sudo().with_context(mail_activity_quick_update=True).activity_schedule(
                    "mail.mail_activity_data_todo", summary=title, note=message, user_id=user.id)
        return True

    # ------------------------------------------------------------------ cockpit
    @api.model
    def _mcp_gauges(self):
        """Budgets the reader may see (all of their companies for approver / auditor / manager, else the budgets of
        their own keys and user), with this period's figures."""
        domain = [("company_id", "in", self.env.companies.ids)]
        if not self.env["mn.mcp.home"]._mcp_sees_all():
            keys = self.env["mn.mcp.api_key"].sudo().search([("user_id", "=", self.env.uid)])
            domain += ["|", ("api_key_id", "in", keys.ids), "&", ("scope", "=", "user"),
                       ("user_id", "=", self.env.uid)]
        out = []
        for b in self.sudo().search(domain, limit=24):
            used = b._mcp_used()
            target = b.api_key_id.name if b.scope == "key" else (
                b.user_id.name if b.scope == "user" else b.company_id.name)
            out.append({
                "id": b.id, "name": b.name, "target": target or "",
                "scope": dict(b._fields["scope"]._description_selection(self.env))[b.scope],
                "period": dict(b._fields["period"]._description_selection(self.env))[b.period],
                "cap_kind": b.cap_kind, "used": used, "cap": b.cap, "warn_pct": b.warn_pct,
                "pct": min(100.0, round(100.0 * used / b.cap, 1)) if b.cap else 0.0,
                "used_label": format(used, ","), "cap_label": format(b.cap, ","),
                "state": U.budget_state(used, b.cap, b.warn_pct), "action": b.action,
            })
        return out
