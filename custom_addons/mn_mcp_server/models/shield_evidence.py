# -*- coding: utf-8 -*-
"""Audit evidence (plan wedge 7, lane L2): "Verify chain" on the audit log and an evidence pack (PDF) for a date range.

The pack freezes, at generation time: the rows of one company's chain in the range (first / last id, head hash =
the first row's ``prev_hash`` anchor, tail hash = the last row's ``row_hash``), counts by tool and status, shield hits
by rule and action, the verification of exactly those rows (``engines/hashchain.verify``, anchored at the first row)
and of the chain from the range start to now (``mn.mcp.audit._mcp_verify_chain``). A SHA-256 digest of that summary
is printed on the PDF so a copy can be checked against the record.
"""
import hashlib
import json
from collections import Counter
from datetime import datetime, time, timedelta

from odoo import _, api, fields, models
from odoo.exceptions import UserError

from ..engines import hashchain
from ..engines import retention


class McpAudit(models.Model):
    _inherit = "mn.mcp.audit"

    shield_hit_ids = fields.One2many("mn.mcp.shield.hit", "audit_id", string="Shield hits",
                                     groups="mn_mcp_server.group_mcp_auditor")

    @api.model
    def action_mcp_verify_chain(self):
        """Recompute every company's chain; tell the user the verdict (no row is changed)."""
        if not self.env.user.has_group("mn_mcp_server.group_mcp_auditor"):
            raise UserError(_("Only MCP auditors and managers verify the audit chain."))
        res = self._mcp_verify_chain()
        if res["ok"]:
            msg, tone = _("Audit chain intact: %s rows recomputed, every hash matches.", res["checked"]), "success"
        else:
            msg, tone = _("Audit chain BROKEN at row %(row)s (%(reason)s) after %(n)s rows checked. Rows were "
                          "changed or removed outside the application.", row=res["first_broken_id"],
                          reason=res["reason"], n=res["checked"]), "danger"
        return {"type": "ir.actions.client", "tag": "display_notification",
                "params": {"title": _("Verify audit chain"), "message": msg, "type": tone, "sticky": not res["ok"]}}


class McpEvidence(models.Model):
    _name = "mn.mcp.evidence"
    _description = "MCP audit evidence pack"
    _order = "date_to desc, id desc"

    name = fields.Char(compute="_compute_name", store=True)
    company_id = fields.Many2one("res.company", required=True, default=lambda s: s.env.company, index=True)
    date_from = fields.Date(required=True, default=lambda s: fields.Date.context_today(s).replace(day=1))
    date_to = fields.Date(required=True, default=fields.Date.context_today)
    state = fields.Selection([("draft", "Draft"), ("done", "Generated")], default="draft", required=True,
                             readonly=True)
    generated_at = fields.Datetime(readonly=True)
    generated_by = fields.Many2one("res.users", readonly=True)
    rows_count = fields.Integer(string="Audit rows", readonly=True)
    first_id = fields.Integer(readonly=True)
    last_id = fields.Integer(readonly=True)
    head_hash = fields.Char(string="Head hash", readonly=True, help="prev_hash of the first row in the range.")
    first_hash = fields.Char(readonly=True, help="row_hash of the first row in the range.")
    tail_hash = fields.Char(string="Tail hash", readonly=True, help="row_hash of the last row in the range.")
    range_ok = fields.Boolean(string="Range verified", readonly=True)
    range_reason = fields.Char(readonly=True)
    range_broken_id = fields.Integer(readonly=True)
    chain_ok = fields.Boolean(string="Chain to today verified", readonly=True)
    chain_checked = fields.Integer(readonly=True)
    hits_count = fields.Integer(string="Shield hits", readonly=True)
    summary_json = fields.Text(readonly=True)
    digest = fields.Char(string="Pack digest (SHA-256)", readonly=True)

    @api.depends("date_from", "date_to", "company_id")
    def _compute_name(self):
        for rec in self:
            rec.name = _("Evidence %(from)s to %(to)s", **{"from": rec.date_from or "?", "to": rec.date_to or "?"})

    @api.constrains("date_from", "date_to")
    def _check_dates(self):
        for rec in self:
            if rec.date_from and rec.date_to and rec.date_from > rec.date_to:
                raise UserError(_("The range starts after it ends."))

    def write(self, vals):
        if any(r.state == "done" for r in self) and set(vals) - {"state"}:
            raise UserError(_("A generated evidence pack is frozen: create a new one for another range."))
        return super().write(vals)

    # ------------------------------------------------------------------ generate
    def _mcp_bounds(self):
        start = datetime.combine(self.date_from, time.min)
        end = datetime.combine(self.date_to + timedelta(days=1), time.min)
        return start, end

    def action_mcp_generate(self):
        Audit = self.env["mn.mcp.audit"].sudo()
        Hit = self.env["mn.mcp.shield.hit"].sudo()
        for rec in self:
            if rec.state == "done":
                continue
            start, end = rec._mcp_bounds()
            domain = [("company_id", "=", rec.company_id.id), ("create_date", ">=", start), ("create_date", "<", end)]
            ids = Audit.search(domain, order="id").ids
            rows, tools, statuses = [], Counter(), Counter()
            head = first = tail = ""
            for chunk in retention.batches(ids, 5000):
                for a in Audit.browse(chunk):
                    rows.append({"seq": a.id, "payload": a._mcp_record_payload(), "prev_hash": a.prev_hash,
                                 "hash": a.row_hash})
                    tools[a.tool_name or a.method or "?"] += 1
                    statuses[a.status] += 1
                    if not head:
                        head, first = a.prev_hash or "", a.row_hash or ""
                    tail = a.row_hash or ""
                Audit.invalidate_model()
            res = hashchain.verify(rows, anchored=True)
            chain = Audit._mcp_verify_chain(company_key=rec.company_id.id, since=start)
            hits = Hit.search([("audit_id", "in", ids)]) if ids else Hit.browse()
            by_rule = Counter((h.rule_id.name or _("(rule removed)"), h.kind, h.action) for h in hits)
            summary = {
                "company": rec.company_id.name, "from": str(rec.date_from), "to": str(rec.date_to),
                "rows": len(ids), "first_id": ids[0] if ids else 0, "last_id": ids[-1] if ids else 0,
                "head_hash": head, "first_hash": first, "tail_hash": tail,
                "range": {"ok": res["ok"], "checked": res["checked"], "broken": res["first_broken_seq"],
                          "reason": res["reason"]},
                "chain": {"ok": chain["ok"], "checked": chain["checked"], "broken": chain["first_broken_id"]},
                "tools": sorted(([k, v] for k, v in tools.items()), key=lambda kv: (-kv[1], kv[0])),
                "statuses": sorted([k, v] for k, v in statuses.items()),
                "hits": sorted(([r, k, a, n] for (r, k, a), n in by_rule.items()), key=lambda x: (-x[3], x[0])),
            }
            canonical = hashchain.canonical(summary)
            super(McpEvidence, rec).write({
                "state": "done", "generated_at": fields.Datetime.now(), "generated_by": self.env.user.id,
                "rows_count": len(ids), "first_id": summary["first_id"], "last_id": summary["last_id"],
                "head_hash": head, "first_hash": first, "tail_hash": tail,
                "range_ok": res["ok"], "range_reason": res["reason"] or False,
                "range_broken_id": res["first_broken_seq"] or 0,
                "chain_ok": chain["ok"], "chain_checked": chain["checked"], "hits_count": len(hits),
                "summary_json": canonical, "digest": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            })
        return True

    def action_mcp_print(self):
        self.ensure_one()
        if self.state != "done":
            self.action_mcp_generate()
        return self.env.ref("mn_mcp_server.action_report_mcp_evidence").report_action(self)

    # ------------------------------------------------------------------ report helpers
    def _mcp_summary(self):
        self.ensure_one()
        try:
            return json.loads(self.summary_json or "{}")
        except ValueError:
            return {}
