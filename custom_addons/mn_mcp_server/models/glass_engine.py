# -*- coding: utf-8 -*-
"""Integration wiring across lanes (imported LAST in ``models/__init__.py``):

* L1 approvals x L4 MCP Apps: an approval-required result and every ``odoo_approval_status`` result carry the
  approval card (``uiapp.approval_card``) for Apps-capable clients; ``odoo_approval_status`` declares
  ``ui://mn_mcp/approval``. Other clients get the plain-text fallback next to the JSON.
* L2 shield x the card: the request facts (record names, before / after values) go through the key's shield rules
  BEFORE they are rendered; a blocking rule drops the card (the text answer stays).

Order of ``_mcp_policy`` (MRO = import order in ``models/__init__.py``): governance rules run first (allow / confirm
/ approver / deny); only when they let the call go on does the usage lane's budget check run. So an approver rule
and a spent budget on the same call give an approval request and do not count against the budget.
"""
import logging

from odoo import _, api, fields, models

from ..engines import uiapp as U
from .shield_engine import McpShieldRun

_logger = logging.getLogger(__name__)

APPROVAL_META = "mn_mcp/approval"
STATUS_TOOL = "odoo_approval_status"


class McpEngineGlass(models.AbstractModel):
    _inherit = "mn.mcp.engine"

    @api.model
    def _builtin_tools(self):
        tools = super()._builtin_tools()
        for tool in tools:
            if tool.get("name") == STATUS_TOOL:
                tool.setdefault("_meta", {}).update(self._mcp_ui_tool_meta("approval"))
        return tools

    @api.model
    def tools_call(self, key, env, params):
        result = super().tools_call(key, env, params)
        if not isinstance(result, dict):
            return result
        name = params.get("name")
        rid = None
        if isinstance((result.get("_meta") or {}).get(APPROVAL_META), dict):
            rid = result["_meta"][APPROVAL_META].get("request_id")
        elif name == STATUS_TOOL and not result.get("isError") and isinstance(result.get("structuredContent"), dict):
            rid = result["structuredContent"].get("request_id")
        if not rid:
            return result
        try:
            self._mcp_approval_view(key, env, params, result, rid)
        except Exception:  # noqa: BLE001 - a view is a bonus: the answer must never fail because of it
            _logger.exception("MCP approval card for request %s failed", rid)
        return result

    # ------------------------------------------------------------------ the card
    @api.model
    def _mcp_approval_dict(self, req, viewer):
        """The facts the card shows (``uiapp.approval_card`` shape), before the shield."""
        prev = req._preview()
        rows = prev.get("rows") or []
        diff, seen = [], {}
        for row in rows:
            for field_name, pair in (row.get("changes") or {}).items():
                if not isinstance(pair, list) or len(pair) != 2:
                    continue
                entry = seen.get(field_name)
                if entry is None:
                    entry = seen[field_name] = {"field": field_name, "old": [], "new": pair[1]}
                    diff.append(entry)
                old = "" if pair[0] in (None, False) else str(pair[0])
                if old not in entry["old"] and len(entry["old"]) < 3:
                    entry["old"].append(old)
        for entry in diff:
            entry["old"] = ", ".join(entry["old"])
        states = dict(req._fields["state"]._description_selection(req.env))
        ops = {"write": _("Change"), "unlink": _("Delete"), "create": _("Create"), "method": _("Call a method"),
               "action": _("Run an action"), "read": _("Read")}
        return {
            "id": req.id, "digest": req.args_digest,
            "title": prev.get("summary") or req.name,
            "model": req.model_name or "", "operation": ops.get(prev.get("operation"), prev.get("operation") or ""),
            "requester": req.user_id.name or "", "state": states.get(req.state, req.state),
            "records": [{"id": r.get("id"), "name": r.get("name")} for r in rows[:20]],
            "diff": diff[:20],
            "expires": fields.Datetime.to_string(req.expires_at) + " UTC" if req.expires_at else None,
            "decidable": bool(req.state == "pending" and req._mcp_can_decide(viewer)[0]),
        }

    @api.model
    def _mcp_approval_labels(self):
        return {"approve": _("Approve and run"), "deny": _("Deny"), "done": _("Decision recorded."),
                "fail": _("Decision refused."), "records": _("Records"), "changes": _("Changes"),
                "field": _("Field"), "old": _("Before"), "new": _("After"), "model": _("Model"),
                "operation": _("Operation"), "requester": _("Requested by"), "amount": _("Amount"),
                "expires": _("Expires"), "state": _("State"), "title": _("Approval")}

    @api.model
    def _mcp_approval_view(self, key, env, params, result, rid):
        uenv, direction, _base = self._mcp_ui_context(env)
        req = uenv["mn.mcp.approval.request"].sudo().browse(int(rid)).exists()
        if not req:
            return result
        data = self.with_context(lang=uenv.context.get("lang"))._mcp_approval_dict(req, env.user)
        # shield the facts before they are rendered (record names, old / new values)
        rules = self.env["mn.mcp.shield.rule"]._mcp_rules_for(key)
        if rules:
            run = McpShieldRun(rules)
            data = run.value(data)
            self._mcp_shield_record(key, params.get("name") or "?", run)
            if run.blocked_by:
                return result
        if self._mcp_ui_on(key, params):
            labels = self.with_context(lang=uenv.context.get("lang"))._mcp_approval_labels()
            self._mcp_ui_attach(result, "approval", U.approval_card(data, direction, labels=labels, body_only=True),
                                direction)
        elif params.get("name") == STATUS_TOOL:
            result.setdefault("content", []).append({"type": "text", "text": U.text_fallback("approval", data)})
        return result
