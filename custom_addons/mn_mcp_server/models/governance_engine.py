# -*- coding: utf-8 -*-
"""Lane L1 on the engine's write path (plan §3), through the foundation hooks:

1. ``tools_call``: opens a per-call box (``cr.cache``, keyed by a token in the context) the hooks share.
2. ``_mcp_policy``: maps the call to (operation, model, ids, amounts), asks ``engines/policy`` with the active
   ``mn.mcp.approval.rule`` rows, then: allow -> go on; confirm -> the existing MRTR guard (in ``_mcp_dispatch``,
   which sees ``requestState``); approver -> an ``mn.mcp.approval.request`` and a clear "approval required" result
   pointing to ``odoo_approval_status``; deny -> refused (``McpForbidden``, audited as forbidden). It also snapshots
   the records the call is about to change, for the journal.
3. ``_mcp_after_call``: writes ``mn.mcp.journal`` rows (before / after per field) for completed write / create /
   unlink / copy / create_many / find_or_create calls.
Two tools: ``odoo_approval_status`` (poll) and ``odoo_approval_decide`` (approve / deny, naming the digest).
"""
import json
import uuid

from odoo import _, api, models

from ..controllers import confirm as C
from ..engines import core_tools as T
from ..engines import policy
from .governance_journal import JOURNAL_TOOLS
from .governance_session import _meta
from .mcp_engine import McpForbidden, _schema

GOV_TOOLS = {"odoo_approval_status", "odoo_approval_decide"}
_BOX = "mn_mcp_gov"
_TOKEN = "mn_mcp_gov_call"
READ_TOOLS = {"odoo_search", "odoo_search_count", "odoo_read", "odoo_search_read", "odoo_read_group",
              "odoo_name_search", "odoo_fields_get", "odoo_get_view", "odoo_describe_model", "odoo_print_report"}
ONE_RECORD_WRITE_TOOLS = {"odoo_message_post", "odoo_activity_schedule", "odoo_attach_file"}


def _int_ids(value):
    out = []
    for v in value or []:
        if isinstance(v, int) and not isinstance(v, bool):
            out.append(v)
        elif isinstance(v, str) and v.isdigit():
            out.append(int(v))
    return out


class McpEngineGovernance(models.AbstractModel):
    _inherit = "mn.mcp.engine"

    # ------------------------------------------------------------------ per-call box
    def _gov_box(self):
        token = self.env.context.get(_TOKEN)
        return self.env.cr.cache.get(_BOX, {}).get(token) if token else None

    def _gov_open(self, **init):
        token = uuid.uuid4().hex
        self.env.cr.cache.setdefault(_BOX, {})[token] = dict(init)
        return token

    def _gov_close(self, token):
        self.env.cr.cache.get(_BOX, {}).pop(token, None)

    @api.model
    def tools_call(self, key, env, params):
        token = self._gov_open()
        try:
            return super(McpEngineGovernance, self.with_context(**{_TOKEN: token})).tools_call(key, env, params)
        finally:
            self._gov_close(token)

    # ------------------------------------------------------------------ call -> policy facts
    def _gov_call_info(self, key, env, name, a):
        """{operation, model, ids, count} of a tool call, or None when no rule can apply."""
        model = a.get("model") if isinstance(a.get("model"), str) else None
        if (name or "").startswith("metric_"):
            metric = self.env["mn.mcp.metric"].sudo().search([("name", "=", name[len("metric_"):])], limit=1)
            return {"operation": "read", "model": metric.model_name, "ids": [], "count": 0} if metric else None
        custom = self.env["mn.mcp.tool"].sudo().search([("name", "=", name)], limit=1)
        if custom:
            op = "action" if custom.kind == "action" else "read"
            return {"operation": op, "model": custom.model_name, "ids": [], "count": 1 if op == "action" else 0}
        if name in READ_TOOLS:
            if not model:
                return None
            ids = _int_ids(a.get("ids"))
            return {"operation": "read", "model": model, "ids": ids, "count": len(ids)}
        if name == "odoo_write":
            ids = _int_ids(a.get("ids"))
            return {"operation": "write", "model": model, "ids": ids, "count": len(ids)}
        if name == "odoo_unlink":
            ids = _int_ids(a.get("ids"))
            return {"operation": "unlink", "model": model, "ids": ids, "count": len(ids)}
        if name == "odoo_create_many":
            return {"operation": "create", "model": model, "ids": [], "count": len(a.get("records") or [])}
        if name in ("odoo_create", "odoo_find_or_create"):
            return {"operation": "create", "model": model, "ids": [], "count": 1}
        if name == "odoo_copy":
            return {"operation": "create", "model": model, "ids": _int_ids([a.get("id")]), "count": 1}
        if name in ONE_RECORD_WRITE_TOOLS:
            return {"operation": "write", "model": model, "ids": _int_ids([a.get("id")]), "count": 1}
        if name == "odoo_execute":
            args = a.get("args") if isinstance(a.get("args"), list) else []
            ids = _int_ids(args[0]) if args and isinstance(args[0], list) else []
            return {"operation": "method", "model": model, "ids": ids, "count": max(len(ids), 1)}
        if name == "odoo_run_server_action":
            ids = _int_ids(a.get("ids"))
            return {"operation": "action", "model": model, "ids": ids, "count": max(len(ids), 1)}
        if name == "odoo_send_email":
            return {"operation": "action", "model": model, "ids": _int_ids([a.get("id")]), "count": 1}
        return None

    def _gov_amounts(self, env, call, field_name, arguments):
        """Values of ``field_name`` for the call: [] when the model has no such field (the rule cannot apply),
        None when they cannot be read (unknown fails closed)."""
        model = call.get("model")
        if not model or model not in env or field_name not in env[model]._fields:
            return []
        if call["operation"] == "create":
            rows = arguments.get("records") if isinstance(arguments.get("records"), list) else \
                [arguments.get("values") or {}]
            out = []
            for vals in rows:
                value = (vals or {}).get(field_name)
                if value is None:
                    return None
                try:
                    out.append(float(value))
                except (TypeError, ValueError):
                    return None
            return out
        if not call.get("ids"):
            return None
        try:
            with self.env.cr.savepoint():
                rows = env[model].browse(call["ids"]).exists().read([field_name])
            return [float(r.get(field_name) or 0.0) for r in rows]
        except Exception:  # noqa: BLE001 - unreadable amounts are unknown
            return None

    @api.model
    def _gov_rules(self, key):
        rules = self.env["mn.mcp.approval.rule"].sudo().search([])
        return rules.filtered(lambda r: not r.company_id or r.company_id == key.company_id)

    def _gov_decide(self, key, env, call, arguments):
        """The policy.Decision of the call: the winning rule across every amount field (rules of one amount field
        are evaluated with that field's amounts), else the default (allow)."""
        records = self._gov_rules(key)
        rules = [r._mcp_engine_rule() for r in records]
        base = {"model": call["model"], "operation": call["operation"], "count": call["count"],
                "company_id": key.company_id.id, "user_id": key.user_id.id,
                "user_team_ids": key.user_id.sudo().all_group_ids.ids}
        calls = {None: dict(base)}
        for field_name in {r["amount_field"] for r in rules if r["amount_field"]}:
            calls[field_name] = dict(base, amounts=self._gov_amounts(env, call, field_name, arguments))
        matching = [r for r in rules if policy.rule_matches(r, calls[r["amount_field"]])]
        if not matching:
            return policy.decide([], base)
        top = sorted(matching, key=policy._sort_key)[0]
        return policy.decide([top], calls[top["amount_field"]])

    def _gov_in_scope(self, key, call, arguments=None):
        """Would the key itself let this call through? (a request is never opened for a call that cannot run)"""
        model = call.get("model")
        if model and not key.is_model_allowed(model):
            return False
        if call["operation"] == "method" and not key.is_method_allowed((arguments or {}).get("method") or ""):
            return False
        need = {"read": "perm_read", "write": "perm_write", "create": "perm_create", "unlink": "perm_unlink",
                "action": "perm_write"}.get(call["operation"])
        return bool(key[need]) if need else True

    # ------------------------------------------------------------------ hooks
    @api.model
    def _mcp_policy(self, key, env, name, arguments):
        decided = super()._mcp_policy(key, env, name, arguments)
        if decided is not None or name in GOV_TOOLS:
            return decided
        call = self._gov_call_info(key, env, name, arguments or {})
        if not call or not call.get("model"):
            return None
        decision = self._gov_decide(key, env, call, arguments or {})
        rule = self.env["mn.mcp.approval.rule"].sudo().browse(decision.rule_id).exists() if decision.rule_id else None
        if decision.outcome == "deny":
            raise McpForbidden(_("Refused by the approval rule '%(rule)s': %(tool)s on %(model)s is not allowed.",
                                 rule=rule.name if rule else _("no approver available"), tool=name,
                                 model=call["model"]))
        box = self._gov_box()
        if decision.outcome in ("confirm", "approver") and not self._gov_in_scope(key, call, arguments or {}):
            return None  # the dispatch refuses it with the real reason
        if decision.outcome == "approver":
            return self._gov_request_result(key, env, name, arguments or {}, call, decision)
        if box is not None:
            box["call"] = call
            box["confirm"] = decision.outcome == "confirm"
            if name in JOURNAL_TOOLS:
                box["before"] = self.env["mn.mcp.journal"]._mcp_capture_before(
                    env, call["operation"], call["model"], call["ids"], arguments.get("values"))
        return None

    @api.model
    def _mcp_dispatch(self, key, env, params):
        box = self._gov_box()
        if box and box.get("confirm") and C._enabled(self.env):
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if not C.already_confirmed(self.env, params, key, name, arguments):
                clean = {k: v for k, v in arguments.items() if k != "confirm"}
                self.env["mn.mcp.audit"].sudo()._mcp_mark(
                    "held", "confirmation requested by an approval rule for %s" % name,
                    api_key_id=key.id, method="tools/call",
                    args=params, tool_name=name, model_target=clean.get("model"))
                return C.input_required(name, clean, key, env,
                                        offer_elicitation=C.client_supports_elicitation(params))
        return super()._mcp_dispatch(key, env, params)

    @api.model
    def _mcp_after_call(self, key, env, name, arguments, result):
        res = super()._mcp_after_call(key, env, name, arguments, result)
        box = self._gov_box()
        if box is not None and box.get("call") and name in JOURNAL_TOOLS:
            session = box.get("session") or self.env["mn.mcp.session"]._mcp_current(key)
            rows = self.env["mn.mcp.journal"]._mcp_record(key, env, name, arguments, result, box.get("before"),
                                                          session=session, approval=box.get("approval"))
            if rows and not box.get("approval"):
                meta = _meta()
                if meta is not None:
                    meta.setdefault("journal_ids", []).extend(rows.ids)
        return res if res is not None else result

    # ------------------------------------------------------------------ approvals
    def _gov_preview(self, env, call, arguments):
        from . import governance_journal as J
        model, op, ids = call.get("model"), call["operation"], call.get("ids") or []
        rows, truncated = [], False
        if model in env and op in ("write", "unlink", "method", "action", "read") and ids:
            truncated = len(ids) > 50
            Model = env[model].with_context(active_test=False)
            values = (arguments.get("values") or {}) if op == "write" else {}
            names = J.journal_fields(Model, list(values)) if values else []
            try:
                with self.env.cr.savepoint():
                    recs = Model.browse(ids[:50]).exists()
                    data = {r["id"]: r for r in recs.read(names + ["display_name"])}
            except Exception:  # noqa: BLE001 - a record the user cannot read is shown by id only
                data = {}
            for rid in ids[:50]:
                row = data.get(rid) or {}
                entry = {"id": rid, "name": row.get("display_name") or ""}
                if values:
                    entry["changes"] = {n: [J.jsonable(row.get(n)), J.jsonable(values[n])] for n in names}
                rows.append(entry)
        elif op == "create":
            recs = arguments.get("records") if isinstance(arguments.get("records"), list) else \
                [arguments.get("values") or {}]
            truncated = len(recs) > 50
            rows = [{"id": "", "name": _("new"), "values": rec or {}} for rec in recs[:50]]
        verb = {"write": _("Change"), "unlink": _("Delete"), "create": _("Create"), "method": _("Call a method on"),
                "action": _("Run an action on"), "read": _("Read")}.get(op, op)
        summary = _("%(verb)s %(n)s record(s) of %(model)s.", verb=verb, n=call["count"], model=model)
        if op == "method":
            summary += " " + _("Method: %s.", arguments.get("method") or "")
        return {"summary": summary, "operation": op, "model": model, "count": call["count"], "rows": rows,
                "truncated": truncated}

    def _gov_request_result(self, key, env, name, arguments, call, decision):
        session = self.env["mn.mcp.session"]._mcp_current(key)
        req = self.env["mn.mcp.approval.request"]._mcp_new(
            key, env, name, arguments, call, decision, self._gov_preview(env, call, arguments), session)
        self.env["mn.mcp.audit"].sudo()._mcp_mark(
            "held", "approval requested: %s" % req.name,
            api_key_id=key.id, method="tools/call", tool_name=name, model_target=call.get("model"),
            args={"name": name, "arguments": arguments})
        text = _("APPROVAL REQUIRED. %(summary)s This call did not run: it waits for an approver in Odoo as request "
                 "%(ref)s (request_id %(id)s), until %(until)s. Do not call this tool again. Tell the user, then "
                 "call odoo_approval_status with request_id %(id)s to learn the outcome; once approved it runs "
                 "once, as you, with exactly these arguments.",
                 summary=req._preview().get("summary") or "", ref=req.name, id=req.id,
                 until=req.expires_at and req.expires_at.strftime("%Y-%m-%d %H:%M UTC") or "-")
        return {"content": [{"type": "text", "text": text}], "isError": True,
                "_meta": {"mn_mcp/approval": {"request_id": req.id, "name": req.name, "state": req.state,
                                              "args_digest": req.args_digest, "poll_tool": "odoo_approval_status"}}}

    @api.model
    def _mcp_gov_run_approved(self, req, arguments):
        """Run an approved request's call as its requester (journal included). Returns (result, error)."""
        key = req.api_key_id.sudo()
        requester = req.user_id
        user_env = self.env(user=requester.id, su=False, context={"lang": requester.lang or "en_US"})
        engine = self.sudo()
        token = engine._gov_open(approval=req, session=req.session_id)
        engine = engine.with_context(**{_TOKEN: token})
        name = req.tool_name
        try:
            call = engine._gov_call_info(key, user_env, name, arguments) or {}
            box = engine._gov_box()
            box["call"] = call
            if name in JOURNAL_TOOLS and call:
                box["before"] = self.env["mn.mcp.journal"]._mcp_capture_before(
                    user_env, call.get("operation"), call.get("model"), call.get("ids"), arguments.get("values"))
            params = {"name": name, "arguments": dict(arguments, confirm=True)}
            status, error, result = "ok", None, None
            try:
                with self.env.cr.savepoint():
                    result = engine._mcp_dispatch(key, user_env, params)
                    engine._mcp_after_call(key, user_env, name, arguments, result)
            except McpForbidden as exc:
                status, error = "forbidden", str(exc)
            except Exception as exc:  # noqa: BLE001 - the request records the failure, the decision stays
                status, error = "error", str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
            audit = self.env["mn.mcp.audit"].sudo().log(
                api_key_id=key.id, method="tools/call", status=status, tool_name=name,
                model_target=arguments.get("model"), session_id=req.session_id.id or False,
                error_msg=(error or "executed after approval %s" % req.name)[:255],
                args={"name": name, "arguments": arguments})
            journal = self.env["mn.mcp.journal"].sudo().search([("approval_id", "=", req.id),
                                                                ("audit_id", "=", False)])
            if journal:
                journal.with_context(**T.internal_ctx()).write({"audit_id": audit.id})
            return result, error
        finally:
            engine._gov_close(token)

    # ------------------------------------------------------------------ tools
    @api.model
    def _builtin_tools(self):
        tools = super()._builtin_tools()
        tools.append({
            "name": "odoo_approval_status",
            "description": _("State of an approval request this server opened for one of your calls (waiting, "
                            "approved, denied, expired, executed, failed), with the result once it ran."),
            "inputSchema": _schema(("request_id",), {"request_id": {"type": "integer"}}),
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                            "openWorldHint": False}})
        tools.append({
            "name": "odoo_approval_decide",
            "description": _("Approve or deny an approval request as its approver. Name the args_digest you were "
                            "shown: a digest of other arguments is refused. The requester can never decide."),
            "inputSchema": _schema(("request_id", "decision", "args_digest"), {
                "request_id": {"type": "integer"},
                "decision": {"type": "string", "enum": ["approve", "deny"]},
                "args_digest": {"type": "string"},
                "note": {"type": "string"}}),
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False,
                            "openWorldHint": False}})
        return tools

    def _builtin_call(self, key, env, name, a):
        if name not in GOV_TOOLS:
            return super()._builtin_call(key, env, name, a)
        rid = a.get("request_id")
        if not isinstance(rid, int) or isinstance(rid, bool):
            raise McpForbidden(_("request_id must be an integer"))
        # the key's user must be able to read the request (own requests; approvers read all)
        req = env["mn.mcp.approval.request"].search([("id", "=", rid)], limit=1)
        if not req:
            raise McpForbidden(_("Approval request %s not found") % rid)
        if name == "odoo_approval_status":
            return self._content(req._mcp_status())
        if not key.perm_write:
            raise McpForbidden("perm_write missing")
        res = req._mcp_decide(a.get("decision"), env.user, a.get("args_digest"), a.get("note"))
        if not res["ok"]:
            raise McpForbidden(_("Decision refused: %s") % res["reason"])
        return self._content(dict(req._mcp_status(), decided=True))
