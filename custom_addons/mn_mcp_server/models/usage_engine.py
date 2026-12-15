# -*- coding: utf-8 -*-
"""Lane L5 on the engine hooks (FOUNDATION_DONE "Hook insertion points"):

* ``_mcp_policy``: governance (super) FIRST; only when it lets the call go on, the budget check
  (``mn.mcp.budget._mcp_check``) may stop it with a tool error result.
* ``_mcp_after_call``: super, then the budget counters (``mn.mcp.budget._mcp_count``).
* ``tools_call``: when the beta switch is on and the client declared the Tasks extension, a bulk call over the
  threshold becomes a task (``CreateTaskResult``) after the policy and the confirm guard passed.
* ``_builtin_tools`` / ``_builtin_call``: the beta tools (only listed and callable while Settings > Beta is on).
* ``_mcp_method(key, env, method, params)``: extension methods the transport routes here (``tasks/get``,
  ``tasks/update``, ``tasks/cancel``); ``None`` = not handled (the transport answers "method not found").
* ``_mcp_capabilities(caps)``: adds ``extensions["io.modelcontextprotocol/tasks"]`` while the beta is on.
"""
from odoo import _, api, models

from ..controllers import confirm as C
from .mcp_engine import McpForbidden

TASK_EXT = "io.modelcontextprotocol/tasks"
CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
BETA_TOOLS = ("odoo_task_start", "odoo_task_status", "odoo_task_cancel", "odoo_events_subscribe",
              "odoo_events_poll")
_TASK_OUT = {"type": "object", "properties": {
    "taskId": {"type": "string"}, "status": {"type": "string"}, "statusMessage": {"type": "string"},
    "createdAt": {"type": "string"}, "lastUpdatedAt": {"type": "string"},
    "ttlMs": {"type": ["integer", "null"]}, "pollIntervalMs": {"type": "integer"},
    "result": {"type": "object"}, "error": {"type": "object"}}, "required": ["taskId", "status"]}


def _schema(required, properties):
    return {"type": "object", "required": list(required), "properties": properties}


class McpEngineUsage(models.AbstractModel):
    _inherit = "mn.mcp.engine"

    # ------------------------------------------------------------------ switches
    @api.model
    def _mcp_beta_on(self):
        return self.env["ir.config_parameter"].sudo().get_bool("mn_mcp.beta", False)

    @api.model
    def _mcp_task_threshold(self):
        return max(1, self.env["ir.config_parameter"].sudo().get_int("mn_mcp.task_threshold", 200) or 200)

    # ------------------------------------------------------------------ hooks
    @api.model
    def _mcp_policy(self, key, env, name, arguments):
        decided = super()._mcp_policy(key, env, name, arguments)
        if decided is not None:
            return decided
        blocked = self.env["mn.mcp.budget"]._mcp_check(key, name)
        if blocked is not None:
            info = (blocked.get("_meta") or {}).get("mn_mcp/budget") or {}
            self.env["mn.mcp.audit"].sudo()._mcp_mark(
                "over_quota", "budget '%s' spent: %s of %s" % (info.get("budget"), info.get("used"), info.get("cap")),
                api_key_id=key.id, method="tools/call", tool_name=name,
                model_target=(arguments or {}).get("model"), args={"name": name, "arguments": arguments})
        return blocked

    @api.model
    def _mcp_after_call(self, key, env, name, arguments, result):
        res = super()._mcp_after_call(key, env, name, arguments, result)
        self.env["mn.mcp.budget"]._mcp_count(key, result)
        return res

    @api.model
    def _mcp_capabilities(self, caps):
        caps = super()._mcp_capabilities(caps)
        if self._mcp_beta_on():
            caps = dict(caps)
            caps["extensions"] = dict(caps.get("extensions") or {}, **{TASK_EXT: {}})
        return caps

    # ------------------------------------------------------------------ Tasks extension
    @api.model
    def _mcp_client_wants_tasks(self, params):
        meta = (params or {}).get("_meta") or {}
        caps = meta.get(CLIENT_CAPS) or {}
        return isinstance(caps, dict) and TASK_EXT in (caps.get("extensions") or {})

    @api.model
    def _mcp_task_eligible(self, name, arguments):
        from .usage_task import CHUNK_ARGS
        arg = CHUNK_ARGS.get(name)
        items = arguments.get(arg) if arg else None
        return bool(arg and isinstance(items, list) and len(items) > self._mcp_task_threshold())

    @api.model
    def tools_call(self, key, env, params):
        name = params.get("name")
        raw = params.get("arguments") or {}
        if (not self.env.context.get("mcp_task_run") and self._mcp_beta_on()
                and self._mcp_client_wants_tasks(params) and self._mcp_task_eligible(name, raw)):
            arguments = {k: v for k, v in raw.items() if k != "confirm"}
            decided = self._mcp_policy(key, env, name, arguments)
            if decided is not None:
                return decided
            stored = dict(arguments)
            if C.needs_confirmation(self.env, name, arguments):
                if not C.already_confirmed(self.env, params, key, name, raw):
                    return C.input_required(name, arguments, key, env,
                                            offer_elicitation=C.client_supports_elicitation(params))
                stored["confirm"] = True  # confirmed once, for the exact arguments: the chunks run under it
            task = self.env["mn.mcp.task"]._mcp_create(key, name, stored, via="extension")
            return dict(task._mcp_task_dict(with_result=False), resultType="task")
        return super().tools_call(key, env, params)

    @api.model
    def _mcp_method(self, key, env, method, params):
        if method not in ("tasks/get", "tasks/update", "tasks/cancel") or not self._mcp_beta_on():
            return super()._mcp_method(key, env, method, params)
        task = self.env["mn.mcp.task"]._mcp_find(key, (params or {}).get("taskId"))
        if not task:
            raise McpForbidden("Task '%s' not found" % (params or {}).get("taskId"))
        if method == "tasks/get":
            return dict(task._mcp_task_dict(), resultType="complete")
        if method == "tasks/cancel":
            task._mcp_cancel()
        # tasks/update: no task of ours waits for input; an empty acknowledgement (unknown keys are ignored)
        return {"resultType": "complete"}

    # ------------------------------------------------------------------ beta tools
    @api.model
    def _builtin_tools(self):
        tools = super()._builtin_tools()
        if not self._mcp_beta_on():
            return tools
        beta = [
            {"name": "odoo_task_start",
             "description": _("Beta. Run a long tool call in the background (for example odoo_write on thousands of "
                            "ids). Returns a task id; poll odoo_task_status. Runs as you, in batches."),
             "inputSchema": _schema(("tool",), {
                 "tool": {"type": "string", "description": _("The tool to run, e.g. odoo_write.")},
                 "arguments": {"type": "object", "description": _("That tool's arguments.")}}),
             "outputSchema": _TASK_OUT},
            {"name": "odoo_task_status",
             "description": _("Beta. Progress of a task; the result once it is completed."),
             "inputSchema": _schema(("task_id",), {"task_id": {"type": "string"}}),
             "outputSchema": _TASK_OUT},
            {"name": "odoo_task_cancel",
             "description": _("Beta. Cancel a task (a running task stops before its next batch)."),
             "inputSchema": _schema(("task_id",), {"task_id": {"type": "string"}}),
             "outputSchema": _TASK_OUT},
            {"name": "odoo_events_subscribe",
             "description": _("Beta. Watch a model for new records, updates, or records entering a value "
                            "(e.g. state = posted). Then call odoo_events_poll."),
             "inputSchema": _schema(("model",), {
                 "model": {"type": "string"}, "trigger": {"type": "string", "enum": ["create", "write", "state"]},
                 "domain": {"type": "array"}, "state_field": {"type": "string"},
                 "state_value": {"type": "string"}, "name": {"type": "string"}}),
             "outputSchema": {"type": "object", "properties": {"subscription_id": {"type": "integer"}},
                              "required": ["subscription_id"]}},
            {"name": "odoo_events_poll",
             "description": _("Beta. New events of your subscriptions since the last poll (record ids per event)."),
             "inputSchema": _schema((), {"subscription_id": {"type": "integer"}, "limit": {"type": "integer"}}),
             "outputSchema": {"type": "object", "properties": {
                 "events": {"type": "array"}, "ids": {"type": "array", "items": {"type": "integer"}},
                 "count": {"type": "integer"}, "more": {"type": "boolean"}}, "required": ["events", "ids"]}},
        ]
        for tool in beta:
            read_only = tool["name"] in ("odoo_task_status", "odoo_events_poll")
            tool["annotations"] = {"readOnlyHint": read_only, "destructiveHint": False,
                                   "idempotentHint": tool["name"] == "odoo_task_status", "openWorldHint": False}
        return tools + beta

    def _builtin_call(self, key, env, name, a):
        if name not in BETA_TOOLS or not self._mcp_beta_on():
            return super()._builtin_call(key, env, name, a)
        Task = self.env["mn.mcp.task"]
        if name == "odoo_task_start":
            tool = a.get("tool") or ""
            args = a.get("arguments") or {}
            if not isinstance(args, dict) or tool in BETA_TOOLS or not tool:
                raise McpForbidden("odoo_task_start needs 'tool' (not a task or event tool) and 'arguments'")
            inner = {k: v for k, v in args.items() if k != "confirm"}
            decided = self._mcp_policy(key, env, tool, inner)
            if decided is not None:
                return decided
            if C.needs_confirmation(self.env, tool, inner) and not args.get("confirm"):
                return {"content": [{"type": "text", "text": _(
                    "CONFIRMATION REQUIRED. %(summary)s Tell the user what will happen and get their agreement, "
                    "then call odoo_task_start again with \"confirm\": true inside arguments.",
                    summary=C.describe(tool, inner, env))}], "isError": True}
            task = Task._mcp_create(key, tool, args, via="tool")
            return self._content(task._mcp_task_dict(with_result=False))
        if name in ("odoo_task_status", "odoo_task_cancel"):
            task = Task._mcp_find(key, a.get("task_id"))
            if not task:
                raise McpForbidden("Task '%s' not found" % a.get("task_id"))
            if name == "odoo_task_cancel":
                task._mcp_cancel()
            return self._content(task._mcp_task_dict())
        Sub = self.env["mn.mcp.event.sub"]
        if name == "odoo_events_subscribe":
            sub = Sub._mcp_subscribe(key, a)
            if not sub:
                raise McpForbidden("Model '%s' out of scope" % a.get("model"))
            return self._content({"subscription_id": sub.id, "model": sub.model_name, "trigger": sub.trigger})
        # odoo_events_poll
        return self._content(Sub._mcp_poll(key, a.get("subscription_id"), a.get("limit") or 100))
