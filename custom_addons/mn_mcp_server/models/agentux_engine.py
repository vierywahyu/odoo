# -*- coding: utf-8 -*-
"""Lane L4 (agent UX) on the MCP engine: tool bundles + ``odoo_find_tools``, MCP Apps views, Skills.

Hooks used (``_inherit``, foundation contract):

* ``_mcp_catalogue(key, params)``: filter by the caller's bundles (before sorting and pagination) and add
  ``_meta.ui.resourceUri`` to the view-capable tools when in-chat views are on for this call.
* ``tools_call``: refuse a tool outside the bundles first (before policy and dispatch), then decorate a complete
  result with the rendered view (``_meta["mn_mcp/view"]``). The text and ``structuredContent`` stay as they are.
* ``_builtin_tools`` / ``_builtin_call``: the ``odoo_find_tools`` meta-tool.
* ``resources_read`` / ``resources_list`` / ``resource_templates``: ``ui://mn_mcp/<kind>`` shells, ``skill://``.
* ``_mcp_extra_method``: ``skills/list``, ``skills/get``. ``prompts_list`` / ``prompts_get``: skills as prompts for
  clients without the Skills extension.

For lane L1 (approval card): ``env["mn.mcp.engine"]._mcp_ui_attach(result, "approval", uiapp.approval_card(request,
direction, body_only=True), direction)`` and ``_mcp_ui_tool_meta("approval")`` for the tool definition.
"""
import logging

from odoo import _, api, models

from ..controllers import protocol as P
from ..engines import core_tools as T
from ..engines import servercard as SC
from ..engines import toolsearch as TS
from ..engines import uiapp as U
from .agentux_skill import FILE as SKILL_FILE, MIME as SKILL_MIME, SCHEME as SKILL_SCHEME
from .mcp_engine import McpForbidden, McpInvalidParams, _paginate

_logger = logging.getLogger(__name__)

FIND_TOOLS = "odoo_find_tools"
CARD_DESCRIPTION = "Odoo ERP over MCP: records, reports, metrics and playbooks, run as the signed-in user."
WEBSITE = "https://moaaznabil.com/en/apps/odoo-mcp-server"
SKILL_PROMPT_PREFIX = "skill_"
#: tool -> the shell its definition points at
UI_TOOLS = {"odoo_search_read": "list", "odoo_read": "record", "odoo_read_group": "pivot"}
UI_METRIC_KIND = "graph"
MAX_COLS = 8
#: search words for the built-ins (used by odoo_find_tools only; never sent in a tool definition)
BUILTIN_TAGS = {
    "odoo_search": "find ids filter domain", "odoo_search_count": "count how many number",
    "odoo_read": "read fields record details", "odoo_search_read": "find list records rows filter table",
    "odoo_read_group": "group aggregate sum total pivot report breakdown by", "odoo_name_search": "lookup name",
    "odoo_create": "create new add record", "odoo_create_many": "create bulk import many",
    "odoo_write": "update edit change modify", "odoo_unlink": "delete remove", "odoo_copy": "duplicate copy",
    "odoo_find_or_create": "upsert find create", "odoo_fields_get": "schema fields columns",
    "odoo_list_models": "models tables", "odoo_get_view": "view form layout",
    "odoo_describe_model": "explain model meaning business", "odoo_glossary": "terms definitions meaning",
    "odoo_list_metrics": "kpi metrics numbers", "odoo_message_post": "chatter note message comment",
    "odoo_activity_schedule": "follow-up reminder todo activity", "odoo_send_email": "email mail template send",
    "odoo_print_report": "pdf print report document", "odoo_attach_file": "attachment upload file",
    "odoo_run_server_action": "server action automation run", "odoo_execute": "method call execute",
    "odoo_menu_tree": "menus navigation", "odoo_user_context": "who am i user company language",
}


class McpEngineAgentux(models.AbstractModel):
    _inherit = "mn.mcp.engine"

    # ================================================================== bundles
    @api.model
    def _mcp_bundle_names(self, key):
        """The tool names ``key`` may see and call, or None (no bundle = everything)."""
        if not key:
            return None
        bundles = key.sudo()._mcp_bundles()
        if not bundles:
            return None
        return bundles._mcp_tool_names()

    @api.model
    def _builtin_tools(self):
        tools = super()._builtin_tools()
        tools.append({
            "name": FIND_TOOLS,
            "description": _("Find the right tool for a task. Give a few words such as 'overdue invoices' or "
                            "'stock to reorder'; returns the best matching tool names with a one-line "
                            "description each. Use it when you are unsure which tool fits."),
            "inputSchema": {"type": "object", "required": ["query"], "properties": {
                "query": {"type": "string", "description": _("What you want to do, in a few words.")},
                "limit": {"type": "integer", "description": _("How many tools to return (default 8, at most 25).")}}},
            "outputSchema": {"type": "object", "required": ["tools"], "properties": {
                "query": {"type": "string"}, "count": {"type": "integer"},
                "tools": {"type": "array", "items": {"type": "object"}}}},
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                            "openWorldHint": False},
        })
        return tools

    @api.model
    def _mcp_catalogue(self, key=None, params=None):
        tools = super()._mcp_catalogue(key, params)
        allowed = self._mcp_bundle_names(key)
        if allowed is not None:
            tools = TS.bundle_filter(tools, sorted(allowed))
        if self._mcp_ui_on(key, params):
            for tool in tools:
                kind = self._mcp_ui_kind(tool.get("name"))
                if kind:
                    tool.setdefault("_meta", {}).update(U.tool_meta(kind))
        return tools

    @api.model
    def tools_call(self, key, env, params):
        name = params.get("name")
        allowed = self._mcp_bundle_names(key)
        if allowed is not None and name not in allowed:
            # refused before policy and dispatch: an out-of-bundle call raises no approval and runs nothing
            raise McpForbidden("Tool '%s' is not in this connection's tool bundle" % name)
        result = super().tools_call(key, env, params)
        if self._mcp_ui_on(key, params) and self._mcp_ui_kind(name) and isinstance(result, dict) \
                and not result.get("isError") and result.get("resultType", "complete") == "complete" \
                and isinstance(result.get("structuredContent"), dict):
            try:
                self._mcp_ui_decorate(key, env, name, params.get("arguments") or {}, result)
            except Exception:  # noqa: BLE001 - a view is a bonus: the text answer must never fail because of it
                _logger.exception("MCP Apps view for %s failed", name)
        return result

    def _builtin_call(self, key, env, name, a):
        if name != FIND_TOOLS:
            return super()._builtin_call(key, env, name, a)
        query = (a.get("query") or "").strip()
        try:
            limit = max(1, min(int(a.get("limit") or 8), 25))
        except (TypeError, ValueError):
            limit = 8
        pool = [t for t in self._mcp_catalogue(key, {}) if t["name"] != FIND_TOOLS]
        models_by_name = {t.name: t.model_name for t in self.env["mn.mcp.tool"].sudo().search([])}
        models_by_name.update({"metric_%s" % m.name: m.model_name
                               for m in self.env["mn.mcp.metric"].sudo().search([])})
        docs = [{"name": t["name"], "description": t.get("description") or "",
                 "model": models_by_name.get(t["name"]) or "", "tags": BUILTIN_TAGS.get(t["name"], "")}
                for t in pool]
        by_name = {d["name"]: d for d in docs}
        ranked = TS.search(docs, query, limit=limit)
        return self._content({"query": query, "count": len(ranked), "tools": [
            {"name": r["name"], "description": _first_line(by_name[r["name"]]["description"]), "score": r["score"]}
            for r in ranked]})

    # ================================================================== MCP Apps
    @api.model
    def _mcp_ui_kind(self, name):
        if name in UI_TOOLS:
            return UI_TOOLS[name]
        if (name or "").startswith("metric_"):
            return UI_METRIC_KIND
        return None

    @api.model
    def _mcp_ui_on(self, key, params):
        """In-chat views for this call: the key's switch, then (``auto``) the client's MCP Apps capability.
        2026-07-28 clients send their capabilities in ``_meta`` on every request; older ones only at the handshake,
        which this stateless server does not keep, so for them the switch must say ``always``."""
        if not key:
            return False
        mode = key.sudo().ui_views or "auto"
        if mode == "off":
            return False
        if mode == "always":
            return True
        caps = ((params or {}).get("_meta") or {}).get(P.META_CLIENT_CAPS) or {}
        return U.client_supports(caps)

    @api.model
    def _mcp_ui_tool_meta(self, kind):
        return U.tool_meta(kind)

    @api.model
    def _mcp_ui_attach(self, result, kind, body_html, direction="ltr"):
        """Put a rendered (already escaped) fragment on a tool result. The text content is left untouched."""
        result.setdefault("_meta", {}).update(U.view_meta(body_html, kind, direction))
        return result

    @api.model
    def _mcp_ui_context(self, env):
        """(user env in the user's language, direction, Odoo base URL)."""
        lang = env.user.lang or "en_US"
        uenv = env(context=dict(env.context, lang=lang))
        rec = uenv["res.lang"]._lang_get(lang)
        direction = rec.direction if rec else "ltr"
        base = (self.env["ir.config_parameter"].sudo().get_str("web.base.url") or "").rstrip("/")
        return uenv, direction, base

    @api.model
    def _mcp_ui_decorate(self, key, env, name, arguments, result):
        uenv, direction, base = self._mcp_ui_context(env)
        built = self._mcp_ui_build(uenv, name, arguments, result["structuredContent"], direction, base)
        if built:
            self._mcp_ui_attach(result, built[0], built[1], direction)
        return result

    def _mcp_ui_labels(self, env, model, names):
        try:
            info = env[model].fields_get(list(names), attributes=["string"])
        except Exception:  # noqa: BLE001
            info = {}
        return [{"name": n, "label": (info.get(n) or {}).get("string") or n} for n in names]

    def _mcp_ui_build(self, env, name, a, data, direction, base):  # noqa: C901 - one branch per tool shape
        """(kind, escaped HTML fragment) for one result, or None."""
        open_label = env._("Open in Odoo")
        model = a.get("model")
        if name in ("odoo_search_read", "odoo_read"):
            if not model or model not in env:
                return None
            rows = data.get("records") or []
            cols = [c for c in (a.get("fields") or []) if isinstance(c, str)]
            if not cols and rows:
                cols = [c for c in rows[0] if c != "id"]
            cols = cols[:MAX_COLS]
            title = env[model]._description or model
            open_tpl = "%s/odoo/%s/{id}" % (base, model)
            if name == "odoo_read" and len(rows) == 1:
                row = rows[0]
                fields_ = [(c["label"], row.get(c["name"])) for c in self._mcp_ui_labels(env, model, cols)]
                heading = row.get("display_name") or row.get("name") or title
                return "record", U.record_card(fields_, title=heading, open_url=open_tpl.format(id=row.get("id")),
                                               direction=direction, body_only=True, open_label=open_label)
            return "list", U.list_view(self._mcp_ui_labels(env, model, cols), rows, title=title,
                                       open_url_template=open_tpl if rows and "id" in rows[0] else None,
                                       direction=direction, body_only=True)
        if name == "odoo_read_group":
            groupby = list(data.get("groupby") or [])
            aggregates = list(data.get("aggregates") or [])
            groups = data.get("groups") or []
            title = (env[model]._description if model and model in env else model) or ""
            n = len(groupby)
            if n == 2 and aggregates:
                cells = [(_lab(g[0]), _lab(g[1]), g[2]) for g in groups if len(g) > 2]
                return "pivot", U.pivot_view(groupby[0], groupby[1], cells, title=title, direction=direction,
                                             body_only=True)
            if n == 1 and aggregates:
                series = [{"name": agg, "points": [(_lab(g[0]), g[1 + i]) for g in groups if len(g) > 1 + i]}
                          for i, agg in enumerate(aggregates[:4])]
                return "graph", U.graph_view(series, title=title, direction=direction, body_only=True)
            cols = groupby + aggregates
            rows = [{c: _lab(v) for c, v in zip(cols, g)} for g in groups]
            return "list", U.list_view(cols, rows, title=title, direction=direction, body_only=True)
        if (name or "").startswith("metric_"):
            title = data.get("title") or data.get("metric") or name
            unit = data.get("unit") or ""
            breakdown = data.get("breakdown") or []
            groupby = data.get("groupby") or []
            if breakdown and len(groupby) == 1:
                series = [{"name": title, "points": [(_lab((b.get("group") or [None])[0]), b.get("value"))
                                                     for b in breakdown]}]
                return "graph", U.graph_view(series, title=title, direction=direction, body_only=True)
            if breakdown and len(groupby) == 2:
                cells = [(_lab(b["group"][0]), _lab(b["group"][1]), b.get("value"))
                         for b in breakdown if len(b.get("group") or []) == 2]
                return "pivot", U.pivot_view(groupby[0], groupby[1], cells, title=title, direction=direction,
                                             body_only=True)
            value = data.get("value")
            fields_ = [(env._("Value"), "%s %s" % (U.fmt_num(value), unit) if unit else value),
                       (env._("Period"), data.get("period")), (env._("Records"), data.get("record_count"))]
            return "record", U.record_card(fields_, title=title, direction=direction, body_only=True)
        return None

    # ================================================================== resources
    @api.model
    def resource_templates(self, params=None):
        result = super().resource_templates(params)
        if not (params or {}).get("cursor"):
            result.setdefault("resourceTemplates", []).append({
                "uriTemplate": SKILL_SCHEME + "{name}/" + SKILL_FILE, "name": "Skill",
                "description": "A business playbook (Skills extension).", "mimeType": SKILL_MIME})
        return result

    @api.model
    def resources_list(self, key, params=None):
        result = super().resources_list(key, params)
        if not result.get("nextCursor"):
            for skill in self._mcp_skills(key):
                result.setdefault("resources", []).append({
                    "uri": skill.uri, "name": skill.name, "title": skill.title,
                    "description": skill.description, "mimeType": SKILL_MIME})
        return result

    @api.model
    def resources_read(self, key, env, params):
        uri = (params.get("uri") or "").strip()
        if uri.startswith(U.URI_SCHEME):
            kind = U.kind_of(uri)
            if not kind:
                raise McpInvalidParams("Unknown view '%s'" % uri)
            _uenv, direction, _base = self._mcp_ui_context(env)
            return {"contents": [U.ui_resource(uri, U.shell(kind, direction))]}
        if uri.startswith(SKILL_SCHEME):
            skill = self._mcp_skill_for(key, uri)
            return {"contents": [{"uri": uri, "mimeType": SKILL_MIME, "text": skill._mcp_markdown(key)}]}
        if uri.startswith("odoo://metric/"):
            allowed = self._mcp_bundle_names(key)
            if allowed is not None and "metric_%s" % uri[len("odoo://metric/"):] not in allowed:
                raise McpForbidden("Metric '%s' is not in this connection's tool bundle" % uri)
        return super().resources_read(key, env, params)

    # ================================================================== server card
    @api.model
    def _mcp_server_card(self, base):
        """The public Server Card of ``<base>/mn_mcp`` (no credential, no primitives)."""
        from ..controllers.mcp import SERVER_VERSION
        return SC.server_card(base, T.MAIN_PATH, SERVER_VERSION, P.SUPPORTED_REVISIONS, P.SERVER_NAME,
                              CARD_DESCRIPTION, WEBSITE)

    # ================================================================== skills
    @api.model
    def _mcp_skills(self, key):
        lang = (key.user_id.lang if key else None) or "en_US"
        return self.env["mn.mcp.skill"].sudo().with_context(lang=lang).search([("active", "=", True)])

    @api.model
    def _mcp_skill_for(self, key, uri):
        lang = (key.user_id.lang if key else None) or "en_US"
        skill = self.env["mn.mcp.skill"].sudo().with_context(lang=lang)._mcp_resolve(uri)
        if not skill:
            raise McpInvalidParams("Unknown skill '%s'" % uri)
        return skill

    @api.model
    def _mcp_extra_method(self, key, env, method, params):
        if method == "skills/list":
            return _paginate({"skills": [s._mcp_entry(key) for s in self._mcp_skills(key)]}, "skills", params)
        if method == "skills/get":
            return {"skill": self._mcp_skill_for(key, (params.get("uri") or "").strip())._mcp_entry(key)}
        return super()._mcp_extra_method(key, env, method, params)

    @api.model
    def prompts_list(self, params=None):
        result = super().prompts_list(params)
        if not result.get("nextCursor"):
            for skill in self._mcp_skills(None):
                result.setdefault("prompts", []).append({
                    "name": SKILL_PROMPT_PREFIX + skill.name, "title": skill.title,
                    "description": skill.description, "arguments": []})
        return result

    @api.model
    def prompts_get(self, params):
        name = params.get("name") or ""
        if name.startswith(SKILL_PROMPT_PREFIX) and not self.env["mn.mcp.prompt"].sudo().search_count(
                [("name", "=", name), ("active", "=", True)]):
            skill = self._mcp_skill_for(None, SKILL_SCHEME + name[len(SKILL_PROMPT_PREFIX):] + "/" + SKILL_FILE)
            return {"description": skill.title,
                    "messages": [{"role": "user", "content": {"type": "text", "text": skill._mcp_markdown(None)}}]}
        return super().prompts_get(params)


def _first_line(text):
    text = (text or "").strip()
    first = text.splitlines()[0] if text else ""
    return first if len(first) <= 200 else first[:197] + "..."


def _lab(value):
    """A group key as a hashable label (pivot cells are dict keys)."""
    value = U.rel_label(value)
    if value is None or value is False:
        return "—"
    if isinstance(value, (list, tuple, dict)):
        return str(value)
    return value
