# -*- coding: utf-8 -*-
"""Connect wizard (plan wedge 10): pick a key or OAuth, pick the AI client, get the exact steps, a copyable config
and a test call.

The test call runs in-process through the same engine the wire uses, as the key's user (never an HTTP request to
ourselves): ``tools/list`` for that key (bundles applied) and ``odoo_user_context``.
"""
from markupsafe import Markup, escape

from odoo import _, api, fields, models
from odoo.exceptions import UserError

from ..engines import core_tools as T
from ..engines import servercard as SC

CLIENT_LABELS = [
    ("claude_desktop", "Claude Desktop"),
    ("claude_web", "Claude (web and mobile)"),
    ("chatgpt", "ChatGPT"),
    ("copilot", "Microsoft Copilot Studio"),
    ("vscode", "VS Code (GitHub Copilot)"),
    ("gemini_cli", "Gemini CLI"),
    ("cursor", "Cursor"),
    ("generic", "Other client / curl"),
]


class McpConnectWizard(models.TransientModel):
    _name = "mn.mcp.connect.wizard"
    _description = "MCP connect wizard"

    auth_mode = fields.Selection([("key", "API key"), ("oauth", "Sign in with OAuth")], default="key",
                                 required=True, string="Authentication")
    key_id = fields.Many2one("mn.mcp.api_key", string="API key",
                             domain="[('state', '=', 'active')]")
    client = fields.Selection(CLIENT_LABELS, default="claude_desktop", required=True, string="AI client")
    endpoint = fields.Char(compute="_compute_guide", string="MCP URL")
    card_url = fields.Char(compute="_compute_guide", string="Server Card")
    steps = fields.Html(compute="_compute_guide", sanitize=True)
    config = fields.Text(compute="_compute_guide", string="Configuration")
    config_kind = fields.Char(compute="_compute_guide")
    test_result = fields.Text(readonly=True)
    test_ok = fields.Boolean(readonly=True)

    @api.model
    def _mcp_base(self):
        public = (self.env["ir.config_parameter"].sudo().get_str("mn_mcp.public_url") or "").strip().rstrip("/")
        if public:
            return public[:-len(T.MAIN_PATH)] if public.endswith(T.MAIN_PATH) else public
        try:
            from odoo.http import request
            if request and request.httprequest:
                return (request.httprequest.host_url or "").rstrip("/")
        except Exception:  # noqa: BLE001 - no request (tests, cron)
            pass
        return (self.env["ir.config_parameter"].sudo().get_str("web.base.url") or "").rstrip("/")

    @api.depends("auth_mode", "key_id", "client")
    def _compute_guide(self):
        base = self._mcp_base()
        url = base + T.MAIN_PATH
        for wiz in self:
            oauth = wiz.auth_mode == "oauth"
            token = None if oauth else (wiz.key_id.token if wiz.key_id and "token" in wiz.key_id._fields
                                        and wiz.key_id._has_field_access(wiz.key_id._fields["token"], "read")
                                        else None)
            config, kind = SC.client_config(wiz.client, url, token=token, oauth=oauth)
            wiz.endpoint = url
            wiz.card_url = url + "/server-card"
            wiz.config = config
            wiz.config_kind = kind
            wiz.steps = wiz._mcp_steps(url, oauth, bool(token))

    def _mcp_steps(self, url, oauth, has_token):
        """Numbered steps for the chosen client, as safe HTML."""
        self.ensure_one()
        c = self.client
        where = {
            "claude_desktop": _("Claude Desktop: Settings > Developer > Edit Config opens claude_desktop_config.json. "
                                "Paste the configuration below, save, then quit and reopen Claude. Node.js must be "
                                "installed (the config runs mcp-remote)."),
            "claude_web": _("Claude: Settings > Connectors > Add custom connector. Paste the URL below as the "
                            "server URL and add it. Odoo must be reachable over HTTPS."),
            "chatgpt": _("ChatGPT: Settings > Apps & Connectors > Advanced settings, turn on Developer mode, then "
                         "Create a connector and paste the URL below as the MCP server URL."),
            "copilot": _("Copilot Studio: open your agent > Tools > Add a tool > New tool > Model Context Protocol. "
                         "Paste the URL below as the server URL."),
            "vscode": _("VS Code: create .vscode/mcp.json in your workspace (or run 'MCP: Add Server'), paste the "
                        "configuration below, then start the server from the file or the MCP view."),
            "gemini_cli": _("Gemini CLI: add the configuration below to ~/.gemini/settings.json (or the project's "
                            ".gemini/settings.json), then run /mcp in Gemini CLI to check it."),
            "cursor": _("Cursor: Settings > MCP > Add new MCP server opens ~/.cursor/mcp.json. Paste the "
                        "configuration below and save."),
            "generic": _("Any MCP client that speaks Streamable HTTP: use the URL below with an Authorization: "
                         "Bearer header. The curl command lists the tools."),
        }[c]
        items = [where]
        if oauth:
            items.append(_("Leave the key empty: the client opens an Odoo sign-in page and asks you to approve it "
                           "(OAuth 2.1). Only clients that support OAuth sign-in can use this mode."))
        elif not has_token:
            items.append(_("The key is hidden after it was shown once: replace %s with your saved key, or issue a "
                           "new key.", SC.PLACEHOLDER))
        else:
            items.append(_("The configuration contains your key. Treat it like a password."))
        items.append(_("Ask the assistant: \"Which Odoo tools do you have?\" It should list the tools of this key."))
        body = Markup("").join(Markup("<li>%s</li>") % escape(i) for i in items)
        return Markup('<ol class="o_mcp_steps">%s</ol><p class="text-muted">%s <code>%s</code></p>') % (
            body, _("MCP endpoint:"), url)

    def action_test(self):
        """Run tools/list + odoo_user_context for the key, in-process, as the key's user."""
        self.ensure_one()
        engine = self.env["mn.mcp.engine"]
        if self.auth_mode == "oauth":
            card = engine._mcp_server_card(self._mcp_base())
            problems = SC.validate_card(card)
            ok = not problems
            text = _("OAuth sign-in happens in the client. Server Card %(state)s: %(name)s, %(n)s protocol "
                     "revisions, endpoint %(url)s.", state=_("valid") if ok else _("invalid (%s)", ", ".join(problems)),
                     name=card["name"], n=len(card["remotes"][0]["supportedProtocolVersions"]),
                     url=card["remotes"][0]["url"])
        else:
            key = self.key_id
            if not key:
                raise UserError(_("Pick the API key to test."))
            if key.state != "active":
                raise UserError(_("This key is revoked."))
            tools = engine.tools_list({}, key=key).get("tools") or []
            user_env = self.env(user=key.user_id.id, su=False)
            allowed = engine._mcp_bundle_names(key)
            if allowed is not None and "odoo_user_context" not in allowed:
                ok = bool(tools)
                text = _("Test call passed: %(n)s tools visible to this key (its bundles leave out "
                         "odoo_user_context).", n=len(tools))
                self.write({"test_ok": ok, "test_result": text})
                return self._mcp_reopen()
            try:
                res = engine.tools_call(key, user_env, {"name": "odoo_user_context", "arguments": {}})
                who = (res.get("structuredContent") or {}).get("name") or key.user_id.name
                ok = True
                text = _("Test call passed: %(n)s tools visible to this key, running as %(who)s.", n=len(tools),
                         who=who)
            except Exception as exc:  # noqa: BLE001 - shown to the person testing, not raised
                ok = False
                text = _("Test call failed: %s", exc)
        self.write({"test_ok": ok, "test_result": text})
        return self._mcp_reopen()

    def _mcp_reopen(self):
        return {"type": "ir.actions.act_window", "res_model": self._name, "res_id": self.id, "view_mode": "form",
                "target": "new", "name": _("Connect an AI client")}
