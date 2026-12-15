# -*- coding: utf-8 -*-
"""Lane L4 (agent UX) through the engine: bundles + odoo_find_tools, MCP Apps views, Skills, connect wizard.
Every fixture is created here (no demo records)."""
import hashlib

from odoo.exceptions import AccessError
from odoo.tests import tagged

from ..controllers import protocol as P
from ..engines import servercard as SC
from ..engines import uiapp as U
from ..models.mcp_engine import McpForbidden, McpInvalidParams
from .common import McpCase

XSS = '<script>alert("x")</script><img src=x onerror=alert(1)>'
APPS_CAPS = {"extensions": {U.EXTENSION_ID: {"mimeTypes": [U.MIME_TYPE]}}}


def _apps(params=None, revision="2026-07-28"):
    params = dict(params or {})
    params["_meta"] = {P.META_PROTOCOL: revision, P.META_CLIENT_CAPS: APPS_CAPS}
    return params


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestAgentuxBundles(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.engine = cls.env["mn.mcp.engine"]
        cls.key = cls.key_for(cls.users["user"])
        cls.uenv = cls.env(user=cls.users["user"].id, su=False)
        cls.partner_model = cls.env["ir.model"]._get_id("res.partner")
        cls.Bundle = cls.env["mn.mcp.bundle"].sudo()

    def _names(self, key, params=None):
        return [t["name"] for t in self.engine.tools_list(params or {}, key=key)["tools"]]

    def test_no_bundle_sees_everything(self):
        names = self._names(self.key)
        self.assertIn("odoo_unlink", names)
        self.assertIn("odoo_find_tools", names)
        self.assertEqual(names, sorted(names))
        self.assertEqual(names, self._names(None))

    def test_bundle_filters_tools_list(self):
        bundle = self.Bundle.create({"name": "T", "code": "t_reads", "tool_names": "odoo_search_read, odoo_read"})
        self.key.sudo().bundle_ids = bundle
        names = self._names(self.key)
        self.assertEqual(names, ["odoo_find_tools", "odoo_read", "odoo_search_read"])
        # list results keep the cache fields after decoration (2026-07-28)
        res = P.decorate_result(self.engine.tools_list({}, key=self.key), "2026-07-28", "tools/list", "x")
        self.assertEqual(res["ttlMs"], P.LIST_TTL_MS)
        bundle.active = False
        self.assertIn("odoo_unlink", self._names(self.key))

    def test_bundle_blocks_calls_outside(self):
        self.key.sudo().bundle_ids = self.Bundle.create({"name": "T", "code": "t_one", "tool_names": "odoo_search_read"})
        with self.assertRaises(McpForbidden):
            self.engine.tools_call(self.key, self.uenv, {"name": "odoo_search_count",
                                                         "arguments": {"model": "res.partner"}})
        res = self.engine.tools_call(self.key, self.uenv, {"name": "odoo_search_read", "arguments": {
            "model": "res.partner", "fields": ["name"], "limit": 1}})
        self.assertIn("records", res["structuredContent"])
        res = self.engine.tools_call(self.key, self.uenv, {"name": "odoo_find_tools", "arguments": {"query": "x"}})
        self.assertIn("tools", res["structuredContent"])
        metric = self.env["mn.mcp.metric"].create({"name": "t_hidden_metric", "description": "d", "aggregate": "count",
                                                   "model_id": self.partner_model})
        with self.assertRaises(McpForbidden):
            self.engine.resources_read(self.key, self.uenv, {"uri": "odoo://metric/%s" % metric.name})

    def test_union_of_bundles_and_models_soft_check(self):
        tool = self.env["mn.mcp.tool"].create({
            "name": "country_lookup_t", "description": "Find a country.", "kind": "query",
            "model_id": self.env["ir.model"]._get_id("res.country"), "domain": "[]"})
        a = self.Bundle.create({"name": "A", "code": "t_a", "tool_names": "odoo_read",
                                "model_names": "res.country, no.such.model"})
        b = self.Bundle.create({"name": "B", "code": "t_b", "tool_names": "odoo_glossary bogus_tool"})
        self.assertTrue(a.available)
        self.assertEqual(a.missing_models, "no.such.model")
        self.assertEqual(b.unknown_tools, "bogus_tool")
        self.assertFalse(self.Bundle.create({"name": "C", "code": "t_c", "model_names": "no.such.model"}).available)
        self.key.sudo().bundle_ids = a | b
        names = set(self._names(self.key))
        self.assertEqual(names, {"odoo_find_tools", "odoo_read", "odoo_glossary", tool.name})

    def test_oauth_client_bundle(self):
        client = self.env["mn.mcp.oauth.client"].create({"name": "T client", "client_id": "t-agentux-client",
                                                         "redirect_uris": "https://app.example.com/cb"})
        raw = self.env["mn.mcp.oauth.token"].issue(client, self.users["user"], "odoo:read", "")["access_token"]
        key = self.env["mn.mcp.oauth.token"].authenticate(raw)
        self.assertTrue(key)
        self.assertIn("odoo_unlink", self._names(key))
        client.bundle_ids = self.Bundle.create({"name": "O", "code": "t_oauth", "tool_names": "odoo_search"})
        self.assertEqual(self._names(key), ["odoo_find_tools", "odoo_search"])

    def test_only_a_manager_changes_key_bundles(self):
        bundle = self.Bundle.create({"name": "T", "code": "t_acl"})
        with self.assertRaises(AccessError):
            self.key.with_user(self.users["user"]).write({"bundle_ids": [(6, 0, bundle.ids)]})
        self.key.with_user(self.users["manager"]).write({"bundle_ids": [(6, 0, bundle.ids)]})
        self.assertEqual(self.key.bundle_ids, bundle)

    def test_seed_bundles(self):
        for code in ("finance", "sales", "inventory", "hr", "admin"):
            bundle = self.env.ref("mn_mcp_server.mcp_bundle_%s" % code)
            self.assertEqual(bundle.code, code)
            self.assertFalse(bundle.unknown_tools, code)
            self.assertGreater(bundle.tool_count, 5, code)
        finance = self.env.ref("mn_mcp_server.mcp_bundle_finance")
        self.assertEqual(finance.available, "account.move" in self.env)

    def test_find_tools_ranks_invoice_tools(self):
        Tool = self.env["mn.mcp.tool"]
        Tool.create({"name": "overdue_invoices_by_customer", "kind": "group", "groupby": "name",
                     "description": "Customers with overdue invoices: amount past due per customer.",
                     "model_id": self.partner_model, "domain": "[]"})
        Tool.create({"name": "partner_birthdays", "kind": "query",
                     "description": "Contacts whose birthday is this week.",
                     "model_id": self.partner_model, "domain": "[]"})
        res = self.engine.tools_call(self.key, self.uenv, {"name": "odoo_find_tools",
                                                           "arguments": {"query": "overdue invoices"}})
        tools = res["structuredContent"]["tools"]
        self.assertEqual(tools[0]["name"], "overdue_invoices_by_customer")
        self.assertNotIn("partner_birthdays", [t["name"] for t in tools])
        self.assertNotIn("odoo_find_tools", [t["name"] for t in tools])
        self.assertTrue(all("\n" not in t["description"] for t in tools))
        again = self.engine.tools_call(self.key, self.uenv, {"name": "odoo_find_tools",
                                                             "arguments": {"query": "overdue invoices"}})
        self.assertEqual(again["structuredContent"], res["structuredContent"])
        # inside a bundle, only the bundle's tools are searched
        self.key.sudo().bundle_ids = self.Bundle.create({"name": "T", "code": "t_find",
                                                         "tool_names": "odoo_search_read"})
        res = self.engine.tools_call(self.key, self.uenv, {"name": "odoo_find_tools",
                                                           "arguments": {"query": "overdue invoices records"}})
        self.assertEqual({t["name"] for t in res["structuredContent"]["tools"]} - {"odoo_search_read"}, set())

    def test_find_tools_builtin_words(self):
        res = self.engine.tools_call(self.key, self.uenv, {"name": "odoo_find_tools",
                                                           "arguments": {"query": "delete records", "limit": 3}})
        self.assertEqual(res["structuredContent"]["tools"][0]["name"], "odoo_unlink")
        self.assertLessEqual(res["structuredContent"]["count"], 3)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestAgentuxApps(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.engine = cls.env["mn.mcp.engine"]
        cls.key = cls.key_for(cls.users["user"])
        cls.uenv = cls.env(user=cls.users["user"].id, su=False)
        cls.partner = cls.env["res.partner"].create({"name": XSS, "city": "Jeddah & <Co>"})

    def _call(self, name, arguments, params=None):
        params = dict(params or {})
        params.update({"name": name, "arguments": arguments})
        return self.engine.tools_call(self.key, self.uenv, params)

    def test_off_without_capability(self):
        tools = {t["name"]: t for t in self.engine.tools_list({}, key=self.key)["tools"]}
        self.assertNotIn("_meta", tools["odoo_search_read"])
        res = self._call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", self.partner.id]]})
        self.assertNotIn(U.VIEW_META, res.get("_meta") or {})
        # an older revision with the capability but no switch: nothing either (stateless, no handshake memory)
        res = self._call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", self.partner.id]]},
                         {"_meta": {P.META_CLIENT_CAPS: {}}})
        self.assertNotIn(U.VIEW_META, res.get("_meta") or {})

    def test_tool_definitions_carry_resource_uri(self):
        tools = {t["name"]: t for t in self.engine.tools_list(_apps(), key=self.key)["tools"]}
        self.assertEqual(tools["odoo_search_read"]["_meta"]["ui"]["resourceUri"], "ui://mn_mcp/list")
        self.assertEqual(tools["odoo_read"]["_meta"]["ui"]["resourceUri"], "ui://mn_mcp/record")
        self.assertEqual(tools["odoo_read_group"]["_meta"]["ui"]["resourceUri"], "ui://mn_mcp/pivot")
        self.assertNotIn("_meta", tools["odoo_unlink"])

    def test_search_read_view_escapes_and_links(self):
        res = self._call("odoo_search_read", {"model": "res.partner", "fields": ["name", "city"],
                                              "domain": [["id", "=", self.partner.id]]}, _apps())
        view = res["_meta"][U.VIEW_META]
        self.assertEqual(view["kind"], "list")
        html = view["html"]
        self.assertNotIn("<script", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Jeddah &amp; &lt;Co&gt;", html)
        self.assertIn("/odoo/res.partner/%d" % self.partner.id, html)
        # text fallback and structured content are untouched
        self.assertEqual(res["content"][0]["type"], "text")
        self.assertIn("records", res["structuredContent"])
        self.assertEqual(len(res["content"]), 1)

    def test_read_single_record_card(self):
        res = self._call("odoo_read", {"model": "res.partner", "ids": [self.partner.id], "fields": ["name", "city"]},
                         _apps())
        view = res["_meta"][U.VIEW_META]
        self.assertEqual(view["kind"], "record")
        self.assertIn('data-open="', view["html"])
        self.assertIn("/odoo/res.partner/%d" % self.partner.id, view["html"])
        self.assertNotIn("<script", view["html"])

    def test_read_group_graph_and_pivot(self):
        res = self._call("odoo_read_group", {"model": "res.partner", "groupby": ["is_company"],
                                             "fields": ["__count"]}, _apps())
        self.assertEqual(res["_meta"][U.VIEW_META]["kind"], "graph")
        self.assertIn("<svg", res["_meta"][U.VIEW_META]["html"])
        res = self._call("odoo_read_group", {"model": "res.partner", "groupby": ["is_company", "active"],
                                             "fields": ["__count"]}, _apps())
        self.assertEqual(res["_meta"][U.VIEW_META]["kind"], "pivot")

    def test_metric_view(self):
        metric = self.env["mn.mcp.metric"].create({
            "name": "t_partners_by_company", "description": "Contacts by type.", "aggregate": "count",
            "model_id": self.env["ir.model"]._get_id("res.partner"), "groupby": "is_company"})
        tools = {t["name"]: t for t in self.engine.tools_list(_apps(), key=self.key)["tools"]}
        self.assertEqual(tools["metric_%s" % metric.name]["_meta"]["ui"]["resourceUri"], "ui://mn_mcp/graph")
        res = self._call("metric_%s" % metric.name, {}, _apps())
        self.assertEqual(res["_meta"][U.VIEW_META]["kind"], "graph")
        metric.groupby = False
        res = self._call("metric_%s" % metric.name, {}, _apps())
        self.assertEqual(res["_meta"][U.VIEW_META]["kind"], "record")

    def test_key_switch(self):
        self.key.sudo().ui_views = "always"
        res = self._call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", self.partner.id]]})
        self.assertIn(U.VIEW_META, res["_meta"])
        self.key.sudo().ui_views = "off"
        res = self._call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", self.partner.id]]},
                         _apps())
        self.assertNotIn(U.VIEW_META, res.get("_meta") or {})
        self.assertNotIn("_meta", {t["name"]: t for t in self.engine.tools_list(
            _apps(), key=self.key)["tools"]}["odoo_search_read"])

    def test_rtl_for_arabic_user(self):
        self.env["res.lang"]._activate_lang("ar_001")
        self.users["user"].lang = "ar_001"
        res = self._call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", self.partner.id]]},
                         _apps())
        self.assertEqual(res["_meta"][U.VIEW_META]["dir"], "rtl")

    def test_resources_read_serves_the_shell(self):
        res = self.engine.resources_read(self.key, self.uenv, {"uri": "ui://mn_mcp/list"})
        content = res["contents"][0]
        self.assertEqual(content["uri"], "ui://mn_mcp/list")
        self.assertEqual(content["mimeType"], "text/html;profile=mcp-app")
        self.assertIn("ui/notifications/tool-result", content["text"])
        self.assertIn("csp", content["_meta"]["ui"])
        with self.assertRaises(McpInvalidParams):
            self.engine.resources_read(self.key, self.uenv, {"uri": "ui://mn_mcp/evil"})
        # odoo:// still served by the foundation
        self.assertTrue(self.engine.resources_read(self.key, self.uenv, {"uri": "odoo://glossary"})["contents"])

    def test_approval_card_helper(self):
        result = {"content": [{"type": "text", "text": "x"}]}
        body = U.approval_card({"id": 7, "digest": "d", "title": XSS, "records": [{"id": 1, "name": XSS}]},
                               body_only=True)
        self.engine._mcp_ui_attach(result, "approval", body)
        self.assertEqual(result["_meta"][U.VIEW_META]["kind"], "approval")
        self.assertNotIn("<script", result["_meta"][U.VIEW_META]["html"])
        self.assertEqual(self.engine._mcp_ui_tool_meta("approval")["ui"]["resourceUri"], "ui://mn_mcp/approval")


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestAgentuxSkills(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.engine = cls.env["mn.mcp.engine"]
        cls.key = cls.key_for(cls.users["user"])
        cls.uenv = cls.env(user=cls.users["user"].id, su=False)
        Gl = cls.env["mn.mcp.glossary"]
        cls.term_ok = Gl.create({"term": "Key customer", "definition": "A customer: with \"quotes\".",
                                 "model_id": cls.env["ir.model"]._get_id("res.partner")})
        cls.term_hidden = Gl.create({"term": "Hidden term", "definition": "On users.",
                                     "model_id": cls.env["ir.model"]._get_id("res.users")})
        cls.skill = cls.env["mn.mcp.skill"].create({
            "name": "t-follow-up", "title": "T follow-up", "description": 'Chase "late" payers: politely.',
            "body": "1. Do this.\n2. Then that.", "tool_names": "odoo_search_read, odoo_glossary",
            "glossary_ids": [(6, 0, (cls.term_ok | cls.term_hidden).ids)]})

    def test_capability_declared(self):
        caps = P.discover("x")["capabilities"]
        self.assertIn("io.modelcontextprotocol/skills", caps["extensions"])
        self.assertIn("resources", caps)

    def test_listed_with_manifest(self):
        res = self.engine._mcp_extra_method(self.key, self.uenv, "skills/list", {})
        entry = {e["uri"]: e for e in res["skills"]}["skill://t-follow-up/SKILL.md"]
        self.assertEqual(entry["frontmatter"], {"name": "t-follow-up", "description": 'Chase "late" payers: politely.'})
        text = self.engine.resources_read(self.key, self.uenv, {"uri": entry["uri"]})["contents"][0]
        self.assertEqual(text["mimeType"], "text/markdown")
        raw = text["text"].encode("utf-8")
        self.assertEqual(entry["resources"], [{"uri": entry["uri"], "size": len(raw),
                                               "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}])
        md = text["text"]
        self.assertTrue(md.startswith('---\nname: t-follow-up\ndescription: "Chase \\"late\\" payers: politely."\n---\n'))
        self.assertIn("Key customer", md)
        self.assertNotIn("Hidden term", md)  # its model is out of the key's scope
        self.assertIn("`odoo_search_read`", md)
        seeded = {e["frontmatter"]["name"] for e in res["skills"]}
        self.assertTrue({"month-end-close", "overdue-invoice-follow-up", "stock-reorder-review"} <= seeded)

    def test_get_and_unknown(self):
        got = self.engine._mcp_extra_method(self.key, self.uenv, "skills/get", {"uri": "skill://t-follow-up/SKILL.md"})
        self.assertEqual(got["skill"]["frontmatter"]["name"], "t-follow-up")
        for uri in ("skill://nope/SKILL.md", "skill://t-follow-up/other.md", "skill://../SKILL.md", ""):
            with self.assertRaises(McpInvalidParams) as cm:
                self.engine._mcp_extra_method(self.key, self.uenv, "skills/get", {"uri": uri})
            self.assertEqual(cm.exception.code, -32602)
        self.skill.active = False
        with self.assertRaises(McpInvalidParams):
            self.engine.resources_read(self.key, self.uenv, {"uri": "skill://t-follow-up/SKILL.md"})
        self.assertIsNone(self.engine._mcp_extra_method(self.key, self.uenv, "nothing/here", {}))

    def test_prompts_and_resources_fallback(self):
        names = [p["name"] for p in self.engine.prompts_list({})["prompts"]]
        self.assertIn("skill_t-follow-up", names)
        got = self.engine.prompts_get({"name": "skill_t-follow-up"})
        self.assertIn("name: t-follow-up", got["messages"][0]["content"]["text"])
        self.assertNotIn("Key customer", got["messages"][0]["content"]["text"])  # no key: model-bound terms out
        uris = [r["uri"] for r in self.engine.resources_list(self.key, {})["resources"]]
        self.assertIn("skill://t-follow-up/SKILL.md", uris)

    def test_language(self):
        self.env["res.lang"]._activate_lang("fr_FR")
        self.skill.with_context(lang="fr_FR").title = "Relance T"
        self.users["user"].lang = "fr_FR"
        md = self.engine.resources_read(self.key, self.uenv, {"uri": "skill://t-follow-up/SKILL.md"})["contents"][0]
        self.assertIn("# Relance T", md["text"])
        entry = self.engine._mcp_extra_method(self.key, self.uenv, "skills/get",
                                              {"uri": "skill://t-follow-up/SKILL.md"})["skill"]
        self.assertEqual(entry["resources"][0]["size"], len(md["text"].encode("utf-8")))

    def test_name_rule(self):
        from odoo.exceptions import ValidationError
        for bad in ("Bad Name", "a--b", "-a", "x" * 65):
            with self.assertRaises(ValidationError), self.env.cr.savepoint():
                self.env["mn.mcp.skill"].create({"name": bad, "title": "t", "description": "d", "body": "b"})


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestAgentuxConnect(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key = cls.key_for(cls.users["user"])

    def _wizard(self, **vals):
        data = {"auth_mode": "key", "key_id": self.key.id}
        data.update(vals)
        return self.env["mn.mcp.connect.wizard"].with_user(self.users["user"]).create(data)

    def test_config_per_client(self):
        for client, _label in self.env["mn.mcp.connect.wizard"]._fields["client"].selection:
            wiz = self._wizard(client=client)
            self.assertTrue(wiz.endpoint.endswith("/mn_mcp"), client)
            self.assertIn(wiz.endpoint, wiz.config, client)
            self.assertIn(self.key.token, wiz.config, client)
            self.assertIn("<ol", str(wiz.steps), client)
            oauth = self._wizard(client=client, auth_mode="oauth", key_id=False)
            self.assertNotIn(self.key.token, oauth.config, client)
            self.assertNotIn(SC.PLACEHOLDER, oauth.config, client)
        self.assertTrue(self._wizard(client="cursor").card_url.endswith("/mn_mcp/server-card"))

    def test_hidden_token_placeholder(self):
        self.key.sudo().token = False
        wiz = self._wizard(client="vscode")
        self.assertIn(SC.PLACEHOLDER, wiz.config)

    def test_send_test_call(self):
        wiz = self._wizard(client="claude_web")
        wiz.action_test()
        self.assertTrue(wiz.test_ok, wiz.test_result)
        self.assertIn(self.users["user"].name, wiz.test_result)
        self.key.sudo().bundle_ids = self.env["mn.mcp.bundle"].sudo().create({
            "name": "T", "code": "t_wiz", "tool_names": "odoo_search"})
        wiz.action_test()
        self.assertTrue(wiz.test_ok, wiz.test_result)
        self.assertIn("2", wiz.test_result)
        oauth = self._wizard(auth_mode="oauth", key_id=False)
        oauth.action_test()
        self.assertTrue(oauth.test_ok, oauth.test_result)
