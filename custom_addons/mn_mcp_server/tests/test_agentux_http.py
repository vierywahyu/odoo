# -*- coding: utf-8 -*-
"""Lane L4 over HTTP: Server Card + AI Catalog (and the D4 alias rule), skills/* and ui:// on the wire."""
import json
from unittest.mock import patch

from odoo.tests import HttpCase, tagged

from ..controllers import protocol as P
from ..controllers.agentux_server_card import ALIAS_CARD_URLS
from ..engines import servercard as SC
from ..engines import uiapp as U


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestAgentuxHttp(HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key = cls.env["mn.mcp.api_key"].create({
            "name": "agentux-http", "user_id": cls.env.ref("base.user_admin").id,
            "allowed_models": "res.partner", "perm_read": True})
        cls.token = cls.key.token

    def _rpc(self, method, params=None, revision="2026-07-28"):
        params = dict(params or {})
        params.setdefault("_meta", {})[P.META_PROTOCOL] = revision
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        res = self.url_open("/mn_mcp", data=json.dumps(body), headers={
            "Content-Type": "application/json", "Authorization": "Bearer %s" % self.token})
        return res.json()

    # ------------------------------------------------------------------ server card
    def test_server_card(self):
        res = self.url_open("/mn_mcp/server-card")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.headers["Content-Type"].startswith(SC.CARD_MEDIA_TYPE))
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "*")
        card = res.json()
        self.assertEqual(SC.validate_card(card), [])
        self.assertTrue(card["remotes"][0]["url"].endswith("/mn_mcp"))
        self.assertEqual(card["remotes"][0]["supportedProtocolVersions"], list(P.SUPPORTED_REVISIONS))
        self.assertNotIn(self.token, res.text)
        self.assertNotIn("tools", card)
        for path in ("/.well-known/mcp/server-card/mn_mcp", "/mcp/server-card", "/.well-known/mcp/server-card"):
            other = self.url_open(path)
            self.assertEqual(other.status_code, 200, path)
            self.assertEqual(other.json(), card, path)

    def test_ai_catalog(self):
        res = self.url_open("/.well-known/ai-catalog.json")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.headers["Content-Type"].startswith(SC.CATALOG_MEDIA_TYPE))
        entry = res.json()["entries"][0]
        self.assertEqual(entry["type"], SC.CARD_MEDIA_TYPE)
        self.assertTrue(entry["url"].endswith("/mn_mcp/server-card"))

    def test_root_forms_404_when_native_present(self):
        """Second layer: the handler answers 404 on a root form while a native MCP module is configured."""
        self.env["ir.config_parameter"].sudo().set_str("mn_mcp.native_modules", "base")
        for path in sorted(ALIAS_CARD_URLS):
            self.assertEqual(self.url_open(path).status_code, 404, path)
        self.assertEqual(self.url_open("/mn_mcp/server-card").status_code, 200)
        self.assertEqual(self.url_open("/.well-known/mcp/server-card/mn_mcp").status_code, 200)

    def test_root_forms_leave_the_routing_map_when_native_present(self):
        IrHttp = type(self.env["ir.http"])
        try:
            with patch.object(IrHttp, "_mcp_native_present", lambda self, pairs=None: True):
                self.env.transaction.invalidate_ormcache("routing")
                urls = {r.rule for r in self.env["ir.http"].routing_map().iter_rules()}
                for alias in ALIAS_CARD_URLS:
                    self.assertNotIn(alias, urls, alias)
                self.assertIn("/mn_mcp/server-card", urls)
                self.assertIn("/.well-known/mcp/server-card/mn_mcp", urls)
        finally:
            self.env.transaction.invalidate_ormcache("routing")
        urls = {r.rule for r in self.env["ir.http"].routing_map().iter_rules()}
        self.assertIn("/.well-known/ai-catalog.json", urls)

    def test_disabled_endpoint_hides_the_card(self):
        self.env["ir.config_parameter"].sudo().set_bool("mn_mcp.enabled", False)
        self.assertEqual(self.url_open("/mn_mcp/server-card").status_code, 404)

    # ------------------------------------------------------------------ wire
    def test_discover_declares_skills(self):
        res = self._rpc("server/discover")
        self.assertIn("io.modelcontextprotocol/skills", res["result"]["capabilities"]["extensions"])

    def test_skills_on_the_wire(self):
        res = self._rpc("skills/list")["result"]
        self.assertEqual(res["resultType"], "complete")
        self.assertIn("ttlMs", res)
        self.assertIn("cacheScope", res)
        uris = [s["uri"] for s in res["skills"]]
        self.assertIn("skill://month-end-close/SKILL.md", uris)
        read = self._rpc("resources/read", {"uri": "skill://month-end-close/SKILL.md"})["result"]
        self.assertTrue(read["contents"][0]["text"].startswith("---\nname: month-end-close\n"))
        err = self._rpc("skills/get", {"uri": "skill://nope/SKILL.md"})["error"]
        self.assertEqual(err["code"], -32602)
        self.assertEqual(self._rpc("nothing/here")["error"]["code"], -32601)

    def test_apps_on_the_wire(self):
        caps = {"extensions": {U.EXTENSION_ID: {"mimeTypes": [U.MIME_TYPE]}}}
        tools = self._rpc("tools/list", {"_meta": {P.META_CLIENT_CAPS: caps}})["result"]["tools"]
        by_name = {t["name"]: t for t in tools}
        self.assertEqual(by_name["odoo_search_read"]["_meta"]["ui"]["resourceUri"], "ui://mn_mcp/list")
        shell = self._rpc("resources/read", {"uri": "ui://mn_mcp/list"})["result"]["contents"][0]
        self.assertEqual(shell["mimeType"], U.MIME_TYPE)
        partner = self.env["res.partner"].create({"name": "<b>bold</b> & co"})
        res = self._rpc("tools/call", {"name": "odoo_search_read", "_meta": {P.META_CLIENT_CAPS: caps},
                                       "arguments": {"model": "res.partner", "fields": ["name"],
                                                     "domain": [["id", "=", partner.id]]}})["result"]
        self.assertIn("&lt;b&gt;bold&lt;/b&gt; &amp; co", res["_meta"][U.VIEW_META]["html"])
        self.assertEqual(res["content"][0]["type"], "text")
        self.assertIn(P.META_SERVER_INFO, res["_meta"])
        # without the capability: the 19.0 shape
        res = self._rpc("tools/call", {"name": "odoo_search_read", "arguments": {
            "model": "res.partner", "fields": ["name"], "domain": [["id", "=", partner.id]]}})["result"]
        self.assertNotIn(U.VIEW_META, res.get("_meta") or {})
