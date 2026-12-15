"""Lane L4 pure engines (no Odoo import): tool search (BM25-lite + bundles), MCP Apps payloads, Server Card.
Ported from build/mcp20_engines/tests, plus the lane's own additions (shells, fragments, capability, card)."""
import re
from html.parser import HTMLParser

from odoo.tests import BaseCase, tagged

from ..engines import servercard as SC
from ..engines import toolsearch as TS
from ..engines import uiapp as U

TOOLS = [
    {"name": "odoo_search_read", "description": "Search records of any model and read fields", "tags": ["core"]},
    {"name": "invoice_create", "title": "Create invoice", "description": "Create a customer invoice",
     "model": "account.move", "tags": ["finance"]},
    {"name": "partner_lookup", "title": "Find contact", "description": "Look up a contact by name or VAT",
     "model": "res.partner", "tags": "sales, crm"},
    {"name": "stock_levels", "description": "On hand quantity per product and warehouse",
     "model": "stock.quant", "tags": ["inventory"]},
    {"name": "employeeList", "description": "List employees", "model": "hr.employee", "tags": ["hr"]},
    {"name": "odoo_unlink", "description": "Delete records", "tags": ["core"]},
]


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestToolsearchTokenize(BaseCase):
    def test_snake_camel(self):
        self.assertEqual(TS.tokenize("odoo_search_read"), ["odoo", "search", "read"])
        self.assertEqual(TS.tokenize("employeeList"), ["employee", "list"])
        self.assertEqual(TS.tokenize("HTTPServerName"), ["http", "server", "name"])

    def test_stemming(self):
        self.assertEqual(TS.tokenize("invoices"), ["invoice"])
        self.assertEqual(TS.tokenize("companies"), ["company"])
        self.assertEqual(TS.tokenize("boxes"), ["box"])
        self.assertEqual(TS.tokenize("address"), ["address"])

    def test_arabic_normalisation(self):
        self.assertEqual(TS.normalize_arabic("فَاتُورَة"), "فاتوره")
        self.assertEqual(TS.normalize_arabic("أإآ"), "ااا")
        self.assertEqual(TS.tokenize("الفاتورة"), TS.tokenize("الفاتوره"))

    def test_dotted_model(self):
        self.assertEqual(TS.tokenize("account.move"), ["account", "move"])


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestToolsearchSearch(BaseCase):
    def test_synonym_invoice(self):
        res = TS.search(TOOLS, "invoices")
        self.assertEqual(res[0]["name"], "invoice_create")

    def test_customer_maps_partner(self):
        res = TS.search(TOOLS, "customer")
        names = [r["name"] for r in res]
        self.assertIn("partner_lookup", names)
        self.assertIn("invoice_create", names)

    def test_arabic_query(self):
        res = TS.search(TOOLS, "فاتورة")
        self.assertEqual(res[0]["name"], "invoice_create")
        res2 = TS.search(TOOLS, "فَاتُورَة")
        self.assertEqual(res, res2)

    def test_custom_synonyms(self):
        res = TS.search(TOOLS, "warehouse stuff", synonyms={"stuff": "product"})
        self.assertEqual(res[0]["name"], "stock_levels")

    def test_deterministic_ties(self):
        tools = [{"name": "beta_tool", "description": "same"}, {"name": "alpha_tool", "description": "same"}]
        res = TS.search(tools, "same")
        self.assertEqual([r["name"] for r in res], ["alpha_tool", "beta_tool"])
        self.assertEqual(res[0]["score"], res[1]["score"])
        self.assertEqual(res, TS.search(list(reversed(tools)), "same"))

    def test_limit_and_empty(self):
        self.assertLessEqual(len(TS.search(TOOLS, "records", limit=1)), 1)
        self.assertEqual(TS.search(TOOLS, ""), [])
        self.assertEqual(TS.search(TOOLS, "the of"), [])
        self.assertEqual(TS.search([], "invoice"), [])
        self.assertEqual(TS.search(TOOLS, "zzzqqq"), [])

    def test_bundle(self):
        res = TS.search(TOOLS, "invoice", bundle={"tags": ["inventory"]})
        self.assertNotIn("invoice_create", [r["name"] for r in res])
        res = TS.search(TOOLS, "delete", bundle=["odoo_unlink"])
        self.assertEqual([r["name"] for r in res], ["odoo_unlink"])

    def test_score_shape(self):
        for r in TS.search(TOOLS, "find contact"):
            self.assertEqual(set(r), {"name", "score"})
            self.assertGreater(r["score"], 0)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestToolsearchBundleFilter(BaseCase):
    def test_none_keeps_all(self):
        self.assertEqual(TS.bundle_filter(TOOLS, None), TOOLS)

    def test_models_tags_exclude(self):
        got = TS.bundle_filter(TOOLS, {"models": ["account.move"], "tags": ["crm"]})
        self.assertEqual([t["name"] for t in got], ["invoice_create", "partner_lookup"])
        got = TS.bundle_filter(TOOLS, {"exclude": ["odoo_unlink"]})
        self.assertEqual(len(got), len(TOOLS) - 1)

    def test_order_preserved(self):
        got = TS.bundle_filter(TOOLS, {"tools": ["odoo_unlink", "odoo_search_read"]})
        self.assertEqual([t["name"] for t in got], ["odoo_search_read", "odoo_unlink"])


XSS = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "' onmouseover='alert(1)",
    '</style><script>alert(2)</script>',
    '<svg/onload=alert(3)>',
]


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend(attrs)


def _no_injection(test, doc):
    p = _Tags()
    p.feed(doc)
    test.assertEqual(p.tags.count("script"), 1)  # only the bridge
    test.assertNotIn("img", p.tags)
    test.assertEqual([a for a, _v in p.attrs if a.startswith("on")], [])  # no inline handlers
    for a, v in p.attrs:
        if a in ("href", "src", "data-open"):
            test.assertNotIn("javascript:", (v or "").lower())
    test.assertNotIn("<img", doc)
    test.assertNotIn("<svg/", doc)
    test.assertNotIn("javascript:", doc.lower())


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUiappEscaping(BaseCase):
    def test_list_view_xss(self):
        rows = [{"id": 1, "name": p, "amount": 5} for p in XSS]
        doc = U.list_view([{"name": "name", "label": XSS[0]}, "amount"], rows, title=XSS[1],
                              open_url_template="/odoo/res.partner/{id}")
        _no_injection(self, doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)

    def test_bad_url_dropped(self):
        doc = U.list_view(["name"], [{"name": "a", "u": "javascript:alert(1)"}],
                              open_url_template="{u}")
        _no_injection(self, doc)
        self.assertNotIn('data-open="', doc)
        doc = U.record_card({"a": 1}, open_url="javascript:alert(1)")
        self.assertNotIn('data-open="', doc)

    def test_pivot_graph_card_xss(self):
        for doc in (
            U.pivot_view(XSS[0], XSS[1], {(XSS[2], XSS[3]): 1, (XSS[4], XSS[3]): 2}, title=XSS[0]),
            U.graph_view([{"name": XSS[0], "points": [(XSS[1], 3), (XSS[2], -1)]}], title=XSS[3]),
            U.graph_view({"name": "s", "points": [(XSS[4], 1)]}, kind="line"),
            U.record_card([(XSS[0], XSS[1]), {"label": "x", "value": XSS[2]}], title=XSS[3]),
            U.approval_card({"id": XSS[1], "digest": XSS[2], "title": XSS[0], "model": XSS[3],
                                 "records": [{"id": 1, "name": XSS[4]}],
                                 "diff": [{"field": XSS[0], "old": XSS[1], "new": XSS[2]}]}),
        ):
            _no_injection(self, doc)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUiappStructure(BaseCase):
    def test_rtl(self):
        doc = U.list_view(["a"], [{"a": 1}], direction="rtl")
        self.assertIn('dir="rtl"', doc)
        self.assertIn('lang="ar"', doc)
        self.assertIn('dir="ltr"', U.list_view(["a"], [{"a": 1}]))
        self.assertIn('dir="ltr"', U.list_view(["a"], [], direction="evil\"x"))

    def test_rtl_graph_mirrors(self):
        pts = [{"name": "s", "points": [("a", 1), ("b", 2)]}]
        ltr = U.graph_view(pts)
        rtl = U.graph_view(pts, direction="rtl")
        x = lambda d: [float(v) for v in re.findall(r'<rect x="([\d.]+)"', d)]
        self.assertLess(x(ltr)[0], x(ltr)[1])
        self.assertGreater(x(rtl)[0], x(rtl)[1])

    def test_size_200_rows(self):
        cols = ["id", "name", "partner_id", "amount_total", "state"]
        rows = [{"id": i, "name": "INV/2026/%05d" % i, "partner_id": (i, "Customer %d" % i),
                 "amount_total": 1234.5 * i, "state": "posted"} for i in range(200)]
        doc = U.list_view(cols, rows, "Invoices", "/odoo/account.move/{id}")
        self.assertLess(len(doc.encode("utf-8")), 60 * 1024)
        self.assertEqual(doc.count("<tr>"), 201)
        self.assertIn("Customer 5", doc)
        self.assertIn("1,234.50", doc)

    def test_self_contained(self):
        doc = U.pivot_view(["r1"], ["c1"], [("r1", "c1", 4)])
        self.assertTrue(doc.startswith("<!DOCTYPE html>"))
        self.assertNotRegex(doc, r'(src|href)="https?:')
        self.assertNotIn("@import", doc)
        for color in ("#0a0a0a", "#f1ede6", "#ff6a2b", "#3fd08a"):
            self.assertIn(color, doc)
        self.assertIn("tabular-nums", doc)

    def test_pivot_totals(self):
        doc = U.pivot_view("Partner", "Month", {("A", "Jan"): 1, ("A", "Feb"): 2, ("B", "Jan"): 3})
        self.assertIn('<td class="n">6</td>', doc)

    def test_approval_bridge(self):
        doc = U.approval_card({"id": 42, "digest": "abc", "model": "account.move", "operation": "write",
                                   "records": [{"id": 9, "name": "INV/9"}],
                                   "diff": [{"field": "amount", "old": 10, "new": 20}]})
        self.assertIn('data-decide="approve"', doc)
        self.assertIn('data-decide="deny"', doc)
        self.assertIn('data-req="42"', doc)
        self.assertIn("odoo_approval_decide", doc)
        self.assertIn("tools/call", doc)
        self.assertIn("ui/initialize", doc)
        self.assertIn("postMessage", doc)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUiappEnvelope(BaseCase):
    def test_keys(self):
        doc = U.record_card({"Name": "Azure"}, title="Partner")
        result, res = U.tool_result(doc, U.text_fallback("record", {"Name": "Azure"}),
                                        structured={"id": 1}, kind="record")
        uri = result["_meta"]["ui"]["resourceUri"]
        self.assertTrue(uri.startswith("ui://odoo/record/"))
        self.assertEqual(result["_meta"]["ui/resourceUri"], uri)
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["content"][0]["type"], "text")
        self.assertEqual(result["structuredContent"], {"id": 1})
        self.assertEqual(res["mimeType"], "text/html;profile=mcp-app")
        self.assertEqual(res["uri"], uri)
        self.assertEqual(res["_meta"]["ui"]["csp"], {"connectDomains": [], "resourceDomains": []})
        self.assertEqual(U.resource_uri("record", doc), uri)  # content addressed
        self.assertEqual(U.ui_meta("ui://x", legacy=False), {"ui": {"resourceUri": "ui://x"}})


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUiappFallback(BaseCase):
    def test_kinds(self):
        t = U.text_fallback("list", {"columns": ["a", "p"], "rows": [{"a": 1000, "p": (1, "X")}] * 60},
                                title="T", max_rows=50)
        self.assertIn("1,000 | X", t)
        self.assertIn("+10 more", t)
        self.assertIn("A / Jan: 1", U.text_fallback("pivot", {"cells": {("A", "Jan"): 1}}))
        self.assertIn("s: a=1", U.text_fallback("graph", [{"name": "s", "points": [("a", 1)]}]))
        t = U.text_fallback("approval", {"id": 5, "digest": "d", "operation": "write", "model": "m",
                                             "diff": [{"field": "f", "old": 1, "new": 2}]})
        self.assertIn("odoo_approval_decide(request_id=5", t)
        self.assertIn("f: 1 -> 2", t)
        self.assertNotIn("<", U.text_fallback("record", {"a": "b"}))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUiappLane(BaseCase):

    def test_capability_path(self):
        ok = {"extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}}}
        self.assertTrue(U.client_supports(ok))
        self.assertFalse(U.client_supports({}))
        self.assertFalse(U.client_supports(None))
        self.assertFalse(U.client_supports({"extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": ["x"]}}}))
        self.assertFalse(U.client_supports({"extensions": {"io.modelcontextprotocol/ui": {}}}))
        self.assertFalse(U.client_supports({"io.modelcontextprotocol/ui": {"mimeTypes": [U.MIME_TYPE]}}))

    def test_shells(self):
        for kind in U.KINDS:
            uri = U.shell_uri(kind)
            self.assertEqual(uri, "ui://mn_mcp/%s" % kind)
            self.assertEqual(U.kind_of(uri), kind)
            doc = U.shell(kind)
            self.assertTrue(doc.startswith("<!DOCTYPE html>"))
            self.assertIn("ui/notifications/tool-result", doc)
            self.assertIn("mn_mcp/view", doc)
            self.assertIn("protocolVersion:'2026-01-26'", doc)
            _no_injection(self, doc)
        self.assertIsNone(U.kind_of("ui://mn_mcp/nope"))
        self.assertIsNone(U.kind_of("ui://other/list"))
        with self.assertRaises(ValueError):
            U.shell_uri("nope")

    def test_tool_meta_and_view_meta(self):
        self.assertEqual(U.tool_meta("list"), {"ui": {"resourceUri": "ui://mn_mcp/list"},
                                               "ui/resourceUri": "ui://mn_mcp/list"})
        meta = U.view_meta("<b>x</b>", "graph", "rtl")
        self.assertEqual(meta, {"mn_mcp/view": {"kind": "graph", "html": "<b>x</b>", "dir": "rtl"}})
        self.assertEqual(U.view_meta("", "list", "evil")["mn_mcp/view"]["dir"], "ltr")

    def test_fragment_is_escaped_and_has_no_script(self):
        body = U.list_view(["name"], [{"name": XSS[0]}], body_only=True)
        self.assertNotIn("<script", body)
        self.assertIn("&lt;script&gt;", body)
        self.assertFalse(body.startswith("<!DOCTYPE"))

    def test_relational_dicts_unwrap(self):
        body = U.list_view(["p"], [{"p": {"id": 3, "name": "Azure <Interior>"}}], body_only=True)
        self.assertIn("Azure &lt;Interior&gt;", body)
        self.assertEqual(U.rel_label([7, "X"]), "X")
        self.assertEqual(U.rel_label({"id": 1, "name": "Y"}), "Y")
        self.assertEqual(U.rel_label({"id": 1, "other": 2}), {"id": 1, "other": 2})

    def test_record_card_open_label(self):
        body = U.record_card({"a": 1}, open_url="https://h/odoo/res.partner/3", body_only=True,
                             open_label="Ouvrir <x>")
        self.assertIn('data-open="https://h/odoo/res.partner/3"', body)
        self.assertIn("Ouvrir &lt;x&gt;", body)

    def test_tool_result_does_not_embed_by_default(self):
        result, _res = U.tool_result(U.record_card({"a": 1}), "a: 1")
        self.assertEqual([c["type"] for c in result["content"]], ["text"])


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestServerCardEngine(BaseCase):

    def _card(self, base="https://erp.example.com"):
        return SC.server_card(base, "/mn_mcp", "20.0.5.0.0", ["2026-07-28", "2025-11-25"], "Odoo MCP",
                              "Odoo ERP over MCP", "https://moaaznabil.com/en/apps/odoo-mcp-server")

    def test_valid_card(self):
        card = self._card()
        self.assertEqual(SC.validate_card(card), [])
        self.assertEqual(card["$schema"], "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json")
        self.assertEqual(card["name"], "com.example.erp/mn_mcp")
        self.assertEqual(card["remotes"][0]["url"], "https://erp.example.com/mn_mcp")
        self.assertEqual(card["remotes"][0]["type"], "streamable-http")
        self.assertNotIn("value", card["remotes"][0]["headers"][0])

    def test_name_rules(self):
        self.assertEqual(SC.reverse_dns("http://localhost:8069"), "localhost")
        self.assertEqual(SC.reverse_dns("http://127.0.0.1:9240"), "127.0.0.1")
        for base in ("http://localhost:8069", "https://a.b.c.d.example.org", "http://10.0.0.5"):
            self.assertTrue(SC.NAME_RE.match(SC.card_name(base)), base)

    def test_description_clipped(self):
        card = SC.server_card("https://h.io", "/mn_mcp", "1.0.0", [], "T", "x" * 300)
        self.assertEqual(len(card["description"]), 100)
        self.assertEqual(SC.validate_card(card), [])

    def test_validate_catches(self):
        card = self._card()
        card["remotes"][0]["url"] = "https://h/mn_mcp?key=abc"
        self.assertIn("secret", SC.validate_card(card))
        self.assertIn("version", SC.validate_card(dict(self._card(), version="^1.2")))
        self.assertIn("name", SC.validate_card(dict(self._card(), name="no-slash")))
        self.assertIn("$schema", SC.validate_card(dict(self._card(), **{"$schema": "x"})))

    def test_catalog(self):
        cat = SC.ai_catalog("https://erp.example.com", "https://erp.example.com/mn_mcp/server-card")
        self.assertEqual(cat["specVersion"], "1.0")
        entry = cat["entries"][0]
        self.assertEqual(entry["type"], "application/mcp-server-card+json")
        self.assertEqual(entry["identifier"], "urn:air:erp.example.com:mcp:mn_mcp")

    def test_client_configs(self):
        import json
        url = "https://h/mn_mcp"
        for client in SC.CLIENTS:
            text, kind = SC.client_config(client, url, token="TOK")
            self.assertIn(url, text, client)
            self.assertIn("TOK", text, client)
            if kind == "json":
                json.loads(text)
            otext, _k = SC.client_config(client, url, oauth=True)
            self.assertNotIn("TOK", otext, client)
            self.assertNotIn(SC.PLACEHOLDER, otext, client)
        self.assertIn(SC.PLACEHOLDER, SC.client_config("cursor", url)[0])
        self.assertEqual(json.loads(SC.client_config("vscode", url, "T")[0])["servers"]["odoo"]["type"], "http")
        self.assertEqual(json.loads(SC.client_config("gemini_cli", url, "T")[0])["mcpServers"]["odoo"]["httpUrl"],
                         url)
        self.assertEqual(SC.client_config("chatgpt", url, "T")[0], url + "?key=T")

    def test_overdue_synonym(self):
        tools = [{"name": "odoo_search_read", "description": "Search + read in one call."},
                 {"name": "customer_invoices_overdue", "description": "Customer invoices past their due date",
                  "model": "account.move"},
                 {"name": "stock_levels", "description": "On hand", "model": "stock.quant"}]
        self.assertEqual(TS.search(tools, "overdue invoices")[0]["name"], "customer_invoices_overdue")
        self.assertEqual(TS.search(tools, "late bills")[0]["name"], "customer_invoices_overdue")
