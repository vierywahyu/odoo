# -*- coding: utf-8 -*-
"""Integrate (wave L6 glass): cross-lane wiring and the cockpits. No demo record is used.

* policy order: governance rules first, then the budget (an approver rule wins over a spent budget, which then
  counts nothing); a budget block and an approval hold are audited with their own status (not ``ok``), one row;
* the L4 approval card on approval results and on ``odoo_approval_status`` (Apps clients), the text fallback for
  others; the card's facts pass the shield first;
* the shield leaves our ``ui://`` shells alone, and an in-chat view never carries a raw IBAN;
* usage rollups count held calls and shield hits; the Approvals / Security / Connections / Home RPCs per role.
"""
import json

from odoo.exceptions import AccessError
from odoo.tests import HttpCase, tagged

from ..engines import uiapp as U
from .common import McpCase

IBAN = "SA03 8000 0000 6080 1016 7519"
IBAN_COMPACT = "SA0380000000608010167519"
APPS_META = {"io.modelcontextprotocol/clientCapabilities": {
    "extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}}}}


class GlassCase(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env["mn.mcp.approval.rule"].search([]).write({"active": False})
        perms = {"perm_write": True, "perm_create": True}
        cls.key = cls.key_for(cls.users["user"], name="T glass key", **perms)
        cls.partners = cls.env["res.partner"].create([{"name": "Glass P%s" % i} for i in range(3)])

    def call(self, name, arguments, key=None, **extra):
        key = key or self.key
        params = dict({"name": name, "arguments": arguments}, **extra)
        return self.env["mn.mcp.engine"].sudo().tools_call(key, self.env(user=key.user_id.id, su=False), params)

    def approver_rule(self):
        return self.env["mn.mcp.approval.rule"].create({
            "name": "T glass approver", "model_name": "res.partner", "op_write": True, "outcome": "approver"})

    def budget(self, cap=1):
        return self.env["mn.mcp.budget"].create({
            "name": "T glass budget", "scope": "key", "api_key_id": self.key.id, "period": "day",
            "cap_kind": "calls", "cap": cap, "warn_pct": 50, "action": "block"})


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestPolicyOrder(GlassCase):

    def test_import_order_puts_governance_before_budget(self):
        mro = [c.__module__.rsplit(".", 1)[-1] for c in type(self.env["mn.mcp.engine"]).__mro__
               if "_mcp_policy" in c.__dict__]
        self.assertLess(mro.index("usage_engine"), mro.index("governance_engine"),
                        "usage overrides on top of governance: its super() (the rules) runs first")

    def test_approver_rule_wins_over_a_spent_budget(self):
        self.approver_rule()
        b = self.budget(cap=1)
        self.call("odoo_search_count", {"model": "res.partner"})  # spends the only call
        b.invalidate_recordset()
        self.assertEqual(b.used_calls, 1)
        out = self.call("odoo_write", {"model": "res.partner", "ids": self.partners[:1].ids,
                                       "values": {"name": "X"}})
        self.assertIn("mn_mcp/approval", out["_meta"], "the approval rule decides first")
        self.assertNotIn("mn_mcp/budget", out.get("_meta", {}))
        b.invalidate_recordset()
        self.assertEqual(b.used_calls, 1, "a held call counts nothing against the budget")

    def test_budget_block_is_audited_over_quota(self):
        self.budget(cap=1)
        self.call("odoo_search_count", {"model": "res.partner"})
        Audit = self.env["mn.mcp.audit"]
        before = Audit.search_count([("api_key_id", "=", self.key.id)])
        out = self.call("odoo_search_count", {"model": "res.partner"})
        self.assertTrue(out["isError"])
        self.assertIn("mn_mcp/budget", out["_meta"])
        rows = Audit.search([("api_key_id", "=", self.key.id)], order="id desc")
        self.assertEqual(len(rows) - before, 1, "outside the transport the hook writes the one row")
        self.assertEqual(rows[0].status, "over_quota")

    def test_approval_hold_is_audited_held(self):
        self.approver_rule()
        self.call("odoo_write", {"model": "res.partner", "ids": self.partners[:1].ids, "values": {"name": "Y"}})
        row = self.env["mn.mcp.audit"].search([("api_key_id", "=", self.key.id)], order="id desc", limit=1)
        self.assertEqual(row.status, "held")
        self.assertIn("approval requested", row.error_msg)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestApprovalCard(GlassCase):

    def test_status_tool_declares_the_card(self):
        tools = {t["name"]: t for t in self.env["mn.mcp.engine"]._builtin_tools()}
        self.assertEqual(tools["odoo_approval_status"]["_meta"]["ui"]["resourceUri"], "ui://mn_mcp/approval")

    def test_card_on_apps_clients(self):
        self.approver_rule()
        self.key.ui_views = "auto"
        out = self.call("odoo_write", {"model": "res.partner", "ids": self.partners.ids,
                                       "values": {"name": "Carded"}}, _meta=APPS_META)
        view = out["_meta"][U.VIEW_META]
        self.assertEqual(view["kind"], "approval")
        req = self.env["mn.mcp.approval.request"].browse(out["_meta"]["mn_mcp/approval"]["request_id"])
        self.assertIn(req.user_id.name, view["html"])
        self.assertIn("Glass P0", view["html"])
        self.assertNotIn("data-decide", view["html"], "the requester sees no decide buttons")
        # the approver polls: the card has the buttons
        akey = self.key_for(self.users["approver"], name="T glass approver key", perm_write=True)
        akey.ui_views = "always"
        status = self.call("odoo_approval_status", {"request_id": req.id}, key=akey)
        self.assertIn("data-decide", status["_meta"][U.VIEW_META]["html"])
        self.assertIn(req.args_digest, status["_meta"][U.VIEW_META]["html"], "the buttons name the digest")
        self.assertEqual(len(status["content"]), 1, "Apps clients get no extra text")

    def test_text_fallback_without_apps(self):
        self.approver_rule()
        self.key.ui_views = "off"
        out = self.call("odoo_write", {"model": "res.partner", "ids": self.partners[:1].ids,
                                       "values": {"name": "Plain"}})
        self.assertNotIn(U.VIEW_META, out["_meta"])
        rid = out["_meta"]["mn_mcp/approval"]["request_id"]
        status = self.call("odoo_approval_status", {"request_id": rid})
        self.assertEqual(len(status["content"]), 2)
        self.assertIn("odoo_approval_decide", status["content"][1]["text"])

    def test_card_facts_are_shielded(self):
        self.approver_rule()
        self.key.ui_views = "always"
        self.partners[0].name = "Holder %s" % IBAN
        out = self.call("odoo_write", {"model": "res.partner", "ids": self.partners[:1].ids,
                                       "values": {"name": "Other %s" % IBAN}})
        html = out["_meta"][U.VIEW_META]["html"]
        self.assertNotIn(IBAN, html)
        self.assertNotIn(IBAN_COMPACT, html.replace(" ", ""))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestShieldAndViews(GlassCase):

    def test_ui_shell_is_not_shielded(self):
        self.env["mn.mcp.shield.rule"].create({"name": "T strict injection", "kind": "injection", "action": "block",
                                               "threshold": 1, "scope": "global"})
        engine = self.env["mn.mcp.engine"].sudo()
        uenv = self.env(user=self.key.user_id.id, su=False)
        out = engine.resources_read(self.key, uenv, {"uri": "ui://mn_mcp/list"})
        self.assertEqual(out["contents"][0]["text"], U.shell("list", "ltr"))
        self.assertFalse(self.env["mn.mcp.shield.hit"].search([("api_key_id", "=", self.key.id)]))

    def test_view_html_never_carries_a_raw_iban(self):
        self.key.ui_views = "always"
        p = self.env["res.partner"].create({"name": "Iban Holder", "street": "IBAN %s" % IBAN,
                                            "comment": "Pay to %s" % IBAN_COMPACT})
        out = self.call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", p.id]],
                                             "fields": ["name", "street", "comment"]})
        html = out["_meta"][U.VIEW_META]["html"]
        self.assertIn("Iban Holder", html)
        self.assertNotIn(IBAN, html)
        self.assertNotIn(IBAN_COMPACT, html)
        self.assertNotIn(IBAN_COMPACT, json.dumps(out["structuredContent"]))
        self.assertTrue(self.env["mn.mcp.shield.hit"].search([("api_key_id", "=", self.key.id)]))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestCockpits(GlassCase):

    def test_approvals_board_per_role(self):
        self.approver_rule()
        out = self.call("odoo_write", {"model": "res.partner", "ids": self.partners[:1].ids, "values": {"name": "Q"}})
        rid = out["_meta"]["mn_mcp/approval"]["request_id"]
        Glass = self.env["mn.mcp.glass"]
        mine = Glass.with_user(self.users["user"]).get_approvals()
        row = next(r for r in mine["pending"] if r["id"] == rid)
        self.assertFalse(row["can_decide"], "the requester never decides")
        self.assertIn("{", mine["headline"])
        board = Glass.with_user(self.users["approver"]).get_approvals()
        row = next(r for r in board["pending"] if r["id"] == rid)
        self.assertTrue(row["can_decide"])
        self.assertEqual(sum(a["count"] for a in board["aging"]), len(board["pending"]))
        # inline decision = the form's action (same checks)
        self.env["mn.mcp.approval.request"].with_user(self.users["approver"]).browse(rid).action_deny()
        self.assertFalse([r for r in Glass.with_user(self.users["approver"]).get_approvals()["pending"]
                          if r["id"] == rid])

    def test_security_board_readers_only(self):
        with self.assertRaises(AccessError):
            self.env["mn.mcp.glass"].with_user(self.users["user"]).get_security()
        self.env["mn.mcp.audit"].log(api_key_id=self.key.id, method="tools/call", status="ok")
        for role in ("auditor", "manager"):
            board = self.env["mn.mcp.glass"].with_user(self.users[role]).get_security()
            self.assertTrue(board["chains"][0]["ok"], role)
            self.assertIn("{+", board["headline"], "a verified chain is the good tone")
            self.assertEqual(len(board["series"]), 30)

    def test_connections_board_scopes_keys(self):
        other = self.key_for(self.users["auditor"], name="T someone else")
        mine = self.env["mn.mcp.glass"].with_user(self.users["user"]).get_connections()
        names = {k["name"] for k in mine["keys"]}
        self.assertIn(self.key.name, names)
        self.assertNotIn(other.name, names)
        self.assertFalse(mine["sees_all"])
        full = self.env["mn.mcp.glass"].with_user(self.users["manager"]).get_connections()
        self.assertTrue({self.key.name, other.name} <= {k["name"] for k in full["keys"]})

    def test_home_summarises_the_lanes(self):
        for role in ("user", "approver", "auditor", "manager"):
            home = self.env["mn.mcp.home"].with_user(self.users[role]).get_home()
            self.assertIn("{", home["headline"], role)
            self.assertEqual({lane["key"] for lane in home["lanes"]},
                             {"approvals", "security", "usage", "connections"})
            self.assertIn("approvals", {r["key"] for r in home["readings"]})

    def test_rollup_counts_held_calls_and_shield_hits(self):
        self.approver_rule()
        self.call("odoo_write", {"model": "res.partner", "ids": self.partners[:1].ids, "values": {"name": "H"}})
        p = self.env["res.partner"].create({"name": "Hit Me", "street": "IBAN %s" % IBAN})
        self.call("odoo_search_read", {"model": "res.partner", "domain": [["id", "=", p.id]],
                                       "fields": ["name", "street"]})
        # the transport writes the row a shield hit links to: emulate it here
        self.env["mn.mcp.audit"].log(api_key_id=self.key.id, method="tools/call", status="ok",
                                     tool_name="odoo_search_read")
        self.env["mn.mcp.usage.day"].sudo()._mcp_rollup(full=True, settle_seconds=0)
        days = self.env["mn.mcp.usage.day"].sudo().search([("api_key_id", "=", self.key.id)])
        self.assertGreaterEqual(sum(days.mapped("held")), 1)
        self.assertGreaterEqual(sum(days.mapped("shield_hits")), 1)
        self.assertEqual(sum(days.mapped("errors")), 0, "held is not an error")


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestGlassHttp(HttpCase):
    """One audit row per call over the wire, with the hold status."""

    def test_one_held_row_per_approval_call(self):
        self.env["mn.mcp.approval.rule"].search([]).write({"active": False})
        self.env["mn.mcp.approval.rule"].create({"name": "T wire", "model_name": "res.partner", "op_write": True,
                                                 "outcome": "approver"})
        key = self.env["mn.mcp.api_key"].create({
            "name": "T glass http", "user_id": self.env.ref("base.user_admin").id, "allowed_models": "res.partner",
            "perm_read": True, "perm_write": True})
        partner = self.env["res.partner"].create({"name": "Wire Glass"})
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "odoo_write",
                           "arguments": {"model": "res.partner", "ids": partner.ids, "values": {"name": "W2"}},
                           "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}
        res = self.url_open("/mn_mcp", data=json.dumps(body), headers={
            "Content-Type": "application/json", "Authorization": "Bearer %s" % key.token}).json()["result"]
        self.assertTrue(res["isError"])
        rows = self.env["mn.mcp.audit"].search([("api_key_id", "=", key.id)])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows.status, "held")
        self.assertIn("approval requested", rows.error_msg)
