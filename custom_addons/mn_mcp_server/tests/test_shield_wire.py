"""Lane L2 (shield) end to end over HTTP: POST /mn_mcp with a user key -> engine -> shield -> transport -> the audit row
the controller writes carries the hits. No demo dependency."""
import json

from odoo.tests import HttpCase, new_test_user, tagged

IBAN = "SA03 8000 0000 6080 1016 7519"


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestShieldWire(HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        user = new_test_user(cls.env, login="t.mcp.shield.wire", name="T shield wire",
                             groups="base.group_user,base.group_partner_manager,mn_mcp_server.group_mcp_user")
        cls.key = cls.env["mn.mcp.api_key"].create({
            "name": "T shield wire key", "user_id": user.id, "allowed_models": "res.partner", "perm_read": True})
        cls.token = cls.key.token
        cls.partner = cls.env["res.partner"].create({"name": "T wire partner", "street": "IBAN %s" % IBAN,
                                                     "ref": "PRJ-654321"})

    def _rpc(self, method, params):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        res = self.url_open("/mn_mcp", data=json.dumps(body),
                            headers={"Content-Type": "application/json", "Authorization": "Bearer %s" % self.token})
        return res.json()

    def _last_audit(self):
        return self.env["mn.mcp.audit"].search([("api_key_id", "=", self.key.id)], order="id desc", limit=1)

    def test_tools_call_is_shielded_and_audit_row_has_the_hits(self):
        out = self._rpc("tools/call", {"name": "odoo_search_read", "arguments": {
            "model": "res.partner", "domain": [["id", "=", self.partner.id]], "fields": ["name", "street"]}})
        wire = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("6080 1016", wire)
        self.assertIn("IBAN •••• 7519", wire)
        row = self._last_audit()
        self.assertEqual((row.status, row.tool_name), ("ok", "odoo_search_read"))
        self.assertTrue(row.shield_hit_ids)
        self.assertEqual(row.shield_hit_ids.rule_id, self.env.ref("mn_mcp_server.mcp_shield_rule_iban"))

    def test_blocked_resources_read_is_refused_and_audited(self):
        self.env["mn.mcp.shield.rule"].create({
            "name": "T wire block", "kind": "pii", "pattern_key": "custom", "regex": r"PRJ-\d{6}", "action": "block",
            "scope": "keys", "api_key_ids": [(6, 0, self.key.ids)]})
        out = self._rpc("resources/read", {"uri": "odoo://record/res.partner/%d" % self.partner.id})
        self.assertIn("error", out)
        self.assertNotIn("PRJ-654321", json.dumps(out))
        row = self._last_audit()
        self.assertEqual(row.status, "forbidden")
        self.assertIn("block", row.shield_hit_ids.mapped("action"))
