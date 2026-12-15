"""Lane L2 (shield): "Verify chain" on the audit log and the evidence pack (record + QWeb PDF) of a date range,
tamper detection included. No demo dependency: every row counted is created here, in a company of its own."""
from odoo import fields
from odoo.exceptions import UserError
from odoo.tests import tagged

from .common import McpCase, register_report_fixture

IBAN = "SA03 8000 0000 6080 1016 7519"


def _evidence_fixture(case):
    company = case.env["res.company"].create({"name": "T evidence fixture co"})
    return case.env["mn.mcp.evidence"].create({"company_id": company.id})


register_report_fixture("mn.mcp.evidence", _evidence_fixture)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestShieldEvidence(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env["res.company"].create({"name": "T MCP evidence co"})
        for role_user in cls.users.values():
            role_user.write({"company_ids": [(4, cls.company.id)]})
        user = cls.users["user"]
        cls.key = cls.key_for(user, company_id=cls.company.id)
        cls.Audit = cls.env["mn.mcp.audit"]
        cls.partner = cls.env["res.partner"].create({"name": "T evidence partner", "street": "IBAN %s" % IBAN})

    def _calls(self, n=4):
        rows = self.Audit
        for i in range(n):
            rows |= self.Audit.log(api_key_id=self.key.id, method="tools/call", status="ok" if i else "forbidden",
                                   tool_name="odoo_search" if i % 2 else "odoo_read", latency_ms=5 + i)
        return rows

    def _shielded_call(self):
        uenv = self.env(user=self.key.user_id.id, su=False)
        self.env["mn.mcp.engine"].tools_call(self.key, uenv, {"name": "odoo_search_read", "arguments": {
            "model": "res.partner", "domain": [["id", "=", self.partner.id]], "fields": ["street"]}})
        return self.Audit.log(api_key_id=self.key.id, method="tools/call", status="ok",
                              tool_name="odoo_search_read")

    def _pack(self, user="auditor"):
        today = fields.Date.context_today(self.Audit)
        return self.env["mn.mcp.evidence"].with_user(self.users[user]).create({
            "company_id": self.company.id, "date_from": today, "date_to": today})

    def test_evidence_pack_counts_hashes_and_hits(self):
        rows = self._calls(4)
        last = self._shielded_call()
        rows |= last
        pack = self._pack()
        pack.action_mcp_generate()
        self.assertEqual(pack.state, "done")
        self.assertTrue(pack.range_ok)
        self.assertTrue(pack.chain_ok)
        self.assertEqual(pack.rows_count, 5)
        self.assertEqual((pack.first_id, pack.last_id), (rows[0].id, last.id))
        self.assertEqual(pack.head_hash, rows[0].prev_hash)
        self.assertEqual(pack.first_hash, rows[0].row_hash)
        self.assertEqual(pack.tail_hash, last.row_hash)
        self.assertEqual(pack.hits_count, 1)
        summary = pack._mcp_summary()
        self.assertEqual(dict(map(tuple, summary["tools"])),
                         {"odoo_search": 2, "odoo_read": 2, "odoo_search_read": 1})
        self.assertEqual(dict(map(tuple, summary["statuses"])), {"ok": 4, "forbidden": 1})
        self.assertEqual(summary["hits"][0][0], "Bank account numbers (IBAN)")
        self.assertEqual(len(pack.digest), 64)
        # a generated pack is frozen
        with self.assertRaises(UserError):
            pack.write({"date_from": "2020-01-01"})

    def test_evidence_report_renders(self):
        self._calls(2)
        pack = self._pack()
        pack.action_mcp_generate()
        html = self.env["ir.actions.report"]._render_qweb_html("mn_mcp_server.report_mcp_evidence", pack.ids)[0]
        html = html.decode() if isinstance(html, bytes) else html
        self.assertIn("MCP audit evidence", html)
        self.assertIn(pack.tail_hash, html)
        self.assertIn(pack.digest, html)
        self.assertIn("Intact", html)
        self.assertIn("odoo_search", html)
        self.assertNotIn("6080", html)
        action = pack.action_mcp_print()
        self.assertEqual(action["report_name"], "mn_mcp_server.report_mcp_evidence")

    def test_registered_report_fixture_renders(self):
        from .common import REPORT_FIXTURES
        rec = REPORT_FIXTURES["mn.mcp.evidence"](self)
        rec.action_mcp_generate()
        html = self.env["ir.actions.report"]._render_qweb_html("mn_mcp_server.report_mcp_evidence", rec.ids)[0]
        self.assertTrue(html)
        self.assertEqual(rec.rows_count, 0)

    def test_verify_chain_action_and_tamper_detection(self):
        rows = self._calls(3)
        Audit = self.Audit.with_user(self.users["auditor"])
        ok = Audit.action_mcp_verify_chain()
        self.assertEqual(ok["params"]["type"], "success", ok["params"]["message"])
        # someone edits a row in the database, outside the application
        self.env.cr.execute("UPDATE mn_mcp_audit SET latency_ms = latency_ms + 1000 WHERE id = %s", (rows[1].id,))
        self.Audit.invalidate_model()
        broken = Audit.action_mcp_verify_chain()
        self.assertEqual(broken["params"]["type"], "danger")
        self.assertIn(str(rows[1].id), broken["params"]["message"])
        pack = self._pack()
        pack.action_mcp_generate()
        self.assertFalse(pack.range_ok)
        self.assertFalse(pack.chain_ok)
        self.assertEqual((pack.range_broken_id, pack.range_reason), (rows[1].id, "hash"))
        html = self.env["ir.actions.report"]._render_qweb_html("mn_mcp_server.report_mcp_evidence", pack.ids)[0]
        self.assertIn("BROKEN", html.decode() if isinstance(html, bytes) else html)

    def test_removed_row_is_detected(self):
        rows = self._calls(3)
        self.env.cr.execute("DELETE FROM mn_mcp_audit WHERE id = %s", (rows[1].id,))
        self.Audit.invalidate_model()
        pack = self._pack(user="manager")
        pack.action_mcp_generate()
        self.assertFalse(pack.range_ok)
        self.assertEqual((pack.range_broken_id, pack.range_reason), (rows[2].id, "prev_hash"))

    def test_verify_chain_needs_an_auditor(self):
        with self.assertRaises(UserError):
            self.Audit.with_user(self.users["user"]).action_mcp_verify_chain()

    def test_user_cannot_create_evidence(self):
        self.assertFalse(self.env["mn.mcp.evidence"].with_user(self.users["user"]).has_access("create"))
        self.assertTrue(self.env["mn.mcp.evidence"].with_user(self.users["auditor"]).has_access("create"))
