"""The 20.0 audit log: hash chain written on create, append-only (also under sudo), tamper detection, the INTERNAL
retention purge, and the anchored verification after a purge."""
from datetime import timedelta

from odoo import fields
from odoo.exceptions import UserError
from odoo.tests import tagged
from odoo.tools import mute_logger

from ..engines import core_tools as T
from ..engines import hashchain as H
from .common import McpCase


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestAuditChain(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # an own company: its chain holds only this class's rows (demo history lives in the main company)
        cls.company = cls.env["res.company"].create({"name": "T MCP Chain Co"})
        cls.key = cls.key_for(cls.users["user"], company_id=cls.company.id)
        cls.company_key = cls.company.id

    def _log(self, n=3, **kw):
        Audit = self.env["mn.mcp.audit"]
        return Audit.browse([Audit.log(api_key_id=self.key.id, method="tools/call", tool_name="odoo_search",
                                       args={"i": i}, **kw).id for i in range(n)])

    def test_rows_are_chained_on_create(self):
        rows = self._log(3)
        self.assertTrue(all(r.row_hash and len(r.row_hash) == 64 for r in rows))
        self.assertEqual(rows[1].prev_hash, rows[0].row_hash)
        self.assertEqual(rows[2].prev_hash, rows[1].row_hash)
        self.assertEqual(rows[0].user_id, self.users["user"])
        self.assertEqual(rows[0].company_id, self.key.company_id)
        head = self.env["mn.mcp.audit.head"].search([("company_key", "=", self.company_key)])
        self.assertEqual(head.last_hash, rows[2].row_hash)
        self.assertTrue(self.env["mn.mcp.audit"]._mcp_verify_chain(self.company_key)["ok"])

    def test_batch_create_chains_in_id_order(self):
        Audit = self.env["mn.mcp.audit"].sudo()
        rows = Audit.create([{"api_key_id": self.key.id, "method": "tools/list"} for _i in range(4)])
        for a, b in zip(rows, rows[1:]):
            self.assertEqual(b.prev_hash, a.row_hash)

    def test_append_only_also_under_sudo(self):
        row = self._log(1)
        with self.assertRaises(UserError):
            row.sudo().write({"status": "error"})
        with self.assertRaises(UserError):
            row.sudo().unlink()
        with self.assertRaises(UserError):
            row.sudo().with_context(mn_mcp_internal=True).unlink()

    def test_tamper_is_found_exactly(self):
        rows = self._log(4)
        self.env.flush_all()
        self.env.cr.execute("UPDATE mn_mcp_audit SET status = 'error' WHERE id = %s", (rows[2].id,))
        self.env["mn.mcp.audit"].invalidate_model()
        res = self.env["mn.mcp.audit"]._mcp_verify_chain(self.company_key)
        self.assertFalse(res["ok"])
        self.assertEqual(res["first_broken_id"], rows[2].id)

    def test_retention_purge_is_internal_and_chain_stays_verifiable(self):
        rows = self._log(5)
        self.env.flush_all()
        old = fields.Datetime.now() - timedelta(days=400)
        # back-date the first two rows the way a long-running database would have them: the chain covers the
        # timestamp, so rewrite their hashes as if they had been written then (test setup only)
        Audit = self.env["mn.mcp.audit"]
        prev = rows[0].prev_hash
        for rec in rows:
            if rec in rows[:2]:
                self.env.cr.execute("UPDATE mn_mcp_audit SET create_date = %s WHERE id = %s", (old, rec.id))
            Audit.invalidate_model()
            payload = Audit.browse(rec.id)._mcp_record_payload()
            row_hash = H.link_hash(prev, payload)
            self.env.cr.execute("UPDATE mn_mcp_audit SET prev_hash = %s, row_hash = %s WHERE id = %s",
                                (prev, row_hash, rec.id))
            prev = row_hash
        Audit.invalidate_model()
        self.env["ir.config_parameter"].sudo().set_int("mn_mcp.audit_retention", 90)
        purged = Audit._cron_cleanup()
        self.assertGreaterEqual(purged, 2)
        self.assertFalse(Audit.browse(rows[:2].ids).exists())
        self.assertTrue(Audit._mcp_verify_chain(self.company_key)["ok"], "anchored at the oldest surviving row")

    @mute_logger("odoo.sql_db")
    def test_key_with_audit_rows_cannot_be_deleted(self):
        self._log(1)
        with self.assertRaises(Exception):
            with self.env.cr.savepoint():
                self.key.sudo().unlink()
                self.env.flush_all()

    def test_internal_sentinel_passes_the_lock(self):
        row = self._log(1)
        row.sudo().with_context(**T.internal_ctx()).write({"error_msg": "x"})
        self.assertEqual(row.error_msg, "x")

    def test_verify_since(self):
        self._log(2)
        res = self.env["mn.mcp.audit"]._mcp_verify_chain(since=fields.Datetime.now() - timedelta(hours=1))
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["checked"], 2)
