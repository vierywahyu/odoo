"""Smoke test of migrations/20.0.5.0.0 on a 19.0-shaped audit table: unchained rows get chained oldest first, the
chain verifies, and running the scripts twice changes nothing."""
import importlib.util
import os

from odoo.tests import tagged

from .common import McpCase

HERE = os.path.dirname(os.path.dirname(__file__))


def _load(name):
    path = os.path.join(HERE, "migrations", "20.0.5.0.0", name)
    spec = importlib.util.spec_from_file_location("mcp_mig_" + name.replace("-", "_")[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestMigration(McpCase):

    def test_pre_and_post_migrate_on_19_shaped_rows(self):
        company = self.env["res.company"].create({"name": "T MCP Migration Co"})
        key = self.key_for(self.users["user"], company_id=company.id)
        Audit = self.env["mn.mcp.audit"]
        rows = Audit.browse([Audit.log(api_key_id=key.id, method="tools/call", tool_name="t%d" % i).id
                             for i in range(4)])
        self.env.flush_all()
        # make them look like 19.0 rows: no company, no hashes, and an empty head
        cr = self.env.cr
        cr.execute("UPDATE mn_mcp_audit SET company_id = NULL, prev_hash = NULL, row_hash = NULL WHERE id IN %s",
                   (tuple(rows.ids),))
        cr.execute("DELETE FROM mn_mcp_audit_head WHERE company_key = %s", (company.id,))
        Audit.invalidate_model()
        self.env["mn.mcp.audit.head"].invalidate_model()
        pre, post = _load("pre-migrate.py"), _load("post-migrate.py")
        for _run in range(2):
            pre.migrate(cr, "19.0.4.0.0")
            post.migrate(cr, "19.0.4.0.0")
            Audit.invalidate_model()
        rows = Audit.browse(rows.ids)
        self.assertTrue(all(r.row_hash for r in rows))
        self.assertEqual(rows.mapped("company_id"), company)
        self.assertEqual(rows[1].prev_hash, rows[0].row_hash)
        self.assertTrue(Audit._mcp_verify_chain(company.id)["ok"])
        self.assertTrue(self.env["ir.config_parameter"].sudo().get_str("mn_mcp.confirm_secret"))
        pre.migrate(cr, None)  # fresh install: no-op
