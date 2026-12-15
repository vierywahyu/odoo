# -*- coding: utf-8 -*-
"""Lane L5: daily rollups from hand-made audit rows (no demo dependency: every assertion is scoped to this test's key),
the company-timezone day boundary, the incremental cursor, and the cockpit RPC for every role."""
from datetime import datetime

from odoo.tests import tagged

from ..engines import usage as U
from .common import McpCase

D1 = datetime(2026, 11, 3, 10, 0, 0)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUsageRollup(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key = cls.key_for(cls.users["user"], name="T usage key")
        cls.env.company.partner_id.tz = "UTC"

    def _row(self, at, tool="odoo_search", status="ok", latency=10, tokens=5, size=100, client="Claude"):
        """One audit row through the single writer, then back-dated (tests only: the chain is not checked here)."""
        rec = self.env["mn.mcp.audit"].log(api_key_id=self.key.id, method="tools/call", tool_name=tool,
                                           status=status, latency_ms=latency, est_tokens=tokens, bytes_out=size,
                                           client_name=client)
        rec.flush_recordset()
        self.env.cr.execute("UPDATE mn_mcp_audit SET create_date = %s WHERE id = %s", (at, rec.id))
        self.env["mn.mcp.audit"].invalidate_model()
        return rec

    def _days(self):
        Day = self.env["mn.mcp.usage.day"]
        return {(r.day.strftime("%Y-%m-%d"), r.tool_name, r.client_name): r
                for r in Day.search([("api_key_id", "=", self.key.id)])}

    # ------------------------------------------------------------------ numbers
    def test_rollup_matches_hand_computed_rows(self):
        lat = [10, 20, 30, 40, 1000]
        for i, ms in enumerate(lat):
            self._row(D1.replace(minute=i), latency=ms, tokens=7, size=200,
                      status="error" if i == 4 else "ok")
        self._row(D1.replace(hour=11), tool="odoo_read", latency=5, tokens=3, size=50, status="forbidden")
        self._row(D1.replace(day=4), latency=50, tokens=1, size=10)
        self.env["mn.mcp.usage.day"]._mcp_rollup(full=True, settle_seconds=0)
        days = self._days()
        search = days[("2026-11-03", "odoo_search", "Claude")]
        # hand-computed: 5 calls, 1 error, nearest-rank p50 = 3rd value, p95 = 5th, tokens 5 x 7, bytes 5 x 200
        self.assertEqual((search.calls, search.errors, search.p50_ms, search.p95_ms, search.max_ms),
                         (5, 1, 30, 1000, 1000))
        self.assertEqual((search.est_tokens, search.bytes_out), (35, 1000))
        self.assertAlmostEqual(search.error_rate, 0.2)
        self.assertEqual(search.user_id, self.users["user"])
        read = days[("2026-11-03", "odoo_read", "Claude")]
        self.assertEqual((read.calls, read.errors, read.p95_ms, read.est_tokens), (1, 1, 5, 3))
        self.assertEqual(days[("2026-11-04", "odoo_search", "Claude")].calls, 1)
        # the pure engine agrees on the same rows
        oracle = U.rollup([{"tool": "odoo_search", "ts": D1, "latency_ms": ms, "ok": i != 4, "est_tokens": 7}
                           for i, ms in enumerate(lat)], by=("tool",))[0]
        self.assertEqual((oracle["p50_ms"], oracle["p95_ms"], oracle["est_tokens"]),
                         (search.p50_ms, search.p95_ms, search.est_tokens))

    def test_tool_falls_back_to_method_and_rebuild_is_idempotent(self):
        rec = self.env["mn.mcp.audit"].log(api_key_id=self.key.id, method="tools/list", status="ok")
        rec.flush_recordset()
        self.env.cr.execute("UPDATE mn_mcp_audit SET create_date = %s WHERE id = %s", (D1, rec.id))
        Day = self.env["mn.mcp.usage.day"]
        Day._mcp_rollup(full=True, settle_seconds=0)
        Day._mcp_rollup(full=True, settle_seconds=0)
        rows = Day.search([("api_key_id", "=", self.key.id)])
        self.assertEqual(rows.mapped("tool_name"), ["tools/list"])
        self.assertEqual(rows.calls, 1)

    # ------------------------------------------------------------------ timezone
    def test_day_boundary_follows_the_company_timezone(self):
        self.env.company.partner_id.tz = "Asia/Riyadh"  # UTC+3, no DST
        self._row(datetime(2026, 11, 1, 20, 30))  # 23:30 local, 1 Nov
        self._row(datetime(2026, 11, 1, 21, 30))  # 00:30 local, 2 Nov
        self._row(datetime(2026, 11, 2, 20, 59))  # 23:59 local, 2 Nov
        self.env["mn.mcp.usage.day"]._mcp_rollup(full=True, settle_seconds=0)
        days = {d: r.calls for (d, _t, _c), r in self._days().items()}
        self.assertEqual(days, {"2026-11-01": 1, "2026-11-02": 2})

    # ------------------------------------------------------------------ cursor
    def test_incremental_cursor(self):
        Day = self.env["mn.mcp.usage.day"]
        icp = self.env["ir.config_parameter"].sudo()
        self._row(D1)
        self._row(D1.replace(day=5), tool="odoo_read")
        Day._mcp_rollup(full=True, settle_seconds=0)
        cursor = icp.get_int("mn_mcp.usage_cursor")
        untouched = self._days()[("2026-11-05", "odoo_read", "Claude")]
        stamp = untouched.id
        new = self._row(D1.replace(minute=30), latency=99)
        self.assertGreater(Day._mcp_rollup(settle_seconds=0), 0)
        self.assertEqual(icp.get_int("mn_mcp.usage_cursor"), new.id)
        self.assertGreater(icp.get_int("mn_mcp.usage_cursor"), cursor)
        days = self._days()
        self.assertEqual(days[("2026-11-03", "odoo_search", "Claude")].calls, 2)
        self.assertEqual(days[("2026-11-03", "odoo_search", "Claude")].max_ms, 99)
        # the bucket no new row touched was not rewritten
        self.assertEqual(days[("2026-11-05", "odoo_read", "Claude")].id, stamp)
        # nothing new: nothing to do
        self.assertEqual(Day._mcp_rollup(settle_seconds=0), 0)

    def test_cursor_waits_for_rows_to_settle(self):
        Day = self.env["mn.mcp.usage.day"]
        Day._mcp_rollup(full=True, settle_seconds=0)
        icp = self.env["ir.config_parameter"].sudo()
        before = icp.get_int("mn_mcp.usage_cursor")
        fresh = self.env["mn.mcp.audit"].log(api_key_id=self.key.id, method="tools/call", tool_name="odoo_read")
        fresh.flush_recordset()
        Day._mcp_rollup(settle_seconds=3600)  # a row of this very transaction is younger than an hour
        self.assertLess(icp.get_int("mn_mcp.usage_cursor"), fresh.id)
        self.assertGreaterEqual(icp.get_int("mn_mcp.usage_cursor"), before)

    def test_rebuild_button_is_manager_only(self):
        from odoo.exceptions import AccessError
        with self.assertRaises(AccessError):
            self.env["mn.mcp.usage.day"].with_user(self.users["auditor"]).action_mcp_rebuild()
        res = self.env["mn.mcp.usage.day"].with_user(self.users["manager"]).action_mcp_rebuild()
        self.assertEqual(res["tag"], "display_notification")

    # ------------------------------------------------------------------ cockpit
    def test_cockpit_for_each_role(self):
        self._row(datetime.now().replace(microsecond=0), tool="odoo_search")
        for role in ("user", "approver", "auditor", "manager"):
            data = self.env["mn.mcp.usage.day"].with_user(self.users[role]).get_usage(days=7)
            self.assertIn("{", data["headline"], role)
            self.assertEqual(len(data["series"]), 7, role)
            self.assertEqual([r["key"] for r in data["readings"]][:4], ["calls", "tokens", "error_rate", "p95"])
            self.assertIn("estimate", data["readings"][1]["label"].lower())
            for ledger in ("keys", "tools", "clients"):
                self.assertIsInstance(data[ledger], list)
        mine = self.env["mn.mcp.usage.day"].with_user(self.users["user"]).get_usage(
            days=7, filters={"api_key_id": self.key.id})
        self.assertEqual(mine["filters"], {"api_key_id": self.key.id})
        self.assertTrue(all(r["name"] == self.key.name for r in mine["keys"]))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUsageAssets(McpCase):

    def test_backend_bundle_compiles_with_the_usage_cockpit(self):
        bundle = self.env["ir.qweb"]._get_asset_bundle("web.assets_backend", js=False)
        bundle.css()
        self.assertFalse(bundle.css_errors, bundle.css_errors[:1])
        self.assertTrue(any("cockpits/usage.scss" in (getattr(f, "url", "") or "") for f in bundle.stylesheets))
