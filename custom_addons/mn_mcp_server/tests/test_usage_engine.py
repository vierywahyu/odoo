"""engines/usage.py (pure): estimate, percentile, rollup (UTC and company tz), period start, budget state.
Ported from build/mcp20_engines/tests/test_usage.py, plus the tz cases of lane L5."""
import datetime as dt

from odoo.tests import BaseCase, tagged

from ..engines import tokens as TK
from ..engines import usage


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestUsageEngine(BaseCase):

    def test_estimate_baseline(self):
        self.assertEqual(usage.estimate_tokens("abcdefgh"), 2)
        self.assertEqual(usage.estimate_tokens(""), 0)
        self.assertEqual(usage.estimate_tokens(None), 0)
        self.assertEqual(usage.estimate_tokens("a"), 1)

    def test_estimate_json_and_arabic_heavier(self):
        data = [{"id": i, "a": "x"} for i in range(50)]
        self.assertGreater(usage.estimate_tokens(data), usage.estimate_naive(data))
        ar = "فاتورة العميل" * 10
        en = "abcdefghijklm" * 10
        self.assertGreater(usage.estimate_tokens(ar), usage.estimate_tokens(en))

    def test_foundation_names_still_work(self):
        self.assertEqual(TK.estimate("abcd" * 100), 100)
        self.assertEqual(TK.size_bytes("é"), 2)

    def test_percentile_nearest_rank(self):
        vals = list(range(1, 101))
        self.assertEqual(usage.percentile(vals, 50), 50)
        self.assertEqual(usage.percentile(vals, 95), 95)
        self.assertEqual(usage.percentile([7], 95), 7)
        self.assertEqual(usage.percentile([10, 20, 30], 95), 30)
        self.assertEqual(usage.percentile([10, 20, 30], 50), 20)
        self.assertIsNone(usage.percentile([], 50))

    ROWS = [
        {"key": "k1", "tool": "search", "ts": "2026-12-01T10:00:00Z", "latency_ms": 10, "ok": True,
         "bytes_out": 100, "est_tokens": 25},
        {"key": "k1", "tool": "search", "ts": "2026-12-01T23:59:59Z", "latency_ms": 30, "ok": False,
         "bytes_out": 50, "est_tokens": 5},
        {"key": "k1", "tool": "search", "ts": "2026-12-02T00:00:01+00:00", "latency_ms": 20, "status": "ok",
         "bytes_out": 10, "text": "abcdefgh"},
        {"key": "k2", "tool": "write", "ts": dt.datetime(2026, 12, 1, 12, 0), "latency_ms": 99,
         "status": "denied", "bytes": 1},
    ]

    def test_rollup_default_by(self):
        res = usage.rollup(self.ROWS)
        self.assertEqual(len(res), 3)
        first = res[0]
        self.assertEqual((first["key"], first["tool"], first["day"]), ("k1", "search", "2026-12-01"))
        self.assertEqual((first["calls"], first["errors"], first["error_rate"]), (2, 1, 0.5))
        self.assertEqual((first["p50_ms"], first["p95_ms"]), (10, 30))
        self.assertEqual((first["bytes"], first["est_tokens"]), (150, 30))
        self.assertEqual(res[1]["est_tokens"], 2)
        self.assertEqual(res[2]["errors"], 1)

    def test_rollup_tz_moves_the_day(self):
        """23:59:59 UTC on 1 Dec is 02:59:59 on 2 Dec in Riyadh (UTC+3): it joins the 2 Dec bucket."""
        res = usage.rollup(self.ROWS[:3], by=("day",), tz="Asia/Riyadh")
        self.assertEqual([(r["day"], r["calls"]) for r in res], [("2026-12-01", 1), ("2026-12-02", 2)])
        res = usage.rollup(self.ROWS[:3], by=("day",))
        self.assertEqual([(r["day"], r["calls"]) for r in res], [("2026-12-01", 2), ("2026-12-02", 1)])
        res = usage.rollup([{"ts": "2026-12-02T03:00:00Z"}], by=("day",), tz="America/New_York")
        self.assertEqual(res[0]["day"], "2026-12-01")

    def test_rollup_misc(self):
        self.assertEqual([r["key"] for r in usage.rollup(self.ROWS, by="key")], ["k1", "k2"])
        self.assertEqual(usage.rollup([{"ts": 0, "latency_ms": 1}], by=("day",))[0]["day"], "1970-01-01")
        self.assertEqual(usage.rollup([]), [])
        self.assertEqual(usage.rollup([{"ts": "2026-12-01T10:00:00Z"}], by=("day",), tz="No/Such_Zone")[0]["day"],
                         "2026-12-01")

    def test_period_start(self):
        start, key = usage.period_start(dt.datetime(2026, 12, 6, 22, 30), "day", "Asia/Riyadh")
        self.assertEqual((start, key), (dt.datetime(2026, 12, 6, 21, 0), "2026-12-07"))
        start, key = usage.period_start(dt.datetime(2026, 12, 6, 22, 30), "month", "Asia/Riyadh")
        self.assertEqual((start, key), (dt.datetime(2026, 11, 30, 21, 0), "2026-12"))
        start, key = usage.period_start(dt.datetime(2026, 12, 6, 22, 30), "day", None)
        self.assertEqual((start, key), (dt.datetime(2026, 12, 6, 0, 0), "2026-12-06"))

    def test_budget_state(self):
        self.assertEqual(usage.budget_state(10, 100, 80), "ok")
        self.assertEqual(usage.budget_state(80, 100, 80), "warn")
        self.assertEqual(usage.budget_state(100, 100, 80), "block")
        self.assertEqual(usage.budget_state(150, 100, 80), "block")
        self.assertEqual(usage.budget_state(10 ** 9, None, 80), "ok")
        self.assertEqual(usage.budget_state(10 ** 9, 0, 80), "ok")
        self.assertEqual(usage.budget_state(None, 100, 80), "ok")
        self.assertTrue(usage.would_exceed(90, 100, 20))
        self.assertFalse(usage.would_exceed(90, 100, 10))
        self.assertFalse(usage.would_exceed(90, 0, 1000))
