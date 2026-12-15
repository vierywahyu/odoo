"""Pure engines (no Odoo import): hash chain, retention, token estimate, redact skeleton, policy skeleton, the
native-MCP detection helpers of plan D4."""
from datetime import date, datetime

from odoo.tests import BaseCase, tagged

from ..engines import core_tools as T
from ..engines import hashchain as H
from ..engines import policy as PO
from ..engines import redact as R
from ..engines import retention as RT
from ..engines import tokens as TK


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestEngines(BaseCase):

    # hashchain
    def test_link_hash_is_deterministic_and_order_free(self):
        a = H.link_hash(H.GENESIS, {"b": 1, "a": 2})
        self.assertEqual(a, H.link_hash(H.GENESIS, {"a": 2, "b": 1}))
        self.assertEqual(len(a), 64)
        self.assertNotEqual(a, H.link_hash(H.GENESIS, {"a": 2, "b": 2}))

    def test_canonical_datetimes_to_the_second(self):
        self.assertEqual(H.canonical({"t": datetime(2026, 1, 2, 3, 4, 5, 999)}), '{"t":"2026-01-02 03:04:05"}')
        self.assertEqual(H.canonical({"d": date(2026, 1, 2)}), '{"d":"2026-01-02"}')

    def _rows(self, payloads):
        hashes = H.chain(payloads)
        prev = H.GENESIS
        rows = []
        for i, (p, h) in enumerate(zip(payloads, hashes), 1):
            rows.append({"seq": i, "payload": p, "prev_hash": prev, "hash": h})
            prev = h
        return rows

    def test_verify_ok_and_tamper(self):
        rows = self._rows([{"n": i} for i in range(5)])
        self.assertTrue(H.verify(rows)["ok"])
        rows[2]["payload"] = {"n": 99}
        res = H.verify(rows)
        self.assertFalse(res["ok"])
        self.assertEqual(res["first_broken_seq"], 3)
        self.assertEqual(res["reason"], "hash")

    def test_verify_detects_a_removed_middle_row(self):
        rows = self._rows([{"n": i} for i in range(5)])
        del rows[2]
        res = H.verify(rows)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "prev_hash")

    def test_verify_anchored_after_purge(self):
        rows = self._rows([{"n": i} for i in range(6)])[3:]
        self.assertFalse(H.verify(rows)["ok"])
        self.assertTrue(H.verify(rows, anchored=True)["ok"])

    # retention
    def test_retention(self):
        self.assertIsNone(RT.cutoff(date(2026, 3, 1), 0))
        self.assertEqual(RT.cutoff(date(2026, 3, 31), 30), date(2026, 3, 1))
        rows = [{"id": 1, "date": "2026-01-01"}, {"id": 2, "date": "2026-03-30"}]
        self.assertEqual([r["id"] for r in RT.due(rows, date(2026, 3, 31), 30)], [1])
        self.assertEqual(RT.batches(range(5), 2), [[0, 1], [2, 3], [4]])

    # tokens
    def test_token_estimate(self):
        self.assertEqual(TK.estimate(""), 0)
        self.assertEqual(TK.estimate("abcd" * 100), 100)
        prose = "a" * 400
        json_like = {"k": ["a" * 10] * 20}
        self.assertGreater(TK.estimate(json_like) / max(1, len(TK._text(json_like))),
                           TK.estimate(prose) / len(prose))
        self.assertEqual(TK.size_bytes("é"), 2)

    # redact skeleton
    def test_redact_masks_email(self):
        text, hits = R.mask("write to a.b@example.com today")
        self.assertNotIn("example.com", text)
        self.assertEqual(hits[0][0], "email")
        self.assertEqual(R.walk({"a": ["x@y.io"], "n": 3}, lambda s: s.upper()), {"a": ["X@Y.IO"], "n": 3})

    # policy skeleton
    def test_policy_first_rule_wins_then_confirm_then_allow(self):
        rules = [{"id": 2, "sequence": 20, "model": "res.partner", "ops": "d", "outcome": "approver"},
                 {"id": 1, "sequence": 10, "model": "res.partner", "ops": "w", "min_count": 50, "outcome": "deny"}]
        self.assertEqual(PO.decide("d", "res.partner", 1, rules)["outcome"], "approver")
        self.assertEqual(PO.decide("w", "res.partner", 60, rules)["outcome"], "deny")
        self.assertEqual(PO.decide("w", "res.partner", 3, rules, confirm=True)["outcome"], "confirm")
        self.assertEqual(PO.decide("r", "res.partner", 3, rules)["outcome"], "allow")

    # core tools
    def test_internal_sentinel(self):
        class Env:
            context = {}
        env = Env()
        self.assertFalse(T.is_internal(env))
        env.context = {T.MCP_INTERNAL: True}
        self.assertFalse(T.is_internal(env), "a JSON value is never the sentinel")
        env.context = T.internal_ctx()
        self.assertTrue(T.is_internal(env))

    def test_tool_name_pattern(self):
        self.assertTrue(T.TOOL_NAME_RE.match("odoo_search_read"))
        self.assertTrue(T.TOOL_NAME_RE.match("metric_partner-count"))
        self.assertFalse(T.TOOL_NAME_RE.match("odoo.search"))
        self.assertFalse(T.TOOL_NAME_RE.match("x" * 65))

    def test_native_detection_helpers(self):
        self.assertEqual(T.owning_module("odoo.addons.mn_mcp_server.controllers.mcp"), "mn_mcp_server")
        self.assertEqual(T.owning_module("werkzeug.x"), "")
        self.assertFalse(T.native_route_claimed([("/mcp", "mn_mcp_server"), ("/web", "web")]))
        self.assertTrue(T.native_route_claimed([("/mcp", "mn_mcp_server"), ("/mcp", "some_native_ai")]))
        self.assertFalse(T.native_route_claimed([("/mn_mcp", "other")]))
        self.assertTrue(T.native_module_installed(["base", "x_ai"], ["x_ai", ""]))
        self.assertFalse(T.native_module_installed(["base"], [" ", ""]))
        self.assertIn("/mcp", T.ALIAS_URLS)
        self.assertNotIn("/mn_mcp", T.ALIAS_URLS)
