"""Engine tests (pure, no Odoo record): engines/diff.py, hand-computed values (lane L1 governance)."""
from odoo.tests import BaseCase, tagged

from ..engines import diff


def state(exists=True, write_date="2026-12-06 10:00:00", locked=False, ai=True):
    return {"exists": exists, "write_date": write_date, "locked": locked, "last_writer_is_ai": ai}


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestCapture(BaseCase):
    def test_changed_fields_only(self):
        c = diff.capture({"name": "A", "qty": 1, "note": False},
                         {"name": "B", "qty": 1, "note": False})
        self.assertEqual(c, {"name": ["A", "B"]})

    def test_none_false_empty_equivalent_but_zero_is_real(self):
        self.assertEqual(diff.capture({"a": None, "b": "", "c": []}, {"a": False, "b": None, "c": False}), {})
        self.assertEqual(diff.capture({"qty": False}, {"qty": 0}), {"qty": [False, 0]})

    def test_x2many_order_insensitive_and_m2o_pair(self):
        self.assertEqual(diff.capture({"tag_ids": [3, 1]}, {"tag_ids": [1, 3]}), {})
        self.assertEqual(diff.capture({"tag_ids": [1]}, {"tag_ids": [2, 1]}), {"tag_ids": [[1], [1, 2]]})
        self.assertEqual(diff.capture({"partner_id": [5, "Acme"]}, {"partner_id": 5}), {})
        self.assertEqual(diff.capture({"partner_id": [5, "Acme"]}, {"partner_id": [6, "B"]}),
                         {"partner_id": [5, 6]})

    def test_ignores_bookkeeping_and_unwritten_fields(self):
        c = diff.capture({"write_date": "x", "name": "A", "other": 1}, {"write_date": "y", "name": "A"})
        self.assertEqual(c, {})


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestPlanUndo(BaseCase):
    def test_session_create_write_write(self):
        entries = [
            {"seq": 3, "model": "res.partner", "res_id": 10, "op": "write",
             "changes": {"name": ["Old", "Mid"], "phone": [False, "1"]}, "write_date_after": "t3"},
            {"seq": 1, "model": "sale.order", "res_id": 5, "op": "create",
             "changes": {}, "write_date_after": "t1"},
            {"seq": 4, "model": "res.partner", "res_id": 10, "op": "write",
             "changes": {"name": ["Mid", "New"]}, "write_date_after": "t4"},
            {"seq": 2, "model": "sale.order", "res_id": 5, "op": "write",
             "changes": {"note": [False, "x"]}, "write_date_after": "t2"},
        ]
        cur = {("res.partner", 10): state(write_date="t4"), ("sale.order", 5): state(write_date="t2")}
        plan = diff.plan_undo(entries, cur)
        self.assertTrue(plan["ok"])
        self.assertEqual([s["op"] for s in plan["steps"]], ["write", "unlink"])
        self.assertEqual(plan["steps"][0]["values"], {"name": "Old", "phone": False})
        self.assertEqual(plan["steps"][1]["model"], "sale.order")

    def test_collapse_drops_field_changed_back(self):
        entries = [
            {"seq": 1, "model": "m", "res_id": 1, "op": "write", "changes": {"a": [1, 2]}, "write_date_after": "t1"},
            {"seq": 2, "model": "m", "res_id": 1, "op": "write", "changes": {"a": [2, 1]}, "write_date_after": "t2"},
        ]
        plan = diff.plan_undo(entries, {("m", 1): state(write_date="t2")})
        self.assertEqual(plan, {"ok": True, "steps": []})

    def test_refuse_whole_plan_on_human_edit(self):
        entries = [
            {"seq": 1, "model": "m", "res_id": 1, "op": "write", "changes": {"a": [1, 2]}, "write_date_after": "t1"},
            {"seq": 2, "model": "m", "res_id": 2, "op": "write", "changes": {"a": [1, 2]}, "write_date_after": "t2"},
        ]
        cur = {("m", 1): state(write_date="t1"), ("m", 2): state(write_date="t9", ai=False)}
        plan = diff.plan_undo(entries, cur)
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["refusals"], [{"model": "m", "res_id": 2, "reason_key": "edited_since"}])
        self.assertNotIn("steps", plan)

    def test_later_ai_write_is_not_a_human_edit(self):
        entries = [{"seq": 1, "model": "m", "res_id": 1, "op": "write",
                    "changes": {"a": [1, 2]}, "write_date_after": "t1"}]
        plan = diff.plan_undo(entries, {("m", 1): state(write_date="t5", ai=True)})
        self.assertTrue(plan["ok"])

    def test_refuse_locked(self):
        entries = [{"seq": 1, "model": "account.move", "res_id": 3, "op": "write",
                    "changes": {"ref": [False, "X"]}, "write_date_after": "t1"}]
        plan = diff.plan_undo(entries, {("account.move", 3): state(write_date="t1", locked=True)})
        self.assertEqual(plan["refusals"][0]["reason_key"], "locked")

    def test_refuse_deleted_by_other(self):
        entries = [{"seq": 1, "model": "m", "res_id": 1, "op": "write",
                    "changes": {"a": [1, 2]}, "write_date_after": "t1"}]
        plan = diff.plan_undo(entries, {("m", 1): state(exists=False)})
        self.assertEqual(plan["refusals"][0]["reason_key"], "deleted_by_other")
        self.assertFalse(diff.plan_undo(entries, {})["ok"])

    def test_archive_based_restore(self):
        entries = [
            {"seq": 1, "model": "res.partner", "res_id": 4, "op": "write",
             "changes": {"email": ["a@x", "b@x"]}, "write_date_after": "t1"},
            {"seq": 2, "model": "res.partner", "res_id": 4, "op": "unlink",
             "snapshot": {"name": "P", "active": True}, "write_date_after": "t2"},
        ]
        plan = diff.plan_undo(entries, {("res.partner", 4): state(write_date="t2")})
        self.assertTrue(plan["ok"])
        self.assertEqual(plan["steps"], [{"seq": 2, "op": "restore", "model": "res.partner", "res_id": 4,
                                          "values": {"email": "a@x", "active": True}}])

    def test_restore_refused_without_active(self):
        entries = [{"seq": 1, "model": "m", "res_id": 1, "op": "unlink",
                    "snapshot": {"name": "x"}, "write_date_after": "t1"}]
        plan = diff.plan_undo(entries, {("m", 1): state(write_date="t1")})
        self.assertEqual(plan["refusals"][0]["reason_key"], "restore_needs_active")
        entries[0]["snapshot"] = None
        entries[0]["has_active"] = True
        self.assertEqual(diff.plan_undo(entries, {("m", 1): state(write_date="t1")})["refusals"][0]["reason_key"],
                         "restore_needs_active")

    def test_create_then_unlink_in_session_is_noop(self):
        entries = [
            {"seq": 1, "model": "m", "res_id": 1, "op": "create", "changes": {}, "write_date_after": "t1"},
            {"seq": 2, "model": "m", "res_id": 1, "op": "unlink", "snapshot": {"a": 1}, "write_date_after": "t2"},
        ]
        self.assertEqual(diff.plan_undo(entries, {}), {"ok": True, "steps": []})

    def test_deterministic(self):
        entries = [{"seq": i, "model": "m", "res_id": i, "op": "write",
                    "changes": {"a": [0, i]}, "write_date_after": "t"} for i in range(1, 6)]
        cur = {("m", i): state(write_date="t") for i in range(1, 6)}
        p1 = diff.plan_undo(entries, cur)
        p2 = diff.plan_undo(list(reversed(entries)), cur)
        self.assertEqual(p1, p2)
        self.assertEqual([s["res_id"] for s in p1["steps"]], [5, 4, 3, 2, 1])

    def test_value_check_refuses_inside_one_second(self):
        """Same write_date (one transaction / one second) but a field no longer holds the AI value: refused."""
        entries = [{"seq": 1, "model": "m", "res_id": 1, "op": "write",
                    "changes": {"a": [1, 2]}, "write_date_after": "t1"}]
        cur = {("m", 1): dict(state(write_date="t1", ai=False), edited_since=True)}
        self.assertEqual(diff.plan_undo(entries, cur)["refusals"][0]["reason_key"], "edited_since")
        cur[("m", 1)]["last_writer_is_ai"] = True
        self.assertTrue(diff.plan_undo(entries, cur)["ok"])
