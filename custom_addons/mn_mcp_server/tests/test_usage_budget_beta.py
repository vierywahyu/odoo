# -*- coding: utf-8 -*-
"""Lane L5: budgets (warn, then block; the block result), the beta switch, tasks (progress, cancel, the Tasks
extension over the wire), events (poll, state trigger, webhook delivery). No demo dependency."""
import json
from unittest.mock import patch

from odoo.tests import HttpCase, tagged

from ..models.mcp_engine import McpForbidden
from .common import McpCase

TASK_EXT = "io.modelcontextprotocol/tasks"
CAPS = "io.modelcontextprotocol/clientCapabilities"


class _Base(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.engine = cls.env["mn.mcp.engine"]
        cls.owner = cls.users["user"]
        cls.key = cls.key_for(cls.owner, name="T L5 key", perm_write=True, perm_create=True)
        cls.uenv = cls.env(user=cls.owner.id, su=False)
        cls.icp = cls.env["ir.config_parameter"].sudo()

    def call(self, name, arguments, params=None, key=None):
        p = {"name": name, "arguments": arguments}
        p.update(params or {})
        return self.engine.tools_call(key or self.key, self.uenv, p)

    def beta(self, on=True):
        self.icp.set_bool("mn_mcp.beta", on)

    def partners(self, n, prefix="T L5"):
        return self.env["res.partner"].create([{"name": "%s %s" % (prefix, i)} for i in range(n)])


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestBudget(_Base):

    def _budget(self, **vals):
        data = {"name": "T calls", "scope": "key", "api_key_id": self.key.id, "period": "day", "cap_kind": "calls",
                "cap": 3, "warn_pct": 60, "action": "block", "notify_user_ids": [(6, 0, self.users["manager"].ids)]}
        data.update(vals)
        return self.env["mn.mcp.budget"].create(data)

    def _count(self):
        return self.call("odoo_search_count", {"model": "res.partner"})

    def test_warn_then_block(self):
        budget = self._budget()
        Activity = self.env["mail.activity"]
        acts = lambda: Activity.search_count([("res_model", "=", "mn.mcp.budget"), ("res_id", "=", budget.id)])  # noqa: E731
        self.assertFalse(self._count().get("isError"))
        budget.invalidate_recordset()
        self.assertEqual((budget.used, budget.state), (1, "ok"))
        self.assertEqual(acts(), 0)
        with patch.object(type(self.users["manager"]), "_bus_send") as bus:
            self.assertFalse(self._count().get("isError"))  # 2 of 3 = 67 % >= 60 %: warn
            budget.invalidate_recordset()
            self.assertEqual(budget.state, "warn")
            self.assertEqual(acts(), 1)
            self.assertIn("simple_notification", [c[0][0] for c in bus.call_args_list])
            self._count()  # 3 of 3: at the cap (reported once more, as "block")
            budget.invalidate_recordset()
            self.assertEqual(budget.state, "block")
            self.assertEqual(acts(), 2)
            out = self._count()  # refused
            self.assertEqual(acts(), 2, "one warning per period and state")
        self.assertTrue(out["isError"])
        self.assertNotIn("structuredContent", out, "the SDK would validate it against the tool's outputSchema")
        sc = out["_meta"]["mn_mcp/budget"]
        self.assertEqual(sc["error"], "budget_exceeded")
        self.assertEqual((sc["used"], sc["cap"], sc["cap_kind"], sc["period"], sc["tool"]),
                         (3, 3, "calls", "day", "odoo_search_count"))
        self.assertTrue(sc["resets_at"].endswith("Z"))
        self.assertIn("T calls", out["content"][0]["text"])
        self.assertIn("did not run", out["content"][0]["text"])
        budget.invalidate_recordset()
        self.assertEqual(budget.used, 3, "a refused call is not counted")

    def test_block_stops_a_write(self):
        self._budget(cap=1)
        p = self.partners(1)
        self._count()
        out = self.call("odoo_write", {"model": "res.partner", "ids": p.ids, "values": {"name": "Changed"}})
        self.assertTrue(out["isError"])
        self.assertEqual(p.name, "T L5 0")

    def test_warn_only_never_blocks_and_tokens_cap(self):
        budget = self._budget(action="warn", cap=1)
        for _i in range(3):
            self.assertFalse(self._count().get("isError"))
        budget.invalidate_recordset()
        self.assertEqual((budget.used, budget.state), (3, "block"))
        tokens = self._budget(name="T tokens", cap_kind="tokens", cap=10 ** 6, action="block")
        self._count()
        tokens.invalidate_recordset()
        self.assertGreater(tokens.used, 0)
        self.assertEqual(tokens.used_calls, 1)

    def test_user_and_company_scopes_and_other_key(self):
        other = self.key_for(self.users["approver"], name="T other key")
        self._budget(scope="user", api_key_id=False, user_id=self.owner.id, cap=1)
        self._count()
        self.assertTrue(self._count()["isError"])
        self.assertFalse(self.call("odoo_search_count", {"model": "res.partner"}, key=other).get("isError"))
        company = self._budget(name="T company", scope="company", api_key_id=False, cap=10 ** 6)
        self.call("odoo_search_count", {"model": "res.partner"}, key=other)
        company.invalidate_recordset()
        self.assertEqual(company.used, 1)

    def test_new_period_resets(self):
        budget = self._budget(cap=1)
        self._count()
        self.assertTrue(self._count()["isError"])
        budget.period_key = "2000-01-01"  # yesterday's counter
        budget.invalidate_recordset()
        self.assertFalse(self._count().get("isError"))
        budget.invalidate_recordset()
        self.assertEqual(budget.used, 1)

    def test_gauges(self):
        self._budget()
        self._count()
        gauges = self.env["mn.mcp.budget"].with_user(self.owner)._mcp_gauges()
        self.assertEqual([g["name"] for g in gauges], ["T calls"])
        self.assertEqual((gauges[0]["used"], gauges[0]["cap"]), (1, 3))
        self.assertFalse(self.env["mn.mcp.budget"].with_user(self.users["approver"])._mcp_gauges() == [],
                         "approver sees the company's budgets")


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestBetaSwitch(_Base):

    def _names(self):
        return {t["name"] for t in self.engine.tools_list({})["tools"]}

    def test_off_hides_tools_methods_and_capability(self):
        self.beta(False)
        self.assertFalse({"odoo_task_start", "odoo_events_poll"} & self._names())
        with self.assertRaises(McpForbidden):
            self.call("odoo_events_poll", {})
        self.assertIsNone(self.engine._mcp_method(self.key, self.uenv, "tasks/get", {"taskId": "x"}))
        self.assertNotIn("extensions", self.engine._mcp_capabilities({"tools": {}}))
        # a client that declares the extension still gets a normal synchronous result
        self.icp.set_int("mn_mcp.task_threshold", 1)
        p = self.partners(3)
        out = self.call("odoo_write", {"model": "res.partner", "ids": p.ids, "values": {"comment": "x"}},
                        params={"_meta": {CAPS: {"extensions": {TASK_EXT: {}}}}})
        self.assertNotEqual(out.get("resultType"), "task")
        self.assertEqual(out["structuredContent"], {"ok": True})

    def test_on_lists_tools_with_annotations(self):
        self.beta(True)
        tools = {t["name"]: t for t in self.engine.tools_list({})["tools"]}
        for name in ("odoo_task_start", "odoo_task_status", "odoo_task_cancel", "odoo_events_subscribe",
                     "odoo_events_poll"):
            self.assertIn(name, tools)
            self.assertIn("annotations", tools[name])
        self.assertTrue(tools["odoo_task_status"]["annotations"]["readOnlyHint"])
        caps = self.engine._mcp_capabilities({"tools": {}})
        self.assertIn(TASK_EXT, caps["extensions"])


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestTasks(_Base):

    def setUp(self):
        super().setUp()
        self.beta(True)
        self.icp.set_int("mn_mcp.task_chunk", 2)
        # the cron counts every queued task: tasks left by demo data (or another test) must not be picked up here
        self.env["mn.mcp.task"].sudo().search([("state", "in", ("queued", "running"))]).write({"state": "cancelled"})

    def _start(self, ids, values=None, tool="odoo_write"):
        out = self.call("odoo_task_start", {"tool": tool, "arguments": {
            "model": "res.partner", "ids": ids, "values": values or {"comment": "task"}}})
        return self.env["mn.mcp.task"].search([("task_uid", "=", out["structuredContent"]["taskId"])]), out

    def test_task_runs_in_batches_as_the_requester(self):
        p = self.partners(5)
        task, out = self._start(p.ids)
        self.assertEqual(out["structuredContent"]["status"], "working")
        self.assertEqual((task.state, task.total_items, task.user_id), ("queued", 5, self.owner))
        audit_before = self.env["mn.mcp.audit"].search_count([("method", "=", "tasks/run")])
        self.assertEqual(self.env["mn.mcp.task"]._cron_run(), 1)
        self.assertEqual((task.state, task.progress, task.done_items), ("done", 100.0, 5))
        self.assertTrue(all("task" in (c or "") for c in p.mapped("comment")))
        self.assertEqual(p.mapped("write_uid"), self.owner, "ran as the requester, never as a superuser")
        self.assertEqual(self.env["mn.mcp.audit"].search_count([("method", "=", "tasks/run")]) - audit_before, 3)
        status = self.call("odoo_task_status", {"task_id": task.task_uid})["structuredContent"]
        self.assertEqual(status["status"], "completed")
        self.assertEqual(status["result"]["structuredContent"], {"ok": True})
        self.assertEqual(json.loads(task.result_attachment_id.raw.content if hasattr(
            task.result_attachment_id.raw, "content") else task.result_attachment_id.raw)["structuredContent"],
            {"ok": True})

    def test_progress_and_cancel_mid_run(self):
        p = self.partners(6)
        task, _out = self._start(p.ids)
        Task = type(task)
        original = Task._mcp_call
        seen = []

        def chunk_then_cancel(rec, key, args):
            res = original(rec, key, args)
            seen.append(rec.progress)
            rec.cancel_requested = True  # the requester presses cancel while the first batch runs
            return res

        with patch.object(Task, "_mcp_call", chunk_then_cancel):
            task._mcp_run()
        self.assertEqual(task.state, "cancelled")
        self.assertEqual((task.done_items, round(task.progress, 1)), (2, 33.3))
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(p.filtered(lambda r: r.comment)), 2)

    def test_cancel_queued_and_foreign_task(self):
        p = self.partners(2)
        task, _out = self._start(p.ids)
        out = self.call("odoo_task_cancel", {"task_id": task.task_uid})["structuredContent"]
        self.assertEqual((out["status"], task.state), ("cancelled", "cancelled"))
        self.assertEqual(self.env["mn.mcp.task"]._cron_run(), 0)
        other = self.key_for(self.users["approver"], name="T other")
        with self.assertRaises(McpForbidden):
            self.call("odoo_task_status", {"task_id": task.task_uid}, key=other)

    def test_failed_chunk_reports(self):
        p = self.partners(3)
        narrow = self.key_for(self.owner, name="T read only")  # no perm_write: the run is refused
        out = self.call("odoo_task_start", {"tool": "odoo_write", "arguments": {
            "model": "res.partner", "ids": p.ids, "values": {"comment": "no"}}}, key=narrow)
        task = self.env["mn.mcp.task"].search([("task_uid", "=", out["structuredContent"]["taskId"])])
        task._mcp_run()
        self.assertEqual(task.state, "failed")
        self.assertIn("perm_write", task.error_msg)
        self.assertEqual(task._mcp_task_dict()["error"]["code"], -32603)

    def test_confirm_needed_before_queueing(self):
        p = self.partners(2)
        out = self.call("odoo_task_start", {"tool": "odoo_unlink", "arguments": {"model": "res.partner",
                                                                                 "ids": p.ids}})
        self.assertTrue(out["isError"])
        self.assertIn("CONFIRMATION REQUIRED", out["content"][0]["text"])
        self.assertFalse(self.env["mn.mcp.task"].search_count([("api_key_id", "=", self.key.id)]))

    def test_tasks_extension_engine(self):
        self.icp.set_int("mn_mcp.task_threshold", 3)
        p = self.partners(4)
        meta = {"_meta": {CAPS: {"extensions": {TASK_EXT: {}}}}}
        small = self.call("odoo_write", {"model": "res.partner", "ids": p.ids[:2], "values": {"comment": "s"}},
                          params=meta)
        self.assertNotEqual(small.get("resultType"), "task", "under the threshold: synchronous")
        out = self.call("odoo_write", {"model": "res.partner", "ids": p.ids, "values": {"comment": "big"}},
                        params=meta)
        self.assertEqual(out["resultType"], "task")
        for field in ("taskId", "status", "createdAt", "lastUpdatedAt", "ttlMs", "pollIntervalMs"):
            self.assertIn(field, out)
        self.assertEqual(out["status"], "working")
        got = self.engine._mcp_method(self.key, self.uenv, "tasks/get", {"taskId": out["taskId"]})
        self.assertEqual((got["status"], got["resultType"]), ("working", "complete"))
        self.env["mn.mcp.task"]._cron_run()
        got = self.engine._mcp_method(self.key, self.uenv, "tasks/get", {"taskId": out["taskId"]})
        self.assertEqual(got["status"], "completed")
        self.assertEqual(got["result"]["structuredContent"], {"ok": True})
        self.assertEqual(self.engine._mcp_method(self.key, self.uenv, "tasks/cancel", {"taskId": out["taskId"]}),
                         {"resultType": "complete"})
        self.assertEqual(self.engine._mcp_method(self.key, self.uenv, "tasks/get", {"taskId": out["taskId"]})[
            "status"], "completed", "a terminal task stays terminal")


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestEvents(_Base):

    def setUp(self):
        super().setUp()
        self.beta(True)

    def test_poll_returns_created_record_ids(self):
        sub = self.call("odoo_events_subscribe", {"model": "res.partner", "trigger": "create",
                                                  "domain": [["name", "like", "T EV"]]})["structuredContent"]
        self.assertTrue(sub["subscription_id"])
        p = self.partners(2, prefix="T EV")
        self.partners(1, prefix="T other")
        out = self.call("odoo_events_poll", {})["structuredContent"]
        self.assertEqual(sorted(out["ids"]), sorted(p.ids))
        self.assertEqual({e["kind"] for e in out["events"]}, {"create"})
        self.assertEqual(self.call("odoo_events_poll", {})["structuredContent"]["ids"], [], "delivered once")

    def test_state_trigger_and_scope(self):
        p = self.partners(1, prefix="T ST")
        self.call("odoo_events_subscribe", {"model": "res.partner", "trigger": "state", "state_field": "type",
                                            "state_value": "invoice", "domain": [["name", "like", "T ST"]]})
        self.assertEqual(self.call("odoo_events_poll", {})["structuredContent"]["ids"], [])
        p.type = "invoice"
        out = self.call("odoo_events_poll", {})["structuredContent"]
        self.assertEqual(out["ids"], p.ids)
        self.assertEqual(out["events"][0]["value"], "invoice")
        self.assertEqual(self.call("odoo_events_poll", {})["structuredContent"]["ids"], [])
        with self.assertRaises(McpForbidden):
            self.call("odoo_events_subscribe", {"model": "res.users"})

    def test_webhook_delivery_through_the_connector(self):
        sub = self.env["mn.mcp.event.sub"].create({
            "name": "T hook", "api_key_id": self.key.id, "model_name": "res.partner", "trigger": "create",
            "domain": "[('name', 'like', 'T WH')]", "delivery": "webhook", "webhook_url": "https://example.invalid/x"})
        p = self.partners(2, prefix="T WH")
        with patch.object(type(self.env["mn.mcp.connector"]), "_mcp_call",
                          return_value={"ok": True, "status": 200, "simulated": True}) as call:
            sent = self.env["mn.mcp.event.sub"]._cron_scan_deliver()
        self.assertGreaterEqual(sent, 2)
        payload = [c for c in call.call_args_list if c[0][1] == "https://example.invalid/x"][0][0][2]
        self.assertEqual(sorted(e["res_id"] for e in payload["events"]), sorted(p.ids))
        self.assertTrue(all(sub.event_ids.mapped("delivered")))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestTasksWire(HttpCase):
    """The Tasks extension over /mn_mcp: discover advertises it, tools/call returns a task, tasks/get polls it."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env["ir.config_parameter"].sudo().set_bool("mn_mcp.beta", True)
        cls.env["ir.config_parameter"].sudo().set_int("mn_mcp.task_threshold", 2)
        cls.key = cls.env["mn.mcp.api_key"].create({
            "name": "T wire", "user_id": cls.env.ref("base.user_admin").id, "allowed_models": "res.partner",
            "perm_read": True, "perm_write": True})

    def rpc(self, method, params=None):
        res = self.url_open("/mn_mcp", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                        "params": params or {}}),
                            headers={"Content-Type": "application/json", "Authorization": "Bearer %s" % self.key.token})
        body = res.json()
        return body.get("result", body)

    def test_wire(self):
        found = self.rpc("server/discover")
        self.assertIn(TASK_EXT, found["capabilities"]["extensions"])
        p = self.env["res.partner"].create([{"name": "T wire %s" % i} for i in range(3)])
        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", CAPS: {"extensions": {TASK_EXT: {}}}}
        out = self.rpc("tools/call", {"name": "odoo_write", "_meta": meta, "arguments": {
            "model": "res.partner", "ids": p.ids, "values": {"comment": "wire"}}})
        self.assertEqual(out["resultType"], "task")
        got = self.rpc("tasks/get", {"taskId": out["taskId"], "_meta": meta})
        self.assertEqual(got["status"], "working")
        self.env["mn.mcp.task"]._cron_run()
        got = self.rpc("tasks/get", {"taskId": out["taskId"], "_meta": meta})
        self.assertEqual(got["status"], "completed")
        self.assertEqual(got["result"]["structuredContent"], {"ok": True})
        unknown = self.rpc("tasks/get", {"taskId": "nope", "_meta": meta})
        self.assertIn("error", unknown)
        self.assertIn("error", self.rpc("tasks/list", {"_meta": meta}))
