"""Lane L2 (shield): audit export targets (OTLP / Splunk HEC / webhook) through the connector simulator, the cursor on
the audit id, the write-only secret. No demo dependency (the cursor starts after every existing row)."""
import hashlib
import hmac
import json
from unittest.mock import patch

from odoo.exceptions import AccessError
from odoo.tests import tagged

from .common import McpCase


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestShieldExport(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env["ir.config_parameter"].sudo().set_bool("mn_mcp.external_calls", False)
        cls.key = cls.key_for(cls.users["user"])
        cls.Audit = cls.env["mn.mcp.audit"]
        cls.Target = cls.env["mn.mcp.export.target"]

    def _target(self, **vals):
        last = self.Audit.sudo().search([], order="id desc", limit=1).id or 0
        data = {"name": "T target %s" % vals.get("kind", "otlp"), "kind": "otlp",
                "endpoint": "https://collector.test.invalid/v1/traces", "secret": "s3cr3t-token",
                "batch_rows": 2, "last_audit_id": last}
        data.update(vals)
        return self.Target.create(data)

    def _rows(self, n=5, **kw):
        return self.Audit.concat(*[self.Audit.log(api_key_id=self.key.id, method="tools/call", status="ok",
                                                  tool_name="odoo_search", latency_ms=10 + i, **kw)
                                   for i in range(n)])

    def _capture(self, ok=True):
        calls = []
        Connector = type(self.env["mn.mcp.connector"])
        original = Connector._mcp_call

        def fake(this, kind, url, payload=None, headers=None, timeout=4, method="POST"):
            res = original(this, kind, url, payload=payload, headers=headers, timeout=timeout, method=method)
            calls.append({"kind": kind, "url": url, "payload": payload, "headers": dict(headers or {}), "res": res})
            if not ok:
                return dict(res, ok=False, error="HTTP 503", status=503)
            return res
        return calls, patch.object(Connector, "_mcp_call", fake)

    # ------------------------------------------------------------------ OTLP
    def test_otlp_batches_through_the_simulator_and_cursor_advances(self):
        target = self._target()
        rows = self._rows(5)
        calls, ctx = self._capture()
        with ctx:
            res = target._mcp_export_once()
        self.assertEqual((res["rows"], res["ok"], res["simulated"]), (5, True, True))
        self.assertEqual(len(calls), 3)  # 2 + 2 + 1 rows per round
        self.assertTrue(all(c["res"]["simulated"] for c in calls))
        self.assertEqual(calls[0]["kind"], "export_otlp")
        self.assertEqual(calls[0]["headers"]["Authorization"], "Bearer s3cr3t-token")
        spans = [s for c in calls for s in c["payload"]["resourceSpans"][0]["scopeSpans"][0]["spans"]]
        self.assertEqual(len(spans), 5)
        self.assertEqual(spans[0]["name"], "tools/call odoo_search")
        attrs = {a["key"]: a["value"] for a in spans[0]["attributes"]}
        self.assertEqual(attrs["odoo.audit.id"], {"intValue": str(rows[0].id)})
        self.assertEqual(attrs["odoo.audit.chain_hash"], {"stringValue": rows[0].row_hash})
        self.assertEqual(target.last_audit_id, rows[-1].id)
        self.assertEqual((target.sent_rows, target.sent_batches, target.last_status), (5, 3, "simulated"))
        # nothing new: nothing sent, cursor kept
        calls2, ctx2 = self._capture()
        with ctx2:
            res = target._mcp_export_once()
        self.assertEqual((res["rows"], len(calls2), target.last_audit_id), (0, 0, rows[-1].id))
        # one new row: only that one goes
        more = self._rows(1)
        with ctx2:
            target._mcp_export_once()
        self.assertEqual(target.last_audit_id, more.id)
        self.assertEqual(target.sent_rows, 6)

    def test_failed_batch_keeps_the_cursor(self):
        target = self._target()
        start = target.last_audit_id
        self._rows(3)
        calls, ctx = self._capture(ok=False)
        with ctx:
            res = target._mcp_export_once()
        self.assertFalse(res["ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual((target.last_audit_id, target.last_status), (start, "failed"))
        self.assertIn("503", target.last_error)

    def test_filter_limits_the_rows(self):
        target = self._target(filter_domain="[('status', '!=', 'ok')]", otlp_signal="logs", batch_rows=50)
        self._rows(2)
        bad = self.Audit.log(api_key_id=self.key.id, method="tools/call", status="forbidden", error_msg="out")
        calls, ctx = self._capture()
        with ctx:
            res = target._mcp_export_once()
        self.assertEqual(res["rows"], 1)
        logs = calls[0]["payload"]["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["severityText"], "ERROR")
        self.assertEqual(target.last_audit_id, bad.id)

    # ------------------------------------------------------------------ HEC and webhook
    def test_splunk_hec_body_is_concatenated_events(self):
        target = self._target(kind="splunk_hec", endpoint="https://splunk.test.invalid/services/collector/event",
                              batch_rows=10)
        rows = self._rows(3)
        calls, ctx = self._capture()
        with ctx:
            target._mcp_export_once()
        self.assertEqual(len(calls), 1)
        body = calls[0]["payload"]
        self.assertIsInstance(body, str)
        self.assertEqual(body.count('"sourcetype":"_json"'), 3)
        self.assertEqual(calls[0]["headers"]["Authorization"], "Splunk s3cr3t-token")
        self.assertEqual(target.last_audit_id, rows[-1].id)

    def test_webhook_body_is_signed(self):
        target = self._target(kind="webhook", endpoint="https://hooks.test.invalid/mcp", batch_rows=10)
        self._rows(2)
        calls, ctx = self._capture()
        with ctx:
            target._mcp_export_once()
        body = calls[0]["payload"]
        self.assertEqual(len(json.loads(body)["events"]), 2)
        expected = hmac.new(b"s3cr3t-token", body.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(calls[0]["headers"]["X-Mcp-Signature"], "sha256=" + expected)

    def test_send_test_does_not_move_the_cursor(self):
        target = self._target()
        start = target.last_audit_id
        self._rows(2)
        calls, ctx = self._capture()
        with ctx:
            action = target.action_mcp_send_test()
        self.assertEqual(len(calls), 1)
        self.assertEqual(action["tag"], "display_notification")
        self.assertIn("simulator", action["params"]["message"])
        self.assertEqual(target.last_audit_id, start)

    def test_cron_runs_every_active_target(self):
        a, b = self._target(name="T a"), self._target(name="T b", active=False)
        rows = self._rows(1)
        with self._capture()[1]:
            self.Target._cron_export()
        self.assertEqual(a.last_audit_id, rows.id)
        self.assertNotEqual(b.last_audit_id, rows.id)

    # ------------------------------------------------------------------ secret
    def test_secret_is_write_only(self):
        target = self._target()
        for role in ("manager", "auditor"):
            T = self.Target.with_user(self.users[role])
            row = T.browse(target.id).read(["secret", "has_secret"])[0]
            self.assertFalse(row["secret"], role)
            self.assertTrue(row["has_secret"], role)
            self.assertNotIn("secret_store", T.fields_get(), role)
            with self.assertRaises(AccessError):
                T.browse(target.id).read(["secret_store"])
            self.assertNotIn("s3cr3t", json.dumps(T.browse(target.id).read(), default=str), role)
        self.assertEqual(target._mcp_secret(), "s3cr3t-token")
        target.with_user(self.users["manager"]).secret = "rotated"
        self.assertEqual(target._mcp_secret(), "rotated")
        self.assertNotIn("s3cr3t", json.dumps({"s": target.last_error, "b": target.last_status}))

    def test_auditor_cannot_change_targets(self):
        target = self._target()
        with self.assertRaises(AccessError):
            target.with_user(self.users["auditor"]).write({"endpoint": "https://x.test.invalid"})
        self.assertFalse(self.Target.with_user(self.users["user"]).has_access("read"))
