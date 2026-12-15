"""Pure engine engines/otlp.py (lane L2 shield): unit tests with hand-computed values."""
import json
import os

from odoo.tests import BaseCase, tagged

from ..engines import otlp

TP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


def _attrs(lst):
    return {a["key"]: a["value"] for a in lst}


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestTraceparent(BaseCase):
    def test_parse(self):
        p = otlp.parse_traceparent(TP)
        self.assertEqual(p["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertEqual(p["span_id"], "00f067aa0ba902b7")
        self.assertTrue(p["sampled"])

    def test_invalid(self):
        for bad in (None, "", "garbage", TP.upper(), "ff" + TP[2:],
                    "00-" + "0" * 32 + "-00f067aa0ba902b7-01",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-" + "0" * 16 + "-01", TP + "-extra"):
            self.assertIsNone(otlp.parse_traceparent(bad), bad)

    def test_future_version_extra_ok(self):
        self.assertIsNotNone(otlp.parse_traceparent("01" + TP[2:] + "-x"))

    def test_roundtrip(self):
        p = otlp.parse_traceparent(TP)
        self.assertEqual(otlp.format_traceparent(p["trace_id"], p["span_id"], p["sampled"]), TP)
        self.assertTrue(otlp.format_traceparent("a" * 32, "b" * 16, False).endswith("-00"))
        with self.assertRaises(ValueError):
            otlp.format_traceparent("0" * 32, "b" * 16)
        with self.assertRaises(ValueError):
            otlp.format_traceparent("xyz", "b" * 16)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestTime(BaseCase):
    def test_conversions(self):
        self.assertEqual(otlp.to_unix_nano(1), 10**9)
        self.assertEqual(otlp.to_unix_nano("1970-01-01T00:00:01Z"), 10**9)
        self.assertEqual(otlp.to_unix_nano("1970-01-01T02:00:01+02:00"), 10**9)
        self.assertEqual(otlp.to_unix_nano("2026-12-06T10:00:00.5Z"), 1796551200 * 10**9 + 500_000_000)
        self.assertEqual(otlp.to_unix_nano(1.5), 1_500_000_000)


ROW_OK = {"id": 7, "ts": "2026-12-06T10:00:00Z", "duration_ms": 12.5, "method": "tools/call",
          "tool": "odoo_search_read", "model": "res.partner", "user": 2, "key": "k1", "client": "claude",
          "session_id": "s1", "request_id": 3, "ok": True, "bytes_out": 900, "est_tokens": 230,
          "traceparent": TP}
ROW_ERR = {"id": 8, "ts": 1796551200.0, "duration_ms": 3, "tool": "odoo_write", "status": "denied",
           "error": "approval required"}


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestSpans(BaseCase):
    def test_span_shape(self):
        s = otlp.row_to_span(ROW_OK)
        self.assertEqual(s["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertEqual(s["parentSpanId"], "00f067aa0ba902b7")
        self.assertRegex(s["spanId"], r"^[0-9a-f]{16}$")
        self.assertEqual(s["name"], "tools/call odoo_search_read")
        self.assertEqual(s["kind"], 2)
        self.assertIsInstance(s["startTimeUnixNano"], str)
        self.assertEqual(int(s["endTimeUnixNano"]) - int(s["startTimeUnixNano"]), 12_500_000)
        a = _attrs(s["attributes"])
        self.assertEqual(a["mcp.method.name"], {"stringValue": "tools/call"})
        self.assertEqual(a["mcp.tool.name"], {"stringValue": "odoo_search_read"})
        self.assertEqual(a["gen_ai.tool.name"], {"stringValue": "odoo_search_read"})
        self.assertEqual(a["gen_ai.operation.name"], {"stringValue": "execute_tool"})
        self.assertEqual(a["odoo.response.bytes"], {"intValue": "900"})
        self.assertEqual(s["status"], {"code": 1})

    def test_error_and_derived_ids(self):
        s = otlp.row_to_span(ROW_ERR)
        self.assertEqual(s["status"]["code"], 2)
        self.assertEqual(s["status"]["message"], "approval required")
        self.assertNotIn("parentSpanId", s)
        self.assertRegex(s["traceId"], r"^[0-9a-f]{32}$")
        self.assertEqual(s["traceId"], otlp.row_to_span(ROW_ERR)["traceId"])  # stable
        self.assertEqual(_attrs(s["attributes"])["error.type"], {"stringValue": "denied"})
        self.assertEqual(s["name"], "tools/call odoo_write")

    def test_payload_json(self):
        p = otlp.spans_payload([ROW_OK, ROW_ERR], {"deployment.environment": "test"})
        txt = json.dumps(p)
        rs = json.loads(txt)["resourceSpans"][0]
        self.assertEqual(len(rs["scopeSpans"][0]["spans"]), 2)
        self.assertEqual(rs["scopeSpans"][0]["scope"]["name"], "mn_mcp_server")
        self.assertIn("service.name", _attrs(rs["resource"]["attributes"]))

    def test_logs(self):
        p = otlp.logs_payload([ROW_OK, ROW_ERR])
        recs = p["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        self.assertEqual(recs[0]["severityNumber"], 9)
        self.assertEqual(recs[1]["severityNumber"], 17)
        self.assertEqual(recs[0]["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertIn("error", recs[1]["body"]["stringValue"])


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestHec(BaseCase):
    def test_event(self):
        e = otlp.hec_event(ROW_OK, host="odoo1", index="mcp")
        self.assertEqual(e["time"], 1796551200.0)
        self.assertEqual(e["host"], "odoo1")
        self.assertEqual(e["index"], "mcp")
        self.assertEqual(e["event"]["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertTrue(e["event"]["ok"])
        body = otlp.hec_body([e, otlp.hec_event(ROW_ERR)])
        self.assertEqual(body.count('"event"'), 2)
        self.assertFalse(body.startswith("["))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestBatching(BaseCase):
    def test_batch_by_size(self):
        items = [{"x": "a" * 100} for _ in range(10)]
        batches = otlp.batch_by_size(items, max_bytes=350)
        self.assertEqual(sum(len(b) for b in batches), 10)
        for b in batches:
            self.assertLessEqual(len(json.dumps(b, separators=(",", ":"))), 350 + len(b))
        self.assertEqual(len(otlp.batch_by_size(items, max_items=3)), 4)
        self.assertEqual(otlp.batch_by_size([], 100), [])

    def test_oversize_alone(self):
        batches = otlp.batch_by_size([{"x": "a" * 1000}, {"y": 1}], max_bytes=100)
        self.assertEqual([len(b) for b in batches], [1, 1])

    def test_export(self):
        rows = [dict(ROW_ERR, id=i) for i in range(40)]
        out = otlp.export_batches(rows, "spans", max_bytes=4000)
        self.assertGreater(len(out), 1)
        n = sum(len(p["resourceSpans"][0]["scopeSpans"][0]["spans"]) for p in out)
        self.assertEqual(n, 40)
        for p in out:
            self.assertLessEqual(len(json.dumps(p, separators=(",", ":"))), 4000)
        logs = otlp.export_batches(rows, "logs", max_items=10)
        self.assertEqual(len(logs), 4)
        hec = otlp.export_batches(rows, "hec", max_bytes=2000)
        self.assertTrue(all(isinstance(b, str) for b in hec))


