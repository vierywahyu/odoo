"""Audit rows -> OTLP/JSON spans and logs, Splunk HEC events, W3C traceparent (wedge 7).

Pure Python, stdlib only, no Odoo import.

Audit row (dict, every key optional except ``ts``):
    id, ts (epoch seconds float | ISO-8601 str | datetime), duration_ms, method
    (JSON-RPC method, e.g. ``tools/call``), tool, model, operation, user, key, client,
    company, session_id, request_id, protocol_version, ok (bool) | status
    ('ok'|'error'|'denied'...), error, error_type, bytes_out, est_tokens,
    traceparent | trace_id + span_id + parent_span_id, chain_hash.

OTLP JSON encoding rules applied: lowerCamelCase keys, trace/span ids as lowercase
hex (not base64), 64-bit integers (``*UnixNano``, ``intValue``) as decimal strings,
enum values as integers.
"""
import datetime as _dt
import hashlib
import json
import re

SCOPE_NAME = "mn_mcp_server"
SCOPE_VERSION = "20.0"
SERVICE_NAME = "odoo-mcp"

SPAN_KIND_SERVER = 2
STATUS_UNSET, STATUS_OK, STATUS_ERROR = 0, 1, 2
SEV_INFO, SEV_WARN, SEV_ERROR = 9, 13, 17

# Semantic convention keys (OTel GenAI + MCP conventions; isolated on purpose).
ATTR_MCP_METHOD = "mcp.method.name"
ATTR_MCP_TOOL = "mcp.tool.name"          # convenience alias next to gen_ai.tool.name
ATTR_MCP_SESSION = "mcp.session.id"
ATTR_MCP_PROTOCOL = "mcp.protocol.version"
ATTR_GENAI_TOOL = "gen_ai.tool.name"
ATTR_GENAI_OP = "gen_ai.operation.name"
ATTR_GENAI_OUT_TOKENS = "gen_ai.usage.output_tokens"
ATTR_JSONRPC_ID = "jsonrpc.request.id"
ATTR_ERROR_TYPE = "error.type"
ATTR_USER = "enduser.id"
ATTR_CLIENT = "client.name"

_TP_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")


# ---- W3C traceparent --------------------------------------------------------
def parse_traceparent(value):
    """Return ``{version, trace_id, span_id, flags, sampled}`` or None when invalid.
    Version ``ff`` and all-zero ids are invalid; version 00 must have no trailing data."""
    if not isinstance(value, str):
        return None
    m = _TP_RE.match(value.strip())
    if not m:
        return None
    ver, tid, sid, flags, rest = m.groups()
    if ver == "ff" or tid == "0" * 32 or sid == "0" * 16:
        return None
    if ver == "00" and rest:
        return None
    return {"version": ver, "trace_id": tid, "span_id": sid, "flags": flags,
            "sampled": bool(int(flags, 16) & 1)}


def format_traceparent(trace_id, span_id, sampled=True):
    trace_id, span_id = str(trace_id).lower(), str(span_id).lower()
    if not _HEX32.match(trace_id) or trace_id == "0" * 32:
        raise ValueError("trace_id must be 32 lowercase hex, not all zero")
    if not _HEX16.match(span_id) or span_id == "0" * 16:
        raise ValueError("span_id must be 16 lowercase hex, not all zero")
    return "00-%s-%s-%s" % (trace_id, span_id, "01" if sampled else "00")


def derive_id(seed, length=32):
    """Deterministic non-zero hex id (``length`` 32 trace / 16 span) from any seed."""
    h = hashlib.sha256(str(seed).encode("utf-8")).hexdigest()[:length]
    return h if h.strip("0") else ("0" * (length - 1) + "1")


# ---- time -------------------------------------------------------------------
def to_unix_nano(ts):
    """epoch seconds / ISO-8601 (``Z`` or offset; naive = UTC) / datetime -> int nanoseconds."""
    if ts is None:
        return 0
    if isinstance(ts, bool):
        raise TypeError("bad timestamp")
    if isinstance(ts, (int, float)):
        # exact for ints, microsecond-rounded for floats
        return int(ts) * 10**9 if isinstance(ts, int) else int(round(ts * 1e6)) * 1000
    if isinstance(ts, str):
        s = ts.strip().replace(" ", "T", 1)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        ts = _dt.datetime.fromisoformat(s)
    if isinstance(ts, _dt.datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=_dt.timezone.utc)
        delta = ts - _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)
        return (delta.days * 86400 + delta.seconds) * 10**9 + delta.microseconds * 1000
    raise TypeError("bad timestamp %r" % (ts,))


# ---- attributes -------------------------------------------------------------
def any_value(v):
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int):
        return {"intValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if isinstance(v, (list, tuple)):
        return {"arrayValue": {"values": [any_value(x) for x in v]}}
    if isinstance(v, dict):
        return {"kvlistValue": {"values": attributes(v)}}
    return {"stringValue": "" if v is None else str(v)}


def attributes(d):
    """dict -> OTLP KeyValue list, sorted by key, None values dropped."""
    return [{"key": k, "value": any_value(v)} for k, v in sorted(d.items()) if v is not None]


def _ok(row):
    if "ok" in row:
        return bool(row["ok"])
    status = (row.get("status") or "ok").lower()
    return status in ("ok", "held", "success", "done", "complete")


def row_ids(row):
    """(trace_id, span_id, parent_span_id) for a row: traceparent wins, then explicit
    ids, then ids derived from the row id (stable across exports)."""
    tp = parse_traceparent(row.get("traceparent")) if row.get("traceparent") else None
    seed = row.get("id", row.get("ts"))
    trace_id = (tp and tp["trace_id"]) or row.get("trace_id") or derive_id("t:%s" % seed, 32)
    span_id = row.get("span_id") or derive_id("s:%s" % seed, 16)
    parent = row.get("parent_span_id") or (tp and tp["span_id"]) or ""
    if parent == span_id:
        parent = ""
    return trace_id.lower(), span_id.lower(), parent.lower()


def row_attributes(row):
    method = row.get("method") or ("tools/call" if row.get("tool") else None)
    a = {
        ATTR_MCP_METHOD: method,
        ATTR_MCP_SESSION: row.get("session_id"),
        ATTR_MCP_PROTOCOL: row.get("protocol_version"),
        ATTR_JSONRPC_ID: None if row.get("request_id") is None else str(row.get("request_id")),
        ATTR_USER: None if row.get("user") is None else str(row.get("user")),
        ATTR_CLIENT: row.get("client"),
        "odoo.model": row.get("model"),
        "odoo.operation": row.get("operation"),
        "odoo.company": row.get("company"),
        "odoo.api_key": row.get("key"),
        "odoo.audit.id": row.get("id"),
        "odoo.audit.chain_hash": row.get("chain_hash"),
        "odoo.response.bytes": row.get("bytes_out"),
        ATTR_GENAI_OUT_TOKENS: row.get("est_tokens"),
    }
    if row.get("tool"):
        a[ATTR_GENAI_TOOL] = row["tool"]
        a[ATTR_MCP_TOOL] = row["tool"]
        a[ATTR_GENAI_OP] = "execute_tool"
    if not _ok(row):
        a[ATTR_ERROR_TYPE] = row.get("error_type") or row.get("status") or "error"
    return a


def span_name(row):
    method = row.get("method") or ("tools/call" if row.get("tool") else "mcp")
    target = row.get("tool") or row.get("model")
    return "%s %s" % (method, target) if target else method


def row_to_span(row):
    trace_id, span_id, parent = row_ids(row)
    start = to_unix_nano(row.get("ts"))
    end = start + int(round(float(row.get("duration_ms") or 0) * 1e6))
    ok = _ok(row)
    span = {
        "traceId": trace_id,
        "spanId": span_id,
        "name": span_name(row),
        "kind": SPAN_KIND_SERVER,
        "startTimeUnixNano": str(start),
        "endTimeUnixNano": str(end),
        "attributes": attributes(row_attributes(row)),
        "status": {"code": STATUS_OK} if ok else {"code": STATUS_ERROR, "message": str(row.get("error") or "")},
    }
    if parent:
        span["parentSpanId"] = parent
    return span


def row_to_log(row):
    trace_id, span_id, _p = row_ids(row)
    ok = _ok(row)
    t = str(to_unix_nano(row.get("ts")))
    body = "%s %s" % (span_name(row), "ok" if ok else "error: %s" % (row.get("error") or row.get("status") or ""))
    return {
        "timeUnixNano": t,
        "observedTimeUnixNano": t,
        "severityNumber": SEV_INFO if ok else SEV_ERROR,
        "severityText": "INFO" if ok else "ERROR",
        "body": {"stringValue": body.strip()},
        "attributes": attributes(row_attributes(row)),
        "traceId": trace_id,
        "spanId": span_id,
    }


def _resource(resource_attrs):
    attrs = {"service.name": SERVICE_NAME}
    attrs.update(resource_attrs or {})
    return {"attributes": attributes(attrs)}


def _scope():
    return {"name": SCOPE_NAME, "version": SCOPE_VERSION}


def spans_payload(rows, resource_attrs=None):
    """``ExportTraceServiceRequest`` JSON body."""
    return {"resourceSpans": [{
        "resource": _resource(resource_attrs),
        "scopeSpans": [{"scope": _scope(), "spans": [row_to_span(r) for r in rows]}],
    }]}


def logs_payload(rows, resource_attrs=None):
    """``ExportLogsServiceRequest`` JSON body."""
    return {"resourceLogs": [{
        "resource": _resource(resource_attrs),
        "scopeLogs": [{"scope": _scope(), "logRecords": [row_to_log(r) for r in rows]}],
    }]}


# ---- Splunk HEC -------------------------------------------------------------
def hec_event(row, host=None, source="odoo:mcp", sourcetype="_json", index=None):
    """One Splunk HEC event dict (``time`` in epoch seconds with ms precision)."""
    trace_id, span_id, _p = row_ids(row)
    event = {k: v for k, v in sorted(row.items()) if v is not None and k not in ("traceparent",)}
    event["trace_id"], event["span_id"] = trace_id, span_id
    event["ok"] = _ok(row)
    out = {"time": round(to_unix_nano(row.get("ts")) / 1e9, 3), "source": source,
           "sourcetype": sourcetype, "event": event}
    if host:
        out["host"] = host
    if index:
        out["index"] = index
    return out


def hec_body(events):
    """HEC accepts concatenated JSON objects (no array) in one POST body."""
    return "".join(json.dumps(e, sort_keys=True, separators=(",", ":"), default=str) for e in events)


# ---- batching ---------------------------------------------------------------
def _size(item):
    return len(json.dumps(item, separators=(",", ":"), default=str, ensure_ascii=False).encode("utf-8"))


def batch_by_size(items, max_bytes=1_000_000, max_items=None):
    """Split ``items`` into consecutive batches whose JSON-encoded sum stays under
    ``max_bytes`` (and ``max_items``). An item bigger than ``max_bytes`` goes alone."""
    batches, cur, cur_size = [], [], 0
    for it in items:
        s = _size(it) + 1
        if cur and (cur_size + s > max_bytes or (max_items and len(cur) >= max_items)):
            batches.append(cur)
            cur, cur_size = [], 0
        cur.append(it)
        cur_size += s
    if cur:
        batches.append(cur)
    return batches


def export_batches(rows, kind="spans", max_bytes=1_000_000, max_items=None, resource_attrs=None):
    """List of request bodies ready to POST: ``kind`` spans | logs | hec (hec -> strings)."""
    if kind == "hec":
        return [hec_body(b) for b in batch_by_size([hec_event(r) for r in rows], max_bytes, max_items)]
    # leave headroom for the envelope (resource + scope)
    budget = max(1, max_bytes - 512)
    if kind == "spans":
        recs = [row_to_span(r) for r in rows]
        return [{"resourceSpans": [{"resource": _resource(resource_attrs),
                                    "scopeSpans": [{"scope": _scope(), "spans": b}]}]}
                for b in batch_by_size(recs, budget, max_items)]
    recs = [row_to_log(r) for r in rows]
    return [{"resourceLogs": [{"resource": _resource(resource_attrs),
                               "scopeLogs": [{"scope": _scope(), "logRecords": b}]}]}
            for b in batch_by_size(recs, budget, max_items)]
