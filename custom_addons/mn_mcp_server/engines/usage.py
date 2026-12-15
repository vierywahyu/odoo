"""Token estimation, usage rollups and budgets (wedge 6, lane L5).

Pure Python, stdlib only, no Odoo import. Estimates only: no tokenizer is shipped,
so figures are labelled "estimated" in the UI.

Relation to ``engines/tokens.py`` (foundation, unchanged): ``tokens.estimate`` is THE figure written on every audit
row (``mn.mcp.audit.est_tokens``) and counted by budgets, so every screen sums the same number. ``estimate_tokens``
here is a script-aware variant (Arabic / CJK cost more) kept for comparison and tests; ``tokens.estimate`` and
``tokens.size_bytes`` keep their names and values.

Days: ``rollup(..., tz="Asia/Riyadh")`` buckets by the local calendar day of that zone (the company's day); without
``tz`` the day is UTC.

Usage row (dict): key, tool, user, client, company, ts (epoch seconds | ISO str |
datetime | date), latency_ms, ok (bool) or status, bytes_out (or bytes), est_tokens
(computed from ``text`` when missing).
"""
import datetime as _dt
import json
import math

try:
    from zoneinfo import ZoneInfo as _Zone
except ImportError:  # pragma: no cover
    _Zone = None

# Weights in tokens per character (baseline chars/4).
W_BASE = 0.25
W_PUNCT = 0.5        # JSON punctuation tends to be its own token
W_DIGIT = 0.34       # digits split into groups of ~3
W_SPACE = 0.1
W_ARABIC = 0.6       # Arabic script tokenises far worse than English
W_CJK = 1.0
W_OTHER = 0.5        # other non-ASCII
JSON_PUNCT = frozenset('{}[]:,"')

STATE_OK, STATE_WARN, STATE_BLOCK = "ok", "warn", "block"


def _char_weight(ch):
    o = ord(ch)
    if o < 128:
        if ch in JSON_PUNCT:
            return W_PUNCT
        if ch.isdigit():
            return W_DIGIT
        if ch.isspace():
            return W_SPACE
        return W_BASE
    if 0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F or 0x08A0 <= o <= 0x08FF or 0xFB50 <= o <= 0xFEFF:
        return W_ARABIC
    if 0x3040 <= o <= 0x30FF or 0x4E00 <= o <= 0x9FFF or 0xAC00 <= o <= 0xD7AF:
        return W_CJK
    return W_OTHER


def estimate_tokens(value):
    """Estimated tokens for a string, or any JSON-able value (encoded compactly,
    non-ASCII kept). Empty -> 0, otherwise at least 1."""
    if value is None:
        return 0
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    if not value:
        return 0
    return max(1, int(math.ceil(sum(_char_weight(c) for c in value))))


def estimate_naive(value):
    """The plain chars/4 baseline, for comparison."""
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return int(math.ceil(len(value) / 4.0))


def percentile(values, pct):
    """Nearest-rank percentile (pct 0..100). Empty -> None."""
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    if pct <= 0:
        return vals[0]
    rank = int(math.ceil(pct / 100.0 * len(vals)))
    return vals[min(max(rank, 1), len(vals)) - 1]


def _zone(tz):
    if not tz or tz == "UTC" or _Zone is None:
        return _dt.timezone.utc
    try:
        return _Zone(tz)
    except Exception:  # noqa: BLE001 - an unknown zone name falls back to UTC
        return _dt.timezone.utc


def _day(ts, tz=None):
    """ISO day of ``ts`` in zone ``tz`` (naive datetimes are UTC, as Odoo stores them)."""
    if ts is None:
        return None
    if isinstance(ts, _dt.datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=_dt.timezone.utc)
        return ts.astimezone(_zone(tz)).date().isoformat()
    if isinstance(ts, _dt.date):
        return ts.isoformat()
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        return _day(_dt.datetime.fromtimestamp(ts, _dt.timezone.utc), tz)
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return _day(_dt.datetime.fromisoformat(s.replace(" ", "T", 1)), tz)
    except ValueError:
        return s[:10]


def period_start(now_utc, period, tz=None):
    """UTC start (naive) of the current ``period`` ("day" | "month") in zone ``tz``, and its key ("2026-12-06" or
    "2026-12"). ``now_utc`` is a naive UTC datetime (Odoo's convention)."""
    zone = _zone(tz)
    local = now_utc.replace(tzinfo=_dt.timezone.utc).astimezone(zone)
    start = local.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "month":
        start = start.replace(day=1)
        key = start.strftime("%Y-%m")
    else:
        key = start.strftime("%Y-%m-%d")
    if _Zone is not None and zone is not _dt.timezone.utc:
        start = start.replace(tzinfo=zone)  # re-resolve the offset of midnight itself (DST)
    return start.astimezone(_dt.timezone.utc).replace(tzinfo=None), key


def _ok(row):
    if "ok" in row:
        return bool(row["ok"])
    return (row.get("status") or "ok").lower() in ("ok", "success", "done", "complete")


def _dim(row, name, tz=None):
    if name == "day":
        return _day(row.get("ts", row.get("day")), tz)
    return row.get(name)


def rollup(rows, by=("key", "tool", "day"), tz=None):
    """Group ``rows`` by the dimensions in ``by`` (any row key; ``day`` is derived
    from ``ts`` in zone ``tz``, UTC by default). Returns a list of dicts sorted by the group key, each with
    the dimension values plus calls, errors, error_rate, p50_ms, p95_ms, max_ms,
    bytes, est_tokens."""
    if isinstance(by, str):
        by = (by,)
    groups = {}
    for row in rows:
        k = tuple(_dim(row, d, tz) for d in by)
        g = groups.get(k)
        if g is None:
            g = groups[k] = {"calls": 0, "errors": 0, "lat": [], "bytes": 0, "tok": 0}
        g["calls"] += 1
        if not _ok(row):
            g["errors"] += 1
        lat = row.get("latency_ms", row.get("duration_ms"))
        if lat is not None:
            g["lat"].append(float(lat))
        g["bytes"] += int(row.get("bytes_out", row.get("bytes")) or 0)
        tok = row.get("est_tokens")
        if tok is None and row.get("text") is not None:
            tok = estimate_tokens(row["text"])
        g["tok"] += int(tok or 0)
    out = []
    for k in sorted(groups, key=lambda t: tuple((v is None, str(v)) for v in t)):
        g = groups[k]
        rec = dict(zip(by, k))
        rec.update({
            "calls": g["calls"],
            "errors": g["errors"],
            "error_rate": round(g["errors"] / g["calls"], 4) if g["calls"] else 0.0,
            "p50_ms": percentile(g["lat"], 50),
            "p95_ms": percentile(g["lat"], 95),
            "max_ms": max(g["lat"]) if g["lat"] else None,
            "bytes": g["bytes"],
            "est_tokens": g["tok"],
        })
        out.append(rec)
    return out


def budget_state(used, cap, warn_pct=80):
    """'ok' | 'warn' | 'block'. No cap (None / 0 / negative) never blocks.
    ``warn_pct`` 0..100; warn when used >= cap * warn_pct / 100, block when used >= cap."""
    if not cap or cap <= 0:
        return STATE_OK
    used = used or 0
    if used >= cap:
        return STATE_BLOCK
    if warn_pct is not None and used >= cap * float(warn_pct) / 100.0:
        return STATE_WARN
    return STATE_OK


def would_exceed(used, cap, next_cost):
    """True when spending ``next_cost`` more would cross the cap (pre-check)."""
    return bool(cap and cap > 0 and (used or 0) + (next_cost or 0) > cap)
