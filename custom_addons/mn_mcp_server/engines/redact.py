"""PII redaction for MCP responses (pure Python, no Odoo import). Lane L2 (shield).

Rules are plain dicts::

    {"name": "iban_mask",          # optional; defaults to the pattern key
     "pattern": "iban",            # a built-in key (see PATTERNS) ...
     "regex": r"PRJ-\\d{6}",       # ... or a custom regex (one of the two, or none with "fields")
     "action": "mask",             # mask | drop | flag
     "fields": ["vat", "email"]}   # optional: only values under these dict keys

``redact_value(value, rules) -> (new_value, hits)`` walks dicts, lists, tuples and strings.
The input is never mutated. Each hit is ``{"rule", "pattern", "action", "path", "sha256"}``:
the SHA-256 of the canonical matched value, never the raw value.

Actions:
- ``mask``: the match becomes ``•••• 1234`` (last four letters/digits kept; short values become ``••••``).
- ``drop``: a field-scoped rule removes the dict key; anywhere else the match becomes ``[redacted]``.
- ``flag``: the value is unchanged, only the hit is recorded.

A field-scoped rule without ``pattern``/``regex`` matches the whole value under those keys (strings, and
numbers converted to text; booleans and None are never matched). Built-in patterns scan strings; under a
field-scoped rule they also scan numbers. Overlapping matches are resolved by specificity
(iban > card > eg_national_id > ae_emirates_id > sa_national_id > phone > email > ip > custom), so text is
never masked twice. Precedence: whole-value field rules (mask / drop) first; then the stronger action
(drop > mask) wins an overlap, then specificity; ``flag`` rules record hits but never claim text, so rule
order coming from the database cannot let a flag shield a value from a mask.
"""
import copy
import hashlib
import ipaddress
import re

MASK = "••••"
DROPPED = "[redacted]"
ACTIONS = ("mask", "drop", "flag")

# Arabic-Indic (U+0660..0669) and Extended Arabic-Indic / Persian (U+06F0..06F9) digits -> ASCII.
# One character in, one character out: match offsets stay valid on the original string.
_DIGITS = {0x0660 + i: str(i) for i in range(10)}
_DIGITS.update({0x06F0 + i: str(i) for i in range(10)})


def normalise_digits(text):
    return text.translate(_DIGITS)


# ---------------------------------------------------------------- checksums

def luhn_ok(digits):
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(iban):
    s = re.sub(r"[\s-]", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    expected = IBAN_LENGTHS.get(s[:2])
    if expected and len(s) != expected:
        return False
    moved = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in moved)
    return int(num) % 97 == 1


IBAN_LENGTHS = {
    "AE": 23, "SA": 24, "EG": 29, "QA": 29, "KW": 30, "BH": 22, "OM": 23, "JO": 30, "LB": 28, "TR": 26,
    "DE": 22, "FR": 27, "GB": 22, "NL": 18, "BE": 16, "ES": 24, "IT": 27, "PT": 25, "CH": 21, "AT": 20,
    "PL": 28, "IE": 22, "LU": 20, "SE": 24, "DK": 18, "NO": 15, "FI": 18,
}


def sa_id_ok(digits):
    # The Saudi national / iqama ID check (double the digits at even positions from the left, sum the
    # digits) is exactly the Luhn check for a 10-digit number.
    return len(digits) == 10 and digits[0] in "12" and luhn_ok(digits)


_EG_GOVS = {"01", "02", "03", "04", "11", "12", "13", "14", "15", "16", "17", "18", "19", "21", "22", "23",
            "24", "25", "26", "27", "28", "29", "31", "32", "33", "34", "35", "88"}


def eg_id_ok(digits):
    if len(digits) != 14 or digits[0] not in "23":
        return False
    mm, dd = int(digits[3:5]), int(digits[5:7])
    return 1 <= mm <= 12 and 1 <= dd <= 31 and digits[7:9] in _EG_GOVS


def ae_id_ok(digits):
    if len(digits) != 15 or not digits.startswith("784"):
        return False
    year = int(digits[3:7])
    return 1900 <= year <= 2100


def _ip_ok(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- patterns

_NB = r"(?<![\w])"   # no word char before
_NA = r"(?![\w])"    # no word char after

PATTERNS = {
    # key: (regex, validator(compact) or None, rank)
    "iban": (re.compile(_NB + r"[A-Za-z]{2}\d{2}(?:[ \-]?[A-Za-z0-9]{1,4}){3,8}" + _NA), "iban", 10),
    "card": (re.compile(r"(?<![\d\w])\d(?:[ \-]?\d){12,18}(?![\d\w])"), "card", 20),
    "eg_national_id": (re.compile(r"(?<!\d)[23]\d{13}(?!\d)"), "eg", 30),
    "ae_emirates_id": (re.compile(r"(?<!\d)784[ \-]?\d{4}[ \-]?\d{7}[ \-]?\d(?!\d)"), "ae", 40),
    "sa_national_id": (re.compile(r"(?<!\d)[12]\d{9}(?!\d)"), "sa", 50),
    "phone": (re.compile(
        r"(?<![\w+])(?:(?:\+|00)[1-9]\d{0,3}(?:[ .\-]?\(?\d{1,4}\)?){2,6}"
        r"|0(?:5\d|1[0125])[ \-]?\d{3,4}[ \-]?\d{4})(?![\w])"), "phone", 60),
    "email": (re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                         r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![\w])"), None, 70),
    "ip": (re.compile(r"(?<![\w.:])(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w.:])"),
           "ip", 80),
}
CUSTOM_RANK = 90


def _compact(s):
    return re.sub(r"[\s().\-]", "", s)


def _valid(kind, raw):
    c = _compact(raw)
    if kind == "iban":
        return iban_ok(c)
    if kind == "card":
        return 13 <= len(c) <= 19 and c[0] in "23456" and luhn_ok(c) and not eg_id_ok(c)
    if kind == "eg":
        return eg_id_ok(c)
    if kind == "ae":
        return ae_id_ok(c)
    if kind == "sa":
        return sa_id_ok(c)
    if kind == "phone":
        digits = re.sub(r"\D", "", c)
        return 8 <= len(digits) <= 15
    if kind == "ip":
        return any(ch.isdigit() or ch in "abcdefABCDEF" for ch in raw) and _ip_ok(raw)
    return True


def _iban_spans(text):
    """IBAN matches; a greedy match that fails mod-97 is retried with trailing groups dropped."""
    out = []
    for m in PATTERNS["iban"][0].finditer(text):
        raw = m.group(0)
        groups = re.split(r"(?=[ \-])", raw)
        while groups:
            cand = "".join(groups)
            if iban_ok(cand):
                out.append((m.start(), m.start() + len(cand)))
                break
            groups.pop()
    return out


def _find(rule, text):
    """Return [(start, end)] of matches of one rule in a (digit-normalised) text."""
    key = rule.get("pattern")
    if key:
        if key == "iban":
            return _iban_spans(text)
        rx, kind, _rank = PATTERNS[key]
        return [(m.start(), m.end()) for m in rx.finditer(text) if not kind or _valid(kind, m.group(0))]
    if rule.get("_rx") is not None:
        return [(m.start(), m.end()) for m in rule["_rx"].finditer(text) if m.end() > m.start()]
    return [(0, len(text))] if text else []


def canonical(key, raw):
    s = normalise_digits(raw).strip()
    if key in ("iban", "card", "eg_national_id", "ae_emirates_id", "sa_national_id"):
        return _compact(s).upper()
    if key == "phone":
        return re.sub(r"[^\d+]", "", s).replace("+", "00", 1) if s.startswith("+") else re.sub(r"\D", "", s)
    if key == "email":
        return s.lower()
    return s


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def mask_text(raw):
    keep = [c for c in raw if c.isalnum()]
    if len(keep) < 8:
        return MASK
    return MASK + " " + "".join(keep[-4:])


# ---------------------------------------------------------------- rules

def compile_rules(rules):
    """Validate and sort rules; raises ValueError on a bad rule (never echoes values)."""
    out = []
    for i, r in enumerate(rules or ()):
        r = dict(r)
        action = r.get("action", "mask")
        if action not in ACTIONS:
            raise ValueError("unknown action %r" % action)
        key, rx = r.get("pattern"), r.get("regex")
        if key and key not in PATTERNS:
            raise ValueError("unknown pattern key %r" % key)
        if key and rx:
            raise ValueError("rule has both pattern and regex")
        r["_rx"] = re.compile(rx) if rx else None
        if not key and not rx and not r.get("fields"):
            raise ValueError("rule needs a pattern, a regex or fields")
        fields = r.get("fields")
        r["_fields"] = {f.lower() for f in fields} if fields else None
        r["action"] = action
        r["name"] = r.get("name") or key or ("regex" if rx else "field") + ":%d" % i
        rank = PATTERNS[key][2] if key else CUSTOM_RANK
        r["_rank"] = r.get("priority", rank)
        r["_order"] = i
        out.append(r)
    out.sort(key=lambda r: (r["_rank"], r["_order"]))
    return out


def _applicable(rules, field):
    f = field.lower() if isinstance(field, str) else None
    return [r for r in rules if r["_fields"] is None or (f is not None and f in r["_fields"])]


_STRENGTH = {"drop": 0, "mask": 1, "flag": 2}


def _hit(r, raw, path):
    return {"rule": r["name"], "pattern": r.get("pattern") or ("regex" if r["_rx"] is not None else "field"),
            "action": r["action"], "path": path, "sha256": sha256(canonical(r.get("pattern"), raw))}


def _non_overlapping(rules, norm):
    taken = []
    for r in rules:
        for s, e in _find(r, norm):
            if not any(s < te and ts < e for ts, te, _ in taken):
                taken.append((s, e, r))
    return taken


def _redact_text(text, rules, path, hits, field_scoped_drop):
    """Apply rules to one string. Returns (new_text, drop_field: bool).

    Precedence: a whole-value field rule that masks or drops takes the value before any scanning; among
    pattern rules the stronger action wins an overlap (drop > mask), then specificity; flag rules record
    hits but never claim text, so a flag-all policy cannot shield a value from a mask rule.
    """
    whole = [r for r in rules if r["_fields"] is not None and not r.get("pattern") and r["_rx"] is None]
    for r in sorted(whole, key=lambda r: (_STRENGTH[r["action"]], r["_order"])):
        if r["action"] == "flag" or not text:
            continue
        hits.append(_hit(r, text, path))
        if r["action"] == "drop":
            return DROPPED, bool(field_scoped_drop)
        return mask_text(normalise_digits(text)), False
    norm = normalise_digits(text)
    scanners = [r for r in rules if r not in whole]
    claim = sorted((r for r in scanners if r["action"] != "flag"),
                   key=lambda r: (_STRENGTH[r["action"]], r["_rank"], r["_order"]))
    taken = _non_overlapping(claim, norm)
    flagged = _non_overlapping([r for r in rules if r["action"] == "flag"], norm)
    for s, e, r in sorted(taken + flagged, key=lambda t: (t[0], _STRENGTH[t[2]["action"]])):
        hits.append(_hit(r, text[s:e], path))
    if not taken:
        return text, False
    drop_field = False
    pieces, pos = [], 0
    for s, e, r in sorted(taken, key=lambda t: t[0]):
        pieces.append(text[pos:s])
        if r["action"] == "mask":
            pieces.append(mask_text(normalise_digits(text[s:e])))
        else:
            if field_scoped_drop and r["_fields"] is not None:
                drop_field = True
            pieces.append(DROPPED)
        pos = e
    pieces.append(text[pos:])
    return "".join(pieces), drop_field


_REMOVE = object()


def _walk(value, rules, path, field, hits):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            sub = "%s.%s" % (path, k) if path else str(k)
            nv = _walk(v, rules, sub, k, hits)
            if nv is not _REMOVE:
                out[k] = nv
        return out
    if isinstance(value, (list, tuple)):
        items = []
        for i, v in enumerate(value):
            nv = _walk(v, rules, "%s[%d]" % (path, i), field, hits)
            items.append(DROPPED if nv is _REMOVE else nv)
        return type(value)(items) if isinstance(value, tuple) else items
    applicable = _applicable(rules, field)
    if not applicable:
        return copy.deepcopy(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        scoped = [r for r in applicable if r["_fields"] is not None]
        if not scoped:
            return value
        text = str(value)
        new, drop = _redact_text(text, scoped, path, hits, True)
        if drop:
            return _REMOVE
        return value if new == text else new
    if isinstance(value, str):
        new, drop = _redact_text(value, applicable, path, hits, True)
        return _REMOVE if drop else new
    return copy.deepcopy(value)


def redact_value(value, rules, path=""):
    """Redact PII in a nested value. Returns (new_value, hits); the input is never mutated."""
    hits = []
    compiled = compile_rules(rules)
    new = _walk(value, compiled, path, None, hits)
    if new is _REMOVE:
        new = DROPPED
    return new, hits


def default_rules(action="mask"):
    """Every built-in pattern with one action (handy default policy)."""
    return [{"pattern": k, "action": action} for k in PATTERNS]


# ---------------------------------------------------------------- foundation API (kept for callers of the skeleton)

def scan(text, keys=None):
    """``[(key, start, end)]`` of every built-in pattern found in ``text`` (``keys`` limits the patterns)."""
    if not isinstance(text, str) or not text:
        return []
    norm = normalise_digits(text)
    out = []
    for key in PATTERNS:
        if keys is not None and key not in keys:
            continue
        out += [(key, s, e) for s, e in _find({"pattern": key}, norm)]
    return sorted(out, key=lambda h: (h[1], PATTERNS[h[0]][2]))


def mask(text, keys=None, ch="•"):
    """Replace each match by ``ch`` (same length); overlapping matches are masked once. Returns (text, hits)."""
    hits = scan(text, keys)
    if not hits:
        return text, []
    out, last = [], 0
    for _key, start, end in hits:
        if start < last:
            continue
        out.append(text[last:start])
        out.append(ch * (end - start))
        last = end
    out.append(text[last:])
    return "".join(out), hits


def walk(value, fn):
    """``value`` with ``fn`` applied to every string leaf (dicts / lists kept, tuples become lists)."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {k: walk(v, fn) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [walk(v, fn) for v in value]
    return value
