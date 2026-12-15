# -*- coding: utf-8 -*-
"""Tamper-evident SHA-256 chain (no Odoo import).

    canonical(payload)            -> str   canonical JSON (sorted keys, no spaces, datetimes to the second)
    link_hash(prev_hash, payload) -> str   sha256(prev_hash + canonical(payload)) as 64 hex chars
    chain(payloads, prev=GENESIS) -> [hash, ...]
    verify(rows, genesis=GENESIS, anchored=False)
                                  -> {"ok": bool, "checked": n, "first_broken_seq": seq|None, "reason": str}

``rows`` are dicts ``{"seq": int, "payload": <canonical str or dict>, "prev_hash": str, "hash": str}`` in seq order.
A row is broken when its stored hash is not the recomputed one, or when its ``prev_hash`` is not the hash of the row
before it. ``anchored=True`` trusts the FIRST row's ``prev_hash`` as the anchor (the chain after a retention purge
starts at the oldest surviving row, whose predecessor is gone).
"""
import hashlib
import json
from datetime import date, datetime

GENESIS = "0" * 64


def _default(value):
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat(sep=" ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def canonical(payload):
    """Canonical JSON text of ``payload``. A string is assumed to be canonical already."""
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_default)


def link_hash(prev_hash, payload):
    return hashlib.sha256(((prev_hash or GENESIS) + canonical(payload)).encode("utf-8")).hexdigest()


def chain(payloads, prev=GENESIS):
    out = []
    for payload in payloads:
        prev = link_hash(prev, payload)
        out.append(prev)
    return out


def verify(rows, genesis=GENESIS, anchored=False):
    prev = None
    checked = 0
    for row in rows:
        checked += 1
        if prev is None:
            expected_prev = (row.get("prev_hash") or genesis) if anchored else genesis
        else:
            expected_prev = prev
        if (row.get("prev_hash") or genesis) != expected_prev:
            return {"ok": False, "checked": checked, "first_broken_seq": row.get("seq"), "reason": "prev_hash"}
        if link_hash(row.get("prev_hash") or genesis, row.get("payload")) != row.get("hash"):
            return {"ok": False, "checked": checked, "first_broken_seq": row.get("seq"), "reason": "hash"}
        prev = row.get("hash")
    return {"ok": True, "checked": checked, "first_broken_seq": None, "reason": ""}
