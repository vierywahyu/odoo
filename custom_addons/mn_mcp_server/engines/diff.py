"""Change journal + undo planner for the MCP server (plan §A.2 wedge 2, §3).

Pure Python, stdlib only, no Odoo import, deterministic.

Value normalisation (``normalize``):
- None, False, "" and [] are all "empty" and equal to each other; stored as
  False except for list values, which stay [] so an x2many restore writes [].
- 0 and 0.0 are real values, never empty.
- A many2one read pair ``[id, "name"]`` becomes ``id``.
- An x2many id list is compared and stored as a sorted list of unique ids.
- Bookkeeping fields (id, write_date, write_uid, create_date, create_uid,
  __last_update, display_name) are never captured.
"""

IGNORED_FIELDS = frozenset({
    "id", "write_date", "write_uid", "create_date", "create_uid",
    "__last_update", "display_name",
})


def _is_m2o_pair(value):
    return (isinstance(value, (list, tuple)) and len(value) == 2
            and isinstance(value[0], int) and not isinstance(value[0], bool)
            and isinstance(value[1], str))


def normalize(value):
    if value is None or value is False or value == "":
        return False
    if _is_m2o_pair(value):
        return value[0]
    if isinstance(value, (list, tuple, set, frozenset)):
        try:
            return sorted(set(value))
        except TypeError:
            return list(value)
    return value


def _empty(value):
    return value is False or value == []


def same(a, b):
    a, b = normalize(a), normalize(b)
    if _empty(a) and _empty(b):
        return True
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return a == b


def capture(before, after):
    """Return {field: [old, new]} for every changed field (normalised values)."""
    before = before or {}
    after = after or {}
    changes = {}
    for name in sorted(set(before) | set(after)):
        if name in IGNORED_FIELDS:
            continue
        if name not in after:
            continue  # field not written: nothing known about its new value
        old, new = before.get(name), after.get(name)
        if same(old, new):
            continue
        changes[name] = [normalize(old), normalize(new)]
    return changes


def _has_active(entry):
    if "has_active" in entry:
        return bool(entry["has_active"])
    return "active" in (entry.get("snapshot") or {})


def plan_undo(entries, current_state):
    """Build an undo plan for journal ``entries`` (one record or a whole session).

    ``current_state`` maps (model, res_id) -> {exists, write_date, locked,
    last_writer_is_ai, edited_since}. ``edited_since`` (optional) is the caller's own verdict that a journaled
    field no longer holds the value the AI wrote (write_date has one-second precision and one transaction
    shares one timestamp, so a value check catches what the timestamp cannot). Returns {"ok": True, "steps": [...]} with steps in
    reverse chronological order, or {"ok": False, "refusals": [...]}: the whole
    plan refuses when any record is refused.
    """
    ordered = sorted(entries, key=lambda e: e["seq"])
    records = {}
    for entry in ordered:
        key = (entry["model"], entry["res_id"])
        records.setdefault(key, []).append(entry)

    steps, refusals = [], []

    def refuse(key, reason):
        refusals.append({"model": key[0], "res_id": key[1], "reason_key": reason})

    for key, rows in records.items():
        first, last = rows[0], rows[-1]
        created = first["op"] == "create"
        deleted = last["op"] == "unlink"
        if created and deleted:
            continue  # created and removed inside the journal: nothing to undo
        if any(r["op"] not in ("create", "write", "unlink") for r in rows):
            refuse(key, "unknown_operation")
            continue

        state = current_state.get(key) or {}
        if not state.get("exists"):
            refuse(key, "deleted_by_other")
            continue
        if state.get("locked"):
            refuse(key, "locked")
            continue
        expected = last.get("write_date_after")
        current = state.get("write_date")
        if state.get("edited_since") and not state.get("last_writer_is_ai"):
            refuse(key, "edited_since")
            continue
        if (expected is not None and current is not None and current > expected
                and not state.get("last_writer_is_ai")):
            refuse(key, "edited_since")
            continue

        if created:
            steps.append({"seq": last["seq"], "op": "unlink", "model": key[0],
                          "res_id": key[1], "values": {}})
            continue

        # Collapse writes: earliest old value per field, latest new value.
        earliest, latest = {}, {}
        for row in rows:
            for name, (old, new) in sorted((row.get("changes") or {}).items()):
                earliest.setdefault(name, old)
                latest[name] = new
        values = {name: earliest[name] for name in sorted(earliest)
                  if deleted or not same(earliest[name], latest[name])}

        if deleted:
            if not last.get("snapshot") or not _has_active(last):
                refuse(key, "restore_needs_active")
                continue
            values = {name: v for name, v in values.items() if name != "active"}
            values["active"] = True
            steps.append({"seq": last["seq"], "op": "restore", "model": key[0],
                          "res_id": key[1], "values": values})
        elif values:
            steps.append({"seq": last["seq"], "op": "write", "model": key[0],
                          "res_id": key[1], "values": values})

    if refusals:
        refusals.sort(key=lambda r: (r["model"], str(r["res_id"]), r["reason_key"]))
        return {"ok": False, "refusals": refusals}
    steps.sort(key=lambda s: s["seq"], reverse=True)
    return {"ok": True, "steps": steps}
