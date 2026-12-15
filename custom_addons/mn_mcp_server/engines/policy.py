"""Approval policy engine for the MCP server (plan §A.2 wedge 1, §2, §3).

Pure Python, stdlib only, no Odoo import.

Rule dict keys::

    id, sequence, model ('*' = any model), operations (set/list of
    'read','write','create','unlink','method','action'; empty = any),
    min_count (int|None), amount_field (str|None), min_amount (float|None),
    amount_mode ('max' default | 'sum'), company_ids (empty = any),
    team_ids (empty = any), outcome ('allow'|'confirm'|'approver'|'deny'),
    approver_user_ids, approver_group_ids, expiry_minutes (int|None)

Call dict keys::

    model, operation, count, amounts (list of floats; absent/None = unknown),
    company_id, user_id, user_team_ids

Matching: the matching rule with the lowest ``sequence`` wins; at equal
sequence the strictest outcome wins (deny > approver > confirm > allow), then
the lowest id. An amount rule whose amounts are unknown (key absent or None)
matches: unknown amounts fail closed. An empty amounts list never meets a
minimum amount.

Reasons are ``{"key": <stable machine key>, "params": {...}}`` so the Odoo
side translates them.
"""

import hashlib
import json
import math
from dataclasses import dataclass, field

OPERATIONS = ("read", "write", "create", "unlink", "method", "action")
OUTCOMES = ("allow", "confirm", "approver", "deny")
# Higher = stricter; used to break ties at the same sequence.
SEVERITY = {"allow": 0, "confirm": 1, "approver": 2, "deny": 3}
DEFAULT_EXPIRY_MINUTES = 60


@dataclass
class Decision:
    outcome: str
    rule_id: object = None
    reason: dict = field(default_factory=dict)
    expiry_minutes: object = None
    approvers: dict = field(default_factory=lambda: {"user_ids": [], "group_ids": []})

    def as_dict(self):
        return {
            "outcome": self.outcome,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "expiry_minutes": self.expiry_minutes,
            "approvers": self.approvers,
        }


def _reason(key, **params):
    return {"key": key, "params": params}


def _amount_matches(rule, call):
    """Return (matches, amount_seen). Unknown amounts fail closed."""
    min_amount = rule.get("min_amount")
    if not rule.get("amount_field") or min_amount is None:
        return True, None
    amounts = call.get("amounts")
    if amounts is None:
        return True, None  # unknown -> fail closed
    amounts = [float(a) for a in amounts if a is not None]
    if not amounts:
        return False, None
    seen = sum(amounts) if rule.get("amount_mode") == "sum" else max(amounts)
    return seen >= float(min_amount), seen


def rule_matches(rule, call):
    """True when ``rule`` applies to ``call``."""
    model = rule.get("model") or "*"
    if model != "*" and model != call.get("model"):
        return False
    ops = rule.get("operations") or ()
    if ops and call.get("operation") not in ops:
        return False
    min_count = rule.get("min_count")
    if min_count is not None and int(call.get("count") or 0) < int(min_count):
        return False
    companies = rule.get("company_ids") or ()
    if companies and call.get("company_id") not in companies:
        return False
    teams = rule.get("team_ids") or ()
    if teams and not set(teams) & set(call.get("user_team_ids") or ()):
        return False
    ok, _seen = _amount_matches(rule, call)
    return ok


def _sort_key(rule):
    rid = rule.get("id")
    return (
        rule.get("sequence") if rule.get("sequence") is not None else 10,
        -SEVERITY.get(rule.get("outcome"), SEVERITY["deny"]),
        (0, rid) if isinstance(rid, (int, float)) else (1, str(rid)),
    )


def decide(rules, call=None, *args, default="allow", default_expiry=DEFAULT_EXPIRY_MINUTES, **kw):
    """Return the Decision for ``call`` under ``rules``.

    ``default`` is the outcome when no rule matches.

    Foundation compatibility: ``decide(op, model, count, rules=(), confirm=None)`` (first argument a str) still
    runs the skeleton of the foundation and returns its dict (``decide_simple``).
    """
    if isinstance(rules, str):
        return decide_simple(rules, call, *args, **kw)
    if default not in OUTCOMES:
        raise ValueError("unknown default outcome %r" % (default,))
    matching = sorted((r for r in rules if rule_matches(r, call)), key=_sort_key)
    if not matching:
        return Decision(
            outcome=default,
            reason=_reason("no_rule_default", outcome=default),
            expiry_minutes=default_expiry if default in ("confirm", "approver") else None,
        )
    rule = matching[0]
    outcome = rule.get("outcome")
    if outcome not in OUTCOMES:
        return Decision(outcome="deny", rule_id=rule.get("id"),
                        reason=_reason("rule_bad_outcome", outcome=outcome))
    _ok, seen = _amount_matches(rule, call)
    params = {"model": call.get("model"), "operation": call.get("operation"),
              "rule_model": rule.get("model") or "*"}
    if rule.get("min_count") is not None:
        params.update(count=int(call.get("count") or 0), min_count=int(rule["min_count"]))
    if rule.get("amount_field") and rule.get("min_amount") is not None:
        params.update(amount_field=rule["amount_field"], min_amount=float(rule["min_amount"]),
                      amount=seen, amount_unknown=call.get("amounts") is None)
    expiry = None
    if outcome in ("confirm", "approver"):
        expiry = rule.get("expiry_minutes")
        if expiry is None:
            expiry = default_expiry
    decision = Decision(outcome=outcome, rule_id=rule.get("id"),
                        reason=_reason("rule_" + outcome, **params), expiry_minutes=expiry)
    if outcome == "approver":
        requester = call.get("user_id")
        users = sorted({u for u in (rule.get("approver_user_ids") or ()) if u != requester})
        groups = sorted(set(rule.get("approver_group_ids") or ()))
        if not users and not groups:
            # Nobody but the requester could decide: fail closed.
            return Decision(outcome="deny", rule_id=rule.get("id"),
                            reason=_reason("approver_none_available", **params))
        decision.approvers = {"user_ids": users, "group_ids": groups}
    return decision


def can_decide(request_user_id, approver_user_id, approver_ids, approver_group_member):
    """Return (allowed, reason_key). The requester never decides their own request."""
    if approver_user_id is None or request_user_id is None:
        return False, "approver_unknown"
    if approver_user_id == request_user_id:
        return False, "self_approval_forbidden"
    if approver_user_id in set(approver_ids or ()) or bool(approver_group_member):
        return True, "approver_ok"
    return False, "not_an_approver"


def _canon(value):
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("non-finite float in arguments")
        # 1.0 and 1 hash the same (JSON clients send either); others use repr.
        return int(value) if value.is_integer() else value
    if isinstance(value, dict):
        return {str(k): _canon(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canon(v) for v in value]
    if isinstance(value, (set, frozenset)):
        items = [_canon(v) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    raise TypeError("unsupported argument type %s" % type(value).__name__)


def canonical_json(value):
    """Sorted keys, no whitespace, UTF-8 text, shortest-repr floats."""
    return json.dumps(_canon(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def args_digest(tool, args):
    """SHA-256 hex of the canonical JSON of {"tool": tool, "args": args}."""
    payload = canonical_json({"tool": tool, "args": args if args is not None else {}})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def is_expired(created_ts, expiry_minutes, now_ts):
    """Timestamps in seconds. None = never expires; 0 or less = expired at once."""
    if expiry_minutes is None:
        return False
    return float(now_ts) >= float(created_ts) + float(expiry_minutes) * 60.0


# ---------------------------------------------------------------------------------------------------------------
# Foundation skeleton (kept: ``decide(op, model, count, rules, confirm)`` with a str first argument lands here)
_OP_KEYS = {"r": "r", "w": "w", "c": "c", "d": "d", "method": "m", "action": "a"}


def _simple_matches(rule, op, model, count):
    if rule.get("model") and rule["model"] != model:
        return False
    ops = rule.get("ops") or ""
    if ops and _OP_KEYS.get(op, op) not in ops and op not in ops.split(","):
        return False
    return count >= int(rule.get("min_count") or 0)


def decide_simple(op, model, count, rules=(), confirm=None):
    """``{"outcome", "rule", "reason"}``: first matching rule by sequence, then the confirm guard, then allow."""
    for rule in sorted(rules or (), key=lambda r: (r.get("sequence") or 0, r.get("id") or 0)):
        if _simple_matches(rule, op, model, count):
            outcome = rule.get("outcome") or "allow"
            if outcome not in OUTCOMES:
                outcome = "deny"
            return {"outcome": outcome, "rule": rule.get("id"), "reason": "rule"}
    if confirm:
        return {"outcome": "confirm", "rule": None, "reason": "confirm_guard"}
    return {"outcome": "allow", "rule": None, "reason": ""}
