# -*- coding: utf-8 -*-
"""The response shield on the wire (lane L2): ``_mcp_shield`` on every tools/call result and a shield step after
``resources_read``; hits are linked to the audit row the transport writes next (``mn.mcp.audit.log``).

A tool result carries the payload twice (``structuredContent`` and a JSON ``text`` copy, see
``mn.mcp.engine._content``): the structured part is shielded once and the text copy rebuilt from it, so no raw value
survives in either. Text that is not a copy is parsed as JSON when it is JSON (field scopes then work) and shielded
as prose otherwise. Protocol results (``resultType: input_required``) are left alone.
"""
import json
import logging
import re

from odoo import _, api, models

from ..engines import inject
from ..engines import redact
from .mcp_engine import McpForbidden

_logger = logging.getLogger(__name__)

#: cursor-scoped list of hit ids waiting for the audit row of the same call (cleared on commit / rollback)
PENDING = "mn_mcp.shield_hits"
#: at most this many hit rows per response (the response is still fully shielded)
MAX_HITS = 200


#: a string holding this many consecutive characters (compact form) of a masked value is masked too
FRAGMENT = 10


def _compact(text):
    return re.sub(r"[\s().\-]", "", redact.normalise_digits(text)).upper()


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _scoped(value, names, fn, path=""):
    """Apply ``fn(sub_value, path)`` to every value found under a dict key in ``names`` (lower case)."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            sub = "%s.%s" % (path, k) if path else str(k)
            out[k] = fn(v, sub) if str(k).lower() in names else _scoped(v, names, fn, sub)
        return out
    if isinstance(value, list):
        return [_scoped(v, names, fn, "%s[%d]" % (path, i)) for i, v in enumerate(value)]
    return value


class McpShieldRun:
    """One shield pass over one response (plain object: lives for one call)."""

    def __init__(self, rules):
        self.rules = rules
        self.pii = rules.filtered(lambda r: r.kind == "pii")
        self.injection = rules.filtered(lambda r: r.kind == "injection")
        self.by_id = {str(r.id): r for r in rules}
        self.block_ids = {str(r.id) for r in self.pii if r.action == "block"}
        self.engine_rules = []
        for rule in self.pii:
            try:
                redact.compile_rules([rule._mcp_engine_rule()])
            except Exception:  # noqa: BLE001 - a broken rule never breaks the wire
                _logger.warning("MCP shield rule %s skipped: it does not compile", rule.id)
                continue
            self.engine_rules.append(rule._mcp_engine_rule())
        self.hits = []
        self.blocked_by = None

    # ------------------------------------------------------------------ fragments
    def _fragments(self, value):
        """Compact forms (>= FRAGMENT chars) of every built-in-pattern match a masking rule will hide, taken from the
        original value: ``{compact: (rule_id, pattern)}``."""
        wanted = {}
        for rule in self.engine_rules:
            if rule.get("pattern") and not rule.get("fields") and (
                    rule["action"] in ("mask", "drop") or rule["name"] in self.block_ids):
                wanted.setdefault(rule["pattern"], rule["name"])
        out = {}
        if not wanted:
            return out
        for text in _strings(value):
            for key, start, end in redact.scan(text, keys=list(wanted)):
                compact = _compact(text[start:end])
                if len(compact) >= FRAGMENT:
                    out.setdefault(compact, (wanted[key], key))
        return out

    def _mask_fragments(self, value, fragments, path):
        """A value Odoo derived from a masked one (e.g. ``street_name`` split from ``street``) can still carry most
        of it without passing the checksum: any string holding FRAGMENT consecutive characters of a masked match is
        masked whole (``••••``) and logged like the match."""
        windows = {}
        for compact, origin in fragments.items():
            for i in range(len(compact) - FRAGMENT + 1):
                windows.setdefault(compact[i:i + FRAGMENT], (compact, origin))

        def fix(leaf, leaf_path):
            if isinstance(leaf, dict):
                return {k: fix(v, "%s.%s" % (leaf_path, k) if leaf_path else str(k)) for k, v in leaf.items()}
            if isinstance(leaf, list):
                return [fix(v, "%s[%d]" % (leaf_path, i)) for i, v in enumerate(leaf)]
            if not isinstance(leaf, str) or len(leaf) < FRAGMENT:
                return leaf
            comp = _compact(leaf)
            for i in range(len(comp) - FRAGMENT + 1):
                found = windows.get(comp[i:i + FRAGMENT])
                if found:
                    compact, (rule_id, key) = found
                    rule = self.by_id.get(rule_id)
                    action = "block" if rule_id in self.block_ids else "mask"
                    self.hits.append({"rule": rule, "kind": "pii", "action": action, "path": leaf_path,
                                      "sha256": redact.sha256(redact.canonical(key, compact))})
                    if action == "block" and not self.blocked_by:
                        self.blocked_by = rule
                    return redact.MASK
            return leaf

        return fix(value, path)

    def value(self, value, path=""):
        if self.engine_rules:
            fragments = self._fragments(value)
            value, hits = redact.redact_value(value, self.engine_rules, path=path)
            for hit in hits:
                rule = self.by_id.get(hit["rule"])
                if not rule:
                    continue
                action = "block" if hit["rule"] in self.block_ids else hit["action"]
                self.hits.append({"rule": rule, "kind": "pii", "action": action, "path": hit["path"],
                                  "sha256": hit["sha256"]})
                if action == "block" and not self.blocked_by:
                    self.blocked_by = rule
            if fragments:
                value = self._mask_fragments(value, fragments, path)
        for rule in self.injection:
            names = {f.lower() for f in rule._mcp_fields()}

            def screen(sub, sub_path, rule=rule):
                new, findings = inject.shield(sub, threshold=rule.threshold, action=rule.action, path=sub_path)
                for f in findings:
                    self.hits.append({"rule": rule, "kind": "injection", "action": rule.action, "path": f["path"],
                                      "sha256": f["sha256"], "score": f["score"],
                                      "signals": ",".join(f["signals"])[:255]})
                    if rule.action == "block" and not self.blocked_by:
                        self.blocked_by = rule
                return new

            value = _scoped(value, names, screen, path) if names else screen(value, path)
        return value

    def text(self, text, path):
        """A text block: JSON is shielded as data (field scopes work), anything else as prose."""
        try:
            data = json.loads(text)
        except (TypeError, ValueError):
            data = None
        if isinstance(data, (dict, list)):
            new = self.value(data, path)
            return text if new == data else json.dumps(new, default=str)
        return self.value(text, path)


class McpEngine(models.AbstractModel):
    _inherit = "mn.mcp.engine"

    # ------------------------------------------------------------------ hooks
    @api.model
    def _mcp_shield(self, key, name, result):
        result = super()._mcp_shield(key, name, result)
        return self._mcp_shield_apply(key, name or "?", result, surface="tool")

    @api.model
    def resources_read(self, key, env, params):
        result = super().resources_read(key, env, params)
        if ((params or {}).get("uri") or "").strip().startswith("ui://"):
            # our own MCP Apps shells (static HTML + bridge): no Odoo data in them, and their markup would score as
            # injection. The data a view shows is shielded before it is rendered (tools_call order).
            return result
        return self._mcp_shield_apply(key, "resources/read", result, surface="resource")

    # ------------------------------------------------------------------ the pass
    @api.model
    def _mcp_shield_apply(self, key, name, result, surface="tool"):
        if not key or not isinstance(result, dict) or result.get("resultType") == "input_required":
            return result
        rules = self.env["mn.mcp.shield.rule"]._mcp_rules_for(key)
        if not rules:
            return result
        run = McpShieldRun(rules)
        if surface == "resource":
            out = dict(result)
            contents = []
            for i, item in enumerate(result.get("contents") or []):
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    item = dict(item, text=run.text(item["text"], "contents[%d]" % i))
                contents.append(item)
            out["contents"] = contents
        else:
            out = dict(result)
            structured = result.get("structuredContent")
            new_structured = None
            if isinstance(structured, (dict, list)):
                new_structured = run.value(structured)
                out["structuredContent"] = new_structured
            content = []
            for i, item in enumerate(result.get("content") or []):
                if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                    text = item["text"]
                    copy_of_structured = False
                    if new_structured is not None:
                        try:
                            copy_of_structured = json.loads(text) == structured
                        except (TypeError, ValueError):
                            copy_of_structured = False
                    if copy_of_structured:
                        text = json.dumps(new_structured, default=str)
                    else:
                        text = run.text(text, "content[%d]" % i)
                    item = dict(item, text=text)
                content.append(item)
            if "content" in result:
                out["content"] = content
        self._mcp_shield_record(key, name, run)
        if run.blocked_by:
            message = _("This response was withheld by the response shield (rule: %s). Ask an MCP manager if "
                        "the data is needed.", run.blocked_by.name)
            if surface == "resource":
                raise McpForbidden(message)
            self.env["mn.mcp.audit"].sudo()._mcp_mark(
                "forbidden", "response withheld by shield rule %s" % run.blocked_by.name,
                api_key_id=key.id, method="tools/call", tool_name=name)
            return {"content": [{"type": "text", "text": message}], "isError": True}
        return out

    @api.model
    def _mcp_shield_record(self, key, name, run):
        """Write the hit rows (no raw value) and park their ids for the audit row of this call."""
        if not run.hits:
            return
        vals = []
        for hit in run.hits[:MAX_HITS]:
            vals.append({
                "rule_id": hit["rule"].id, "kind": hit["kind"], "action": hit["action"],
                "path": (hit["path"] or "")[:255], "sha256": hit["sha256"], "score": hit.get("score") or 0,
                "signals": hit.get("signals") or False, "api_key_id": key.id, "user_id": key.user_id.id,
                "company_id": key.company_id.id or False, "surface": (name or "")[:120],
            })
        hits = self.env["mn.mcp.shield.hit"].sudo().create(vals)
        self.env.cr.precommit.data.setdefault(PENDING, []).extend(hits.ids)


class McpAudit(models.Model):
    _inherit = "mn.mcp.audit"

    @api.model
    def log(self, **kw):
        """The one writer (foundation), plus: the shield hits of this call get the new row as their audit row."""
        row = super().log(**kw)
        pending = self.env.cr.precommit.data.pop(PENDING, None)
        if pending and row:
            self.env["mn.mcp.shield.hit"]._mcp_link_audit(pending, row)
        return row
