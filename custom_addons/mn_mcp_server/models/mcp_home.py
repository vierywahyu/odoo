# -*- coding: utf-8 -*-
"""Home and Live Monitor data (design "Relay Ember", plan D10). One RPC each: ``get_home`` / ``get_monitor``.

Figures are scoped: the user role sees its own keys' calls; approver, auditor and manager see every call of their
companies. The headline is ONE translatable sentence; figures are wrapped as ``{<sigil><figure>}`` where the sigil
is the tone (``+`` good, ``~`` warn, ``!`` bad, ``=`` neutral) read by ``static/src/core/glass.js``.
"""
from datetime import timedelta

from odoo import _, api, fields, models

from .mcp_audit import GOOD_STATUSES


def _fig(value, tone="="):
    return "{%s%s}" % (tone, value)


def _num(value):
    return format(int(value or 0), ",")


def _p95(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return 0
    return values[min(len(values) - 1, int(round(0.95 * (len(values) - 1))))]


class McpHome(models.AbstractModel):
    _name = "mn.mcp.home"
    _description = "MCP Home and cockpit data"

    # ------------------------------------------------------------------ scope
    @api.model
    def _mcp_sees_all(self):
        user = self.env.user
        return any(user.has_group("mn_mcp_server.group_mcp_%s" % g) for g in ("approver", "auditor", "manager"))

    @api.model
    def _mcp_audit_domain(self, since=None):
        domain = ["|", ("company_id", "=", False), ("company_id", "in", self.env.companies.ids)]
        if not self._mcp_sees_all():
            domain.append(("user_id", "=", self.env.uid))
        if since:
            domain.append(("create_date", ">=", fields.Datetime.to_string(since)))
        return domain

    @api.model
    def _mcp_key_domain(self):
        domain = ["|", ("company_id", "=", False), ("company_id", "in", self.env.companies.ids),
                  ("state", "=", "active")]
        if not self._mcp_sees_all():
            domain.append(("user_id", "=", self.env.uid))
        return domain

    @api.model
    def _mcp_rows(self, since, limit=20000):
        return self.env["mn.mcp.audit"].sudo().search_read(
            self._mcp_audit_domain(since),
            ["create_date", "api_key_id", "user_id", "tool_name", "method", "model_target", "status", "latency_ms",
             "est_tokens", "client_name"], order="id desc", limit=limit)

    @api.model
    def _mcp_today_start(self):
        """Midnight of the user's day, in UTC."""
        now = fields.Datetime.now()
        local = fields.Datetime.context_timestamp(self, now)
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
        return now - (local - midnight)

    # ------------------------------------------------------------------ ledgers
    @api.model
    def _mcp_tool_ledger(self, rows, limit=8):
        tools = {}
        for r in rows:
            name = r["tool_name"] or r["method"] or "?"
            t = tools.setdefault(name, {"name": name, "calls": 0, "errors": 0, "ms": 0, "tokens": 0})
            t["calls"] += 1
            t["errors"] += 0 if r["status"] in GOOD_STATUSES else 1
            t["ms"] += r["latency_ms"] or 0
            t["tokens"] += r["est_tokens"] or 0
        out = sorted(tools.values(), key=lambda t: (-t["calls"], t["name"]))[:limit]
        top = max([t["calls"] for t in out] or [1])
        for t in out:
            t["avg_ms"] = int(t["ms"] / t["calls"]) if t["calls"] else 0
            t["share"] = round(100.0 * t["calls"] / top, 1)
        return out

    @api.model
    def _mcp_key_ledger(self, rows, limit=6):
        keys = {}
        for r in rows:
            if not r["api_key_id"]:
                continue
            kid, kname = r["api_key_id"]
            k = keys.setdefault(kid, {"id": kid, "name": kname, "user": r["user_id"][1] if r["user_id"] else "",
                                      "calls": 0, "errors": 0, "tokens": 0})
            k["calls"] += 1
            k["errors"] += 0 if r["status"] in GOOD_STATUSES else 1
            k["tokens"] += r["est_tokens"] or 0
        out = sorted(keys.values(), key=lambda k: (-k["calls"], k["name"]))[:limit]
        top = max([k["calls"] for k in out] or [1])
        for k in out:
            k["share"] = round(100.0 * k["calls"] / top, 1)
        return out

    @api.model
    def _mcp_events(self, rows, limit=20):
        out = []
        for r in rows[:limit]:
            when = fields.Datetime.context_timestamp(self, r["create_date"]) if r["create_date"] else None
            out.append({"id": r["id"], "when": when.strftime("%H:%M:%S") if when else "",
                        "day": when.strftime("%Y-%m-%d") if when else "",
                        "tool": r["tool_name"] or r["method"] or "", "model": r["model_target"] or "",
                        "key": r["api_key_id"][1] if r["api_key_id"] else "", "client": r["client_name"] or "",
                        "ms": r["latency_ms"] or 0, "status": r["status"], "ok": r["status"] in GOOD_STATUSES})
        return out

    @api.model
    def _mcp_chain_reading(self):
        res = self.env["mn.mcp.audit"]._mcp_verify_chain(since=fields.Datetime.now() - timedelta(hours=24))
        return {"ok": res["ok"], "checked": res["checked"], "first_broken_id": res["first_broken_id"]}

    # ------------------------------------------------------------------ Home
    @api.model
    def get_home(self):
        Audit = self.env["mn.mcp.audit"].sudo()
        today_rows = self._mcp_rows(self._mcp_today_start())
        calls = len(today_rows)
        errors = sum(1 for r in today_rows if r["status"] not in GOOD_STATUSES)
        keys_used = len({r["api_key_id"][0] for r in today_rows if r["api_key_id"]})
        tokens = sum(r["est_tokens"] or 0 for r in today_rows)
        p95 = _p95([r["latency_ms"] for r in today_rows])
        active_keys = self.env["mn.mcp.api_key"].sudo().search_count(self._mcp_key_domain())
        chain = self._mcp_chain_reading()
        success = round(100.0 * (calls - errors) / calls, 1) if calls else 100.0
        err_tone = "+" if not errors else ("~" if errors * 20 <= calls else "!")
        sentence = (_("%(calls)s AI calls today across %(keys)s key: %(errors)s errors, p95 %(p95)s ms, "
                      "audit chain %(chain)s.") if keys_used == 1 else
                    _("%(calls)s AI calls today across %(keys)s keys: %(errors)s errors, p95 %(p95)s ms, "
                      "audit chain %(chain)s."))
        headline = sentence % dict(
            calls=_fig(_num(calls)), keys=_fig(_num(keys_used)), errors=_fig(_num(errors), err_tone),
            p95=_fig(_num(p95), "~" if p95 > 2000 else "="),
            chain=_fig(_("intact") if chain["ok"] else _("broken"), "+" if chain["ok"] else "!"))
        readings = [
            {"key": "calls", "label": _("Calls today"), "value": _num(calls), "tone": "neutral"},
            {"key": "success", "label": _("Success"), "value": "%s%%" % success,
             "tone": "good" if success >= 98 else ("warn" if success >= 90 else "bad")},
            {"key": "errors", "label": _("Errors"), "value": _num(errors),
             "tone": {"+": "good", "~": "warn", "!": "bad"}[err_tone]},
            {"key": "p95", "label": _("p95 latency"), "value": "%s ms" % _num(p95),
             "tone": "warn" if p95 > 2000 else "neutral"},
            {"key": "tokens", "label": _("Est. tokens"), "value": _num(tokens), "tone": "neutral"},
            {"key": "keys", "label": _("Active keys"), "value": _num(active_keys), "tone": "neutral"},
            {"key": "chain", "label": _("Audit chain (24 h)"),
             "value": _("OK") if chain["ok"] else _("broken"), "tone": "good" if chain["ok"] else "bad"},
        ]
        # 30 days
        since = fields.Datetime.now() - timedelta(days=30)
        days = {}
        for key, count in Audit._read_group(self._mcp_audit_domain(since), ["create_date:day"], ["__count"]):
            days[key and fields.Date.to_string(key)] = count
        err_days = {}
        for key, count in Audit._read_group(self._mcp_audit_domain(since) + [("status", "not in", GOOD_STATUSES)],
                                            ["create_date:day"], ["__count"]):
            err_days[key and fields.Date.to_string(key)] = count
        today = fields.Date.context_today(self)
        series = []
        for i in range(29, -1, -1):
            d = fields.Date.to_string(today - timedelta(days=i))
            series.append({"day": d, "calls": days.get(d, 0), "errors": err_days.get(d, 0)})
        month_rows = self._mcp_rows(since, limit=50000)
        oauth = self.env["mn.mcp.oauth.client"].sudo().search_count([("active", "=", True)])
        return {
            "headline": headline,
            "kicker": _("MCP Server"),
            "readings": readings,
            "series": series,
            "tools": self._mcp_tool_ledger(month_rows),
            "keys": self._mcp_key_ledger(month_rows),
            "events": self._mcp_events(today_rows or month_rows, 12),
            "chain": chain,
            "counts": {"oauth_clients": oauth, "active_keys": active_keys,
                       "tools": self.env["mn.mcp.tool"].sudo().search_count([]),
                       "metrics": self.env["mn.mcp.metric"].sudo().search_count([])},
            "sees_all": self._mcp_sees_all(),
            "roles": [r for r in ("user", "approver", "auditor", "manager")
                      if self.env.user.has_group("mn_mcp_server.group_mcp_%s" % r)],
            "endpoint": "/mn_mcp",
            "is_manager": self.env.user.has_group("mn_mcp_server.group_mcp_manager"),
        }

    # ------------------------------------------------------------------ Live Monitor
    @api.model
    def get_monitor(self):
        Audit = self.env["mn.mcp.audit"].sudo()
        now = fields.Datetime.now()
        rows = self._mcp_rows(now - timedelta(hours=24))
        calls = len(rows)
        errors = sum(1 for r in rows if r["status"] not in GOOD_STATUSES)
        p95 = _p95([r["latency_ms"] for r in rows])
        tokens = sum(r["est_tokens"] or 0 for r in rows)
        clients = len({r["client_name"] for r in rows if r["client_name"]})
        keys = len({r["api_key_id"][0] for r in rows if r["api_key_id"]})
        last_hour = sum(1 for r in rows if r["create_date"] and r["create_date"] >= now - timedelta(hours=1))
        tools = self._mcp_tool_ledger(rows, 10)
        busiest = tools[0]["name"] if tools else "-"
        err_tone = "+" if not errors else ("~" if errors * 20 <= calls else "!")
        headline = _(
            "Last 24 hours: %(calls)s calls from %(clients)s AI clients, %(errors)s errors, busiest tool %(tool)s.",
            calls=_fig(_num(calls)), clients=_fig(_num(clients)), errors=_fig(_num(errors), err_tone),
            tool=_fig(busiest))
        readings = [
            {"key": "calls", "label": _("Calls (24 h)"), "value": _num(calls), "tone": "neutral"},
            {"key": "hour", "label": _("Last hour"), "value": _num(last_hour), "tone": "neutral"},
            {"key": "errors", "label": _("Errors"), "value": _num(errors),
             "tone": {"+": "good", "~": "warn", "!": "bad"}[err_tone]},
            {"key": "p95", "label": _("p95 latency"), "value": "%s ms" % _num(p95),
             "tone": "warn" if p95 > 2000 else "neutral"},
            {"key": "tokens", "label": _("Est. tokens"), "value": _num(tokens), "tone": "neutral"},
            {"key": "keys", "label": _("Keys in use"), "value": _num(keys), "tone": "neutral"},
        ]
        hours = {}
        for key, status, count in Audit._read_group(self._mcp_audit_domain(now - timedelta(hours=24)),
                                                    ["create_date:hour", "status"], ["__count"]):
            if key:
                label = fields.Datetime.to_string(key)[:13]
                bucket = hours.setdefault(label, {"calls": 0, "errors": 0})
                bucket["calls"] += count
                bucket["errors"] += 0 if status in GOOD_STATUSES else count
        local_now = fields.Datetime.context_timestamp(self, now)
        series = []
        for i in range(23, -1, -1):
            local = (local_now - timedelta(hours=i)).replace(minute=0, second=0, microsecond=0)
            label = local.strftime("%Y-%m-%d %H")
            b = hours.get(label, {"calls": 0, "errors": 0})
            series.append({"hour": local.strftime("%H:00"), "calls": b["calls"], "errors": b["errors"]})
        return {
            "headline": headline,
            "kicker": _("Live Monitor"),
            "readings": readings,
            "series": series,
            "tools": tools,
            "events": self._mcp_events(rows, 25),
            "now": local_now.strftime("%H:%M:%S"),
        }
