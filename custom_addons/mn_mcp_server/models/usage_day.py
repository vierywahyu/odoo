# -*- coding: utf-8 -*-
"""Daily usage rollups (plan wedge 6, lane L5) and the Usage & Cost cockpit data.

``mn.mcp.usage.day`` is written by SQL only, from ``mn.mcp.audit``: one row per (local day, key, user, company,
tool, client). The day is the company's calendar day (timezone of the company's partner, UTC when unset).

* incremental (cron "MCP: roll up usage", every 5 minutes): the audit ids above the cursor
  (config parameter ``mn_mcp.usage_cursor``) name the buckets they touch; each touched bucket is deleted and
  recomputed IN FULL from the audit rows (percentiles cannot be added up), so a re-run is idempotent;
* the cursor stops at rows older than ``settle_seconds`` (60 s) so a transaction that commits late is not skipped;
* full rebuild (``action_mcp_rebuild``): clears the days the audit log still covers and recomputes them (days older
  than the retention purge keep their rollups: their raw rows are gone);
* p50 / p95 are nearest-rank (``percentile_disc``), the same definition as ``engines/usage.percentile``;
* tokens are SUMS of the audit ``est_tokens`` (``engines/tokens.estimate`` at the transport): an estimate, labelled so.
"""
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError

from ..engines import usage as U

#: pg advisory lock id of the rollup (one runner at a time; the others skip)
ROLLUP_LOCK = 2026120605
TZ_EXPR = "COALESCE(NULLIF(p.tz, ''), 'UTC')"
DAY_EXPR = "((a.create_date AT TIME ZONE 'UTC') AT TIME ZONE %s)::date" % TZ_EXPR
TOOL_EXPR = "COALESCE(NULLIF(a.tool_name, ''), a.method)"
CLIENT_EXPR = "COALESCE(a.client_name, '')"
SRC = """FROM mn_mcp_audit a
         LEFT JOIN res_company c ON c.id = a.company_id
         LEFT JOIN res_partner p ON p.id = c.partner_id"""
KEYS = ("day", "api_key_id", "user_id", "company_id", "tool_name", "client_name")
JOIN_ON = " AND ".join("u.%s IS NOT DISTINCT FROM f.%s" % (k, k) for k in KEYS)


def _fig(value, tone="="):
    return "{%s%s}" % (tone, value)


def _num(value):
    return format(int(value or 0), ",")


class McpUsageDay(models.Model):
    _name = "mn.mcp.usage.day"
    _description = "MCP usage per day"
    _order = "day desc, calls desc, id desc"
    _rec_name = "day"

    day = fields.Date(required=True, index=True, readonly=True, help="The company's calendar day.")
    api_key_id = fields.Many2one("mn.mcp.api_key", string="Key", index=True, readonly=True, ondelete="cascade")
    user_id = fields.Many2one("res.users", string="User", index=True, readonly=True, ondelete="cascade")
    company_id = fields.Many2one("res.company", index=True, readonly=True, ondelete="cascade")
    tool_name = fields.Char(string="Tool", index=True, readonly=True)
    client_name = fields.Char(string="Client", index=True, readonly=True)
    calls = fields.Integer(readonly=True, aggregator="sum")
    errors = fields.Integer(readonly=True, aggregator="sum")
    held = fields.Integer(string="Held", readonly=True, aggregator="sum",
                          help="Calls held for an approver or a confirmation (not errors).")
    shield_hits = fields.Integer(string="Shield hits", readonly=True, aggregator="sum",
                                 help="Values the response shield masked, dropped, flagged or blocked.")
    error_rate = fields.Float(string="Error rate", readonly=True, digits=(5, 4), aggregator="avg")
    p50_ms = fields.Integer(string="p50 ms", readonly=True, aggregator="max")
    p95_ms = fields.Integer(string="p95 ms", readonly=True, aggregator="max")
    max_ms = fields.Integer(string="Max ms", readonly=True, aggregator="max")
    bytes_out = fields.Integer(string="Bytes out", readonly=True, aggregator="sum")
    est_tokens = fields.Integer(string="Est. tokens", readonly=True, aggregator="sum",
                                help="An estimate (about one token per four characters, JSON weighted), not a bill.")

    # ------------------------------------------------------------------ rollup
    @api.model
    def _mcp_rollup(self, full=False, settle_seconds=60):
        """Roll the audit rows above the cursor (or everything, ``full``) into daily rows. Returns the number of
        buckets recomputed, or -1 when another rollup holds the lock."""
        cr = self.env.cr
        cr.execute("SELECT pg_try_advisory_xact_lock(%s)", (ROLLUP_LOCK,))
        if not cr.fetchone()[0]:
            return -1
        self._mcp_flush()
        icp = self.env["ir.config_parameter"].sudo()
        lo = 0 if full else icp.get_int("mn_mcp.usage_cursor", 0)
        cr.execute("""SELECT max(id) FROM mn_mcp_audit
                      WHERE id > %s AND create_date <= (now() AT TIME ZONE 'UTC') - %s * interval '1 second'""",
                   (lo, settle_seconds))
        hi = cr.fetchone()[0]
        if not hi:
            return 0
        cr.execute("DROP TABLE IF EXISTS mcp_usage_aff")
        cr.execute("""CREATE TEMP TABLE mcp_usage_aff ON COMMIT DROP AS
                      SELECT DISTINCT {day} AS day, a.api_key_id, a.user_id, a.company_id,
                             {tool} AS tool_name, {client} AS client_name
                      {src} WHERE a.id > %s AND a.id <= %s""".format(
            day=DAY_EXPR, tool=TOOL_EXPR, client=CLIENT_EXPR, src=SRC), (lo, hi))
        if full:
            # the days the audit still covers are rebuilt from scratch (a bucket whose rows were all purged by a
            # partial retention run would otherwise survive with stale figures)
            cr.execute("DELETE FROM mn_mcp_usage_day WHERE day >= (SELECT min(day) FROM mcp_usage_aff)")
        else:
            cr.execute("DELETE FROM mn_mcp_usage_day u USING mcp_usage_aff f WHERE %s" % JOIN_ON)
        cr.execute("SELECT min(day), max(day), count(*) FROM mcp_usage_aff")
        dmin, dmax, buckets = cr.fetchone()
        cr.execute("""
            INSERT INTO mn_mcp_usage_day (day, api_key_id, user_id, company_id, tool_name, client_name, calls, errors,
                                          held, shield_hits, error_rate, p50_ms, p95_ms, max_ms, bytes_out, est_tokens,
                                          create_uid, write_uid, create_date, write_date)
            SELECT g.day, g.api_key_id, g.user_id, g.company_id, g.tool_name, g.client_name,
                   count(*), count(*) FILTER (WHERE g.status NOT IN ('ok', 'held')),
                   count(*) FILTER (WHERE g.status = 'held'), COALESCE(sum(g.hits), 0),
                   round(count(*) FILTER (WHERE g.status NOT IN ('ok', 'held'))::numeric / count(*), 4),
                   percentile_disc(0.5) WITHIN GROUP (ORDER BY g.latency_ms),
                   percentile_disc(0.95) WITHIN GROUP (ORDER BY g.latency_ms),
                   max(g.latency_ms), COALESCE(sum(g.bytes_out), 0), COALESCE(sum(g.est_tokens), 0),
                   %(uid)s, %(uid)s, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC'
            FROM (SELECT {day} AS day, a.api_key_id, a.user_id, a.company_id, {tool} AS tool_name,
                         {client} AS client_name, a.status, a.latency_ms, a.bytes_out, a.est_tokens,
                         (SELECT count(*) FROM mn_mcp_shield_hit h WHERE h.audit_id = a.id) AS hits
                  {src}
                  WHERE a.id <= %(hi)s AND a.create_date >= %(dmin)s::date - interval '1 day'
                    AND a.create_date < %(dmax)s::date + interval '2 day') g
            JOIN mcp_usage_aff f ON {on}
            GROUP BY g.day, g.api_key_id, g.user_id, g.company_id, g.tool_name, g.client_name
        """.format(day=DAY_EXPR, tool=TOOL_EXPR, client=CLIENT_EXPR, src=SRC,
                   on=JOIN_ON.replace("u.", "g.")),
            {"uid": self.env.uid, "hi": hi, "dmin": dmin, "dmax": dmax})
        cr.execute("DROP TABLE IF EXISTS mcp_usage_aff")
        if hi > icp.get_int("mn_mcp.usage_cursor", 0) or full:
            icp.set_int("mn_mcp.usage_cursor", hi)
        self.invalidate_model()
        return buckets

    @api.model
    def _mcp_flush(self):
        """The raw SQL reads audit rows and the company partner's tz: flush pending ORM writes first."""
        self.env["mn.mcp.audit"].flush_model()
        self.env["mn.mcp.shield.hit"].flush_model(["audit_id"])
        self.env["res.company"].flush_model(["partner_id"])
        self.env["res.partner"].flush_model(["tz"])

    @api.model
    def _cron_rollup(self):
        return self._mcp_rollup()

    def action_mcp_rebuild(self):
        """Settings-level button: recompute every day the audit log still covers."""
        if not self.env.user.has_group("mn_mcp_server.group_mcp_manager"):
            raise AccessError(_("Only an MCP manager can rebuild the usage rollups."))
        n = self.sudo()._mcp_rollup(full=True, settle_seconds=0)
        return {"type": "ir.actions.client", "tag": "display_notification", "params": {
            "type": "success", "title": _("Usage rebuilt"),
            "message": _("%(n)s daily buckets recomputed from the audit log.", n=max(n, 0)),
            "next": {"type": "ir.actions.client", "tag": "soft_reload"}}}

    # ------------------------------------------------------------------ cockpit
    @api.model
    def _mcp_usage_domain(self, since_day, filters):
        domain = [("day", ">=", fields.Date.to_string(since_day)),
                  "|", ("company_id", "=", False), ("company_id", "in", self.env.companies.ids)]
        if not self.env["mn.mcp.home"]._mcp_sees_all():
            domain.append(("user_id", "=", self.env.uid))
        for f in ("api_key_id", "tool_name", "client_name"):
            if (filters or {}).get(f) not in (None, False, ""):
                domain.append((f, "=", filters[f]))
        return domain

    @api.model
    def _mcp_p95(self, since_day, filters):
        """p95 latency of the period straight from the audit rows (daily p95s cannot be merged)."""
        sees_all = self.env["mn.mcp.home"]._mcp_sees_all()
        where = ["a.create_date >= %s", "(a.company_id IS NULL OR a.company_id = ANY(%s))"]
        args = [fields.Date.to_string(since_day - timedelta(days=1)), self.env.companies.ids]
        if not sees_all:
            where.append("a.user_id = %s")
            args.append(self.env.uid)
        if (filters or {}).get("api_key_id"):
            where.append("a.api_key_id = %s")
            args.append(int(filters["api_key_id"]))
        if (filters or {}).get("tool_name"):
            where.append("%s = %%s" % TOOL_EXPR)
            args.append(filters["tool_name"])
        if (filters or {}).get("client_name"):
            where.append("%s = %%s" % CLIENT_EXPR)
            args.append(filters["client_name"])
        where.append("%s >= %%s" % DAY_EXPR)
        args.append(fields.Date.to_string(since_day))
        self._mcp_flush()
        self.env.cr.execute("SELECT percentile_disc(0.95) WITHIN GROUP (ORDER BY a.latency_ms) %s WHERE %s"
                            % (SRC, " AND ".join(where)), args)
        return self.env.cr.fetchone()[0] or 0

    @api.model
    def _mcp_ledger(self, domain, field, limit=8):
        rows = self._read_group(domain, [field], ["calls:sum", "errors:sum", "est_tokens:sum"],
                                order="calls:sum desc", limit=limit)
        out = []
        for value, calls, errors, tokens in rows:
            if isinstance(value, models.BaseModel):
                name, fid = value.display_name or "-", value.id
            else:
                name, fid = value or _("(unknown)"), value or ""
            out.append({"filter": field, "value": fid, "name": name, "calls": calls or 0, "errors": errors or 0,
                        "tokens": tokens or 0, "ok": not errors or errors * 20 <= calls})
        top = max([r["calls"] for r in out] or [1]) or 1
        for r in out:
            r["share"] = round(100.0 * r["calls"] / top, 1)
            r["error_pct"] = "%.1f%%" % (100.0 * r["errors"] / r["calls"]) if r["calls"] else "0.0%"
        return out

    @api.model
    def get_usage(self, days=30, filters=None):
        """One RPC for the Usage & Cost cockpit. ``filters``: api_key_id / tool_name / client_name."""
        days = max(1, min(int(days or 30), 366))
        filters = {k: v for k, v in (filters or {}).items() if k in ("api_key_id", "tool_name", "client_name")}
        # fresh figures on open: an incremental rollup (cheap; skipped when the cron holds the lock)
        self.sudo()._mcp_rollup()
        today = fields.Date.context_today(self)
        since_day = today - timedelta(days=days - 1)
        domain = self._mcp_usage_domain(since_day, filters)
        total = self._read_group(domain, [], ["calls:sum", "errors:sum", "est_tokens:sum", "bytes_out:sum"])[0]
        calls, errors, tokens, bytes_out = (v or 0 for v in total)
        p95 = self._mcp_p95(since_day, filters)
        per_day = {d: (c or 0, e or 0, t or 0) for d, c, e, t in self._read_group(
            domain, ["day:day"], ["calls:sum", "errors:sum", "est_tokens:sum"])}
        series = []
        for i in range(days - 1, -1, -1):
            d = today - timedelta(days=i)
            c, e, t = per_day.get(d, (0, 0, 0))
            series.append({"day": fields.Date.to_string(d), "label": d.strftime("%m-%d"), "calls": c, "errors": e,
                           "tokens": t})
        gauges = self.env["mn.mcp.budget"]._mcp_gauges()
        blocked = sum(1 for g in gauges if g["state"] == "block")
        near = sum(1 for g in gauges if g["state"] in ("warn", "block"))
        err_rate = (100.0 * errors / calls) if calls else 0.0
        err_tone = "+" if not errors else ("~" if errors * 20 <= calls else "!")
        budget_tone = "!" if blocked else ("~" if near else "+")
        headline = _(
            "Last %(days)s days: %(calls)s AI calls, about %(tokens)s estimated tokens, %(errors)s errors and "
            "%(budgets)s budget(s) at or near their cap.",
            days=_fig(days), calls=_fig(_num(calls)), tokens=_fig(_num(tokens)), errors=_fig(_num(errors), err_tone),
            budgets=_fig(_num(near), budget_tone))
        readings = [
            {"key": "calls", "label": _("Calls"), "value": _num(calls), "tone": "neutral"},
            {"key": "tokens", "label": _("Est. tokens (estimate)"), "value": _num(tokens), "tone": "neutral"},
            {"key": "error_rate", "label": _("Error rate"), "value": "%.1f%%" % err_rate,
             "tone": {"+": "good", "~": "warn", "!": "bad"}[err_tone]},
            {"key": "p95", "label": _("p95 latency"), "value": "%s ms" % _num(p95),
             "tone": "warn" if p95 > 2000 else "neutral"},
            {"key": "bytes", "label": _("Data out"), "value": "%.1f MB" % (bytes_out / 1048576.0), "tone": "neutral"},
            {"key": "budgets", "label": _("Budgets near cap"), "value": _num(near),
             "tone": {"+": "good", "~": "warn", "!": "bad"}[budget_tone]},
        ]
        labels = {}
        if filters.get("api_key_id"):
            labels["api_key_id"] = self.env["mn.mcp.api_key"].browse(int(filters["api_key_id"])).sudo().name
        return {
            "headline": headline,
            "kicker": _("Usage & Cost"),
            "readings": readings,
            "series": series,
            "keys": self._mcp_ledger(domain, "api_key_id"),
            "tools": self._mcp_ledger(domain, "tool_name"),
            "clients": self._mcp_ledger(domain, "client_name"),
            "gauges": gauges,
            "days": days,
            "filters": filters,
            "filter_labels": labels,
            "estimate_note": _("Token figures are estimates (about one token per four characters, JSON weighted), "
                               "not your AI provider's bill."),
        }
