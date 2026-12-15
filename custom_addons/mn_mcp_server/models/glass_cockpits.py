# -*- coding: utf-8 -*-
"""Glass (plan D10, wave L6): data of the Approvals, Security and Connections cockpits, and the Home summary of
every lane. One RPC per board (``mn.mcp.glass.get_approvals / get_security / get_connections``, ``get_home``).

Scope: approvals are searched as the viewer (the request ACL: users read their own, approvers / auditors all);
Security is for MCP managers and auditors only; Connections shows every key / client to managers and auditors and
the viewer's own keys to users. Headlines are ONE translatable sentence each, figures wrapped as ``{<sigil>value}``
(``+`` good, ``~`` warn, ``!`` bad, ``=`` neutral). Decisions from the Approvals board go through the request's own
``action_approve`` / ``action_deny`` (same checks as the form: no self-approval, digest, expiry).
"""
from collections import Counter, defaultdict
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError

from .mcp_audit import GOOD_STATUSES

CHAIN_DAYS = 60


def _fig(value, tone="="):
    return "{%s%s}" % (tone, value)


def _num(value):
    return format(int(value or 0), ",")


def _tone(sig):
    return {"+": "good", "~": "warn", "!": "bad", "=": "neutral"}[sig]


class McpGlass(models.AbstractModel):
    _name = "mn.mcp.glass"
    _description = "MCP cockpit data (Approvals, Security, Connections)"

    # ------------------------------------------------------------------ helpers
    @api.model
    def _roles(self):
        user = self.env.user
        return [r for r in ("user", "approver", "auditor", "manager")
                if user.has_group("mn_mcp_server.group_mcp_%s" % r)]

    @api.model
    def _sees_all(self):
        return bool({"approver", "auditor", "manager"} & set(self._roles()))

    @api.model
    def _company_domain(self, field="company_id"):
        return ["|", (field, "=", False), (field, "in", self.env.companies.ids)]

    @api.model
    def _when(self, dt):
        if not dt:
            return ""
        return fields.Datetime.context_timestamp(self, dt).strftime("%Y-%m-%d %H:%M")

    @api.model
    def _age_label(self, hours):
        if hours < 1:
            return _("%s min", max(1, int(hours * 60)))
        if hours < 48:
            return _("%s h", int(hours))
        return _("%s d", int(hours // 24))

    # ================================================================== Approvals
    @api.model
    def _summary(self, req):
        """The request's one-line summary in the VIEWER's language (the stored preview speaks the requester's)."""
        verbs = {"write": _("Change"), "unlink": _("Delete"), "create": _("Create"), "method": _("Call a method on"),
                 "action": _("Run an action on"), "read": _("Read")}
        if req.operation not in verbs:
            return ""
        model = self.env["ir.model"]._get(req.model_name) if req.model_name else False
        return _("%(verb)s %(n)s record(s) of %(model)s.", verb=verbs[req.operation], n=req.record_count,
                 model=(model and model.name) or req.model_name or "")

    @api.model
    def get_approvals(self):
        Req = self.env["mn.mcp.approval.request"]
        now = fields.Datetime.now()
        states = dict(Req._fields["state"]._description_selection(self.env))
        pending = Req.search(self._company_domain() + [("state", "=", "pending")], order="create_date asc",
                             limit=200)
        rows = []
        buckets = Counter()
        for req in pending:
            hours = (now - req.create_date).total_seconds() / 3600.0 if req.create_date else 0
            bucket = "lt1" if hours < 1 else ("lt4" if hours < 4 else ("lt24" if hours < 24 else "gt24"))
            buckets[bucket] += 1
            left = (req.expires_at - now).total_seconds() / 3600.0 if req.expires_at else None
            prev = req.sudo()._preview()
            changed = sorted({f for row in prev.get("rows") or [] for f in (row.get("changes") or {})})
            labels = changed
            if changed and req.model_name in self.env:
                info = self.env[req.model_name].fields_get(changed, attributes=["string"])
                labels = [(info.get(f) or {}).get("string") or f for f in changed]
            names = [r.get("name") for r in (prev.get("rows") or [])[:3] if r.get("name")]
            rows.append({
                "id": req.id, "name": req.name, "tool": req.tool_name or "", "model": req.model_name or "",
                "records": req.record_count, "requester": req.user_id.name or "",
                "key": req.api_key_id.sudo().name or "", "summary": self._summary(req) or prev.get("summary") or "",
                "fields": ", ".join(labels), "sample": ", ".join(names),
                "rule": req.rule_id.sudo().name or "", "age": self._age_label(hours), "age_h": round(hours, 1),
                "tone": "bad" if hours >= 24 else ("warn" if hours >= 4 else "neutral"),
                "expires": self._age_label(left) if left is not None and left > 0 else "",
                "can_decide": bool(req.can_decide),
            })
        since7 = now - timedelta(days=7)
        since30 = now - timedelta(days=30)
        decided = Req.search(self._company_domain() + [("decided_at", ">=", since30)], order="decided_at desc")
        recent = decided.filtered(lambda r: r.decided_at >= since7)
        approved = recent.filtered(lambda r: r.state in ("approved", "executed", "failed"))
        executed = recent.filtered(lambda r: r.state == "executed")
        expired = Req.search_count(self._company_domain() + [("state", "=", "expired"),
                                                            ("create_date", ">=", since30)])
        waits = [(r.decided_at - r.create_date).total_seconds() / 3600.0 for r in recent if r.create_date]
        avg_wait = sum(waits) / len(waits) if waits else 0
        oldest = rows[0]["age_h"] if rows else 0
        mine = sum(1 for r in rows if r["can_decide"])
        wait_tone = "!" if oldest >= 24 else ("~" if rows else "+")
        headline = _(
            "%(waiting)s requests wait for a decision (%(mine)s for you), the oldest for %(oldest)s; "
            "%(decided)s decided in the last 7 days and %(executed)s ran once approved.",
            waiting=_fig(_num(len(rows)), wait_tone), mine=_fig(_num(mine), "~" if mine else "="),
            oldest=_fig(self._age_label(oldest) if rows else "-", wait_tone),
            decided=_fig(_num(len(recent))), executed=_fig(_num(len(executed)), "+" if executed else "="))
        approve_pct = round(100.0 * len(approved) / len(recent)) if recent else 0
        readings = [
            {"key": "waiting", "label": _("Waiting"), "value": _num(len(rows)), "tone": _tone(wait_tone)},
            {"key": "mine", "label": _("Yours to decide"), "value": _num(mine), "tone": "warn" if mine else "neutral"},
            {"key": "oldest", "label": _("Oldest wait"), "value": self._age_label(oldest) if rows else "-",
             "tone": _tone(wait_tone)},
            {"key": "decided", "label": _("Decided (7 days)"), "value": _num(len(recent)), "tone": "neutral"},
            {"key": "approved", "label": _("Approved (7 days)"), "value": "%s%%" % approve_pct, "tone": "neutral"},
            {"key": "avg", "label": _("Average decision time"), "value": self._age_label(avg_wait) if waits else "-",
             "tone": "warn" if avg_wait >= 4 else "neutral"},
            {"key": "expired", "label": _("Expired (30 days)"), "value": _num(expired),
             "tone": "warn" if expired else "neutral"},
        ]
        aging = [
            {"key": "lt1", "label": _("Under 1 hour"), "count": buckets["lt1"]},
            {"key": "lt4", "label": _("1 to 4 hours"), "count": buckets["lt4"]},
            {"key": "lt24", "label": _("4 to 24 hours"), "count": buckets["lt24"]},
            {"key": "gt24", "label": _("Over a day"), "count": buckets["gt24"]},
        ]
        history = [{"id": r.id, "name": r.name, "state": states.get(r.state, r.state), "tool": r.tool_name or "",
                    "decided_by": r.decided_by_id.name or "", "when": self._when(r.decided_at),
                    "ok": r.state not in ("denied", "failed")} for r in decided[:12]]
        by_rule = Counter()
        for r in Req.search(self._company_domain() + [("create_date", ">=", since30)]):
            by_rule[r.rule_id.sudo().name or _("(no rule)")] += 1
        top = max(by_rule.values() or [1])
        rules = [{"name": n, "count": c, "share": round(100.0 * c / top, 1)}
                 for n, c in by_rule.most_common(8)]
        return {"kicker": _("Approvals"), "headline": headline, "readings": readings, "pending": rows,
                "aging": aging, "history": history, "rules": rules, "roles": self._roles()}

    # ================================================================== Security
    @api.model
    def _check_security_reader(self):
        if not {"auditor", "manager"} & set(self._roles()):
            raise AccessError(_("The Security cockpit is for MCP managers and auditors."))

    @api.model
    def get_security(self):
        self._check_security_reader()
        now = fields.Datetime.now()
        Hit = self.env["mn.mcp.shield.hit"].sudo()
        since30 = now - timedelta(days=30)
        hits = Hit.search_read(self._company_domain() + [("create_date", ">=", since30)],
                               ["create_date", "rule_id", "kind", "action", "surface", "path", "api_key_id"],
                               order="create_date desc, id desc", limit=20000)
        day_ago = now - timedelta(hours=24)
        hits24 = sum(1 for h in hits if h["create_date"] >= day_ago)
        blocked = sum(1 for h in hits if h["action"] == "block")
        injection = sum(1 for h in hits if h["kind"] == "injection")
        by_rule = defaultdict(lambda: {"count": 0, "kind": "", "actions": Counter()})
        for h in hits:
            name = h["rule_id"][1] if h["rule_id"] else _("(deleted rule)")
            entry = by_rule[name]
            entry["count"] += 1
            entry["kind"] = h["kind"]
            entry["actions"][h["action"]] += 1
        kinds = dict(Hit._fields["kind"]._description_selection(self.env))
        top = max([e["count"] for e in by_rule.values()] or [1])
        rule_rows = [{"name": n, "kind": kinds.get(e["kind"], e["kind"]), "hits": e["count"],
                      "action": ", ".join("%s %s" % (a, c) for a, c in e["actions"].most_common()),
                      "share": round(100.0 * e["count"] / top, 1)}
                     for n, e in sorted(by_rule.items(), key=lambda kv: -kv[1]["count"])[:10]]
        today = fields.Date.context_today(self)
        per_day = Counter()
        for h in hits:
            per_day[fields.Datetime.context_timestamp(self, h["create_date"]).date()] += 1
        series = []
        for i in range(29, -1, -1):
            d = today - timedelta(days=i)
            series.append({"day": fields.Date.to_string(d)[5:], "hits": per_day.get(d, 0)})
        latest = [{"id": h["id"], "when": self._when(h["create_date"]),
                   "rule": h["rule_id"][1] if h["rule_id"] else "", "kind": kinds.get(h["kind"], h["kind"]),
                   "action": h["action"] or "", "where": "%s %s" % (h["surface"] or "", h["path"] or ""),
                   "key": h["api_key_id"][1] if h["api_key_id"] else "", "ok": h["action"] != "block"}
                  for h in hits[:12]]
        # chains: the audit log over CHAIN_DAYS days, the approval and journal chains in full
        audit = self.env["mn.mcp.audit"].sudo()._mcp_verify_chain(since=now - timedelta(days=CHAIN_DAYS))
        chains = [{"name": _("Audit log (last %s days)", CHAIN_DAYS), "ok": audit["ok"], "checked": audit["checked"],
                   "broken": audit["first_broken_id"] or ""}]
        for model, label in (("mn.mcp.approval.request", _("Approval requests")),
                             ("mn.mcp.journal", _("Change journal"))):
            Model = self.env[model].sudo()
            ok, checked, broken = True, 0, ""
            company_keys = {c.id for c in self.env.companies} | {0}
            for ck in sorted(company_keys):
                res = Model._mcp_verify_own_chain(ck)
                checked += res["checked"]
                if not res["ok"] and ok:
                    ok, broken = False, res.get("first_broken_seq") or ""
            chains.append({"name": label, "ok": ok, "checked": checked, "broken": broken})
        chain_ok = all(c["ok"] for c in chains)
        statuses = dict(self.env["mn.mcp.export.target"]._fields["last_status"]._description_selection(self.env))
        targets = []
        for t in self.env["mn.mcp.export.target"].sudo().search(self._company_domain() if "company_id" in
                                                                 self.env["mn.mcp.export.target"]._fields else []):
            healthy = t.last_status in ("ok", "simulated")
            targets.append({"id": t.id, "name": t.name, "kind": dict(t._fields["kind"]._description_selection(
                self.env)).get(t.kind, t.kind), "status": statuses.get(t.last_status, t.last_status or ""),
                "last_run": self._when(t.last_run), "rows": t.sent_rows, "error": t.last_error or "",
                "ok": healthy or t.last_status == "never"})
        healthy = sum(1 for t in targets if t["ok"])
        evidence = self.env["mn.mcp.evidence"].sudo().search_count(self._company_domain())
        rules_on = self.env["mn.mcp.shield.rule"].sudo().search_count([("active", "=", True)])
        chain_word = _("verified") if chain_ok else _("broken")
        headline = _(
            "Audit chain %(chain)s over %(rows)s rows; the shield acted %(hits)s times in 30 days, %(blocked)s "
            "responses blocked; %(healthy)s of %(targets)s export targets healthy.",
            chain=_fig(chain_word, "+" if chain_ok else "!"), rows=_fig(_num(sum(c["checked"] for c in chains))),
            hits=_fig(_num(len(hits))), blocked=_fig(_num(blocked), "!" if blocked else "+"),
            healthy=_fig(_num(healthy), "+" if healthy == len(targets) else "~"), targets=_fig(_num(len(targets))))
        readings = [
            {"key": "chain", "label": _("Chains"), "value": chain_word, "tone": "good" if chain_ok else "bad"},
            {"key": "hits24", "label": _("Shield hits (24 h)"), "value": _num(hits24), "tone": "neutral"},
            {"key": "hits30", "label": _("Shield hits (30 days)"), "value": _num(len(hits)), "tone": "neutral"},
            {"key": "blocked", "label": _("Blocked responses"), "value": _num(blocked),
             "tone": "bad" if blocked else "good"},
            {"key": "injection", "label": _("Injection flags"), "value": _num(injection),
             "tone": "warn" if injection else "neutral"},
            {"key": "rules", "label": _("Active rules"), "value": _num(rules_on), "tone": "neutral"},
            {"key": "evidence", "label": _("Evidence packs"), "value": _num(evidence), "tone": "neutral"},
        ]
        return {"kicker": _("Security"), "headline": headline, "readings": readings, "rules": rule_rows,
                "series": series, "latest": latest, "chains": chains, "targets": targets,
                "chain_days": CHAIN_DAYS, "roles": self._roles()}

    # ================================================================== Connections
    @api.model
    def get_connections(self):
        now = fields.Datetime.now()
        sees_all = bool({"auditor", "manager"} & set(self._roles()))
        key_domain = self._company_domain() + [("state", "=", "active")]
        if not sees_all:
            key_domain.append(("user_id", "=", self.env.uid))
        Key = self.env["mn.mcp.api_key"].sudo()
        # keys minted for OAuth tokens are shown with their OAuth client, not as API keys
        oauth_keys = self.env["mn.mcp.oauth.token"].sudo().search([]).api_key_id
        keys = Key.search(key_domain + [("id", "not in", oauth_keys.ids)], order="last_used desc, id desc")
        silent_since = now - timedelta(days=14)
        expiring_until = fields.Date.context_today(self) + timedelta(days=7)
        silent = keys.filtered(lambda k: not k.last_used or k.last_used < silent_since)
        expiring = keys.filtered(lambda k: k.expiry_date and k.expiry_date <= expiring_until)
        used24 = keys.filtered(lambda k: k.last_used and k.last_used >= now - timedelta(hours=24))
        key_rows = [{"id": k.id, "name": k.name, "user": k.user_id.name or "", "calls": k.total_calls,
                     "last": self._when(k.last_used) or _("never"),
                     "expires": fields.Date.to_string(k.expiry_date) if k.expiry_date else "",
                     "ok": bool(k.last_used and k.last_used >= silent_since)} for k in keys[:40]]
        top = max([k["calls"] for k in key_rows] or [1])
        for k in key_rows:
            k["share"] = round(100.0 * (k["calls"] or 0) / top, 1) if top else 0
        # AI clients by name, from the audit log (30 days)
        audit_domain = self._company_domain() + [("create_date", ">=", now - timedelta(days=30))]
        if not sees_all:
            audit_domain.append(("user_id", "=", self.env.uid))
        clients = {}
        for row in self.env["mn.mcp.audit"].sudo().search_read(
                audit_domain, ["client_name", "create_date", "api_key_id", "status"], order="id desc", limit=50000):
            name = row["client_name"] or _("Inside Odoo (playground, approved runs, tasks)")
            c = clients.setdefault(name, {"name": name, "calls": 0, "errors": 0, "keys": set(), "last": None})
            c["calls"] += 1
            c["errors"] += 0 if row["status"] in GOOD_STATUSES else 1
            if row["api_key_id"]:
                c["keys"].add(row["api_key_id"][0])
            c["last"] = c["last"] or row["create_date"]
        top_c = max([c["calls"] for c in clients.values()] or [1])
        client_rows = [{"name": c["name"], "calls": c["calls"], "keys": len(c["keys"]),
                        "last": self._when(c["last"]), "share": round(100.0 * c["calls"] / top_c, 1),
                        "ok": not c["errors"] or c["errors"] * 20 <= c["calls"]}
                       for c in sorted(clients.values(), key=lambda c: -c["calls"])[:12]]
        oauth_rows, idp_rows = [], []
        tokens_active = 0
        bundles = 0
        if sees_all:
            Token = self.env["mn.mcp.oauth.token"].sudo()
            for c in self.env["mn.mcp.oauth.client"].sudo().search([("active", "=", True)], order="last_seen desc"):
                active = Token.search_count([("client_id_ref", "=", c.id), ("revoked", "=", False),
                                             ("expires_at", ">", now)])
                tokens_active += active
                sources = dict(c._fields["source"]._description_selection(self.env))
                oauth_rows.append({"id": c.id, "name": c.name, "source": sources.get(c.source, c.source or ""),
                                   "tokens": active, "last": self._when(c.last_seen) or _("never"),
                                   "ok": bool(c.last_seen and c.last_seen >= silent_since)})
            for idp in self.env["mn.mcp.idp"].sudo().search(self._company_domain()):
                idp_rows.append({"id": idp.id, "name": idp.name, "issuer": idp.issuer,
                                 "keys": idp.jwks_key_count, "users": len(idp.link_ids),
                                 "fetched": self._when(idp.jwks_fetched_at) or _("never"),
                                 "ok": bool(idp.jwks_key_count)})
            bundles = self.env["mn.mcp.bundle"].sudo().search_count([("active", "=", True)])
        headline = _(
            "%(clients)s AI clients connected in 30 days through %(keys)s active keys and %(oauth)s OAuth clients; "
            "%(silent)s keys silent for 14 days, %(expiring)s expire within 7 days.",
            clients=_fig(_num(len(clients))), keys=_fig(_num(len(keys))), oauth=_fig(_num(len(oauth_rows))),
            silent=_fig(_num(len(silent)), "~" if silent else "+"),
            expiring=_fig(_num(len(expiring)), "!" if expiring else "+"))
        readings = [
            {"key": "keys", "label": _("Active keys"), "value": _num(len(keys)), "tone": "neutral"},
            {"key": "used24", "label": _("Used today"), "value": _num(len(used24)), "tone": "good" if used24 else
             "neutral"},
            {"key": "clients", "label": _("AI clients (30 days)"), "value": _num(len(clients)), "tone": "neutral"},
            {"key": "silent", "label": _("Silent keys (14 days)"), "value": _num(len(silent)),
             "tone": "warn" if silent else "good"},
            {"key": "expiring", "label": _("Expiring in 7 days"), "value": _num(len(expiring)),
             "tone": "bad" if expiring else "good"},
        ]
        if sees_all:
            readings += [
                {"key": "oauth", "label": _("OAuth clients"), "value": _num(len(oauth_rows)), "tone": "neutral"},
                {"key": "tokens", "label": _("Live tokens"), "value": _num(tokens_active), "tone": "neutral"},
                {"key": "idps", "label": _("Identity providers"), "value": _num(len(idp_rows)), "tone": "neutral"},
                {"key": "bundles", "label": _("Tool bundles"), "value": _num(bundles), "tone": "neutral"},
            ]
        return {"kicker": _("Connections"), "headline": headline, "readings": readings, "keys": key_rows,
                "clients": client_rows, "oauth": oauth_rows, "idps": idp_rows, "sees_all": sees_all,
                "roles": self._roles()}


class McpHomeGlass(models.AbstractModel):
    """Home summarises every lane: one headline, the readings rail, ledgers and the cockpit tiles."""
    _inherit = "mn.mcp.home"

    @api.model
    def get_home(self):
        data = super().get_home()
        now = fields.Datetime.now()
        sees_all = self._mcp_sees_all()
        uid = self.env.uid
        company = ["|", ("company_id", "=", False), ("company_id", "in", self.env.companies.ids)]
        Req = self.env["mn.mcp.approval.request"]
        pending = Req.search(company + [("state", "=", "pending")], order="create_date asc", limit=50)
        Hit = self.env["mn.mcp.shield.hit"].sudo()
        hit_domain = company + [("create_date", ">=", self._mcp_today_start())]
        if not sees_all:
            hit_domain.append(("user_id", "=", uid))
        hits_today = Hit.search_count(hit_domain)
        gauges = self.env["mn.mcp.budget"]._mcp_gauges()
        near = [g for g in gauges if g["state"] in ("warn", "block")]
        today_rows = self._mcp_rows(self._mcp_today_start())
        clients = len({r["client_name"] for r in today_rows if r["client_name"]})
        calls = len(today_rows)
        chain = data.get("chain") or {}
        top_near = max(near, key=lambda g: g["pct"]) if near else None
        headline = _(
            "%(calls)s AI calls today from %(clients)s AI clients: %(waiting)s waiting for approval, %(budget)s "
            "budget(s) near the cap, %(hits)s values masked or blocked by the shield, audit chain %(chain)s.",
            calls=_fig(_num(calls)), clients=_fig(_num(clients)),
            waiting=_fig(_num(len(pending)), "!" if pending else "+"),
            budget=_fig(_num(len(near)), "~" if near else "+"),
            hits=_fig(_num(hits_today), "~" if hits_today else "+"),
            chain=_fig(_("intact") if chain.get("ok", True) else _("broken"), "+" if chain.get("ok", True) else "!"))
        data["headline"] = headline
        extra = [
            {"key": "approvals", "label": _("Waiting for approval"), "value": _num(len(pending)),
             "tone": "bad" if pending else "good"},
            {"key": "shield", "label": _("Shield hits today"), "value": _num(hits_today),
             "tone": "warn" if hits_today else "neutral"},
            {"key": "budget", "label": _("Fullest budget"),
             "value": ("%s%%" % int(top_near["pct"])) if top_near else "-",
             "tone": ("bad" if top_near["state"] == "block" else "warn") if top_near else "good"},
        ]
        readings = data.get("readings") or []
        keep = {"calls", "success", "errors", "p95", "tokens"}
        data["readings"] = [r for r in readings if r["key"] in keep] + extra + \
            [r for r in readings if r["key"] == "chain"]
        data["pending"] = [{"id": r.id, "name": r.name, "tool": r.tool_name or "", "model": r.model_name or "",
                            "requester": r.user_id.name or "",
                            "age": self.env["mn.mcp.glass"]._age_label(
                                (now - r.create_date).total_seconds() / 3600.0 if r.create_date else 0),
                            "ok": True} for r in pending[:6]]
        data["budgets"] = gauges[:6]
        data["lanes"] = [
            {"key": "approvals", "value": _num(len(pending)), "label": _("waiting for approval"),
             "tone": "bad" if pending else "good"},
            {"key": "security", "value": _num(hits_today), "label": _("shield hits today"),
             "tone": "warn" if hits_today else "good"},
            {"key": "usage", "value": _num(len(near)), "label": _("budgets near the cap"),
             "tone": "warn" if near else "good"},
            {"key": "connections", "value": _num(clients), "label": _("AI clients today"), "tone": "neutral"},
        ]
        data["kicker"] = _("MCP Server · Home")
        return data
