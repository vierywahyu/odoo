# -*- coding: utf-8 -*-
"""Demo story for the cockpits (integrate, wave L6): runs once from ``demo/mcp_demo.xml`` after the 60-day audit.

Everything append-only goes through the real code paths, so every hash chain stays verified:

* 20 approval requests through ``tools_call`` as the demo keys (rule "edits of 3 contacts or more", team-scoped to
  the demo group); 6 approved and executed, 3 denied (another user decides), 2 expired, 9 waiting. Only fields that
  are NOT in the request chain (``create_date``, ``decided_at``, ``executed_at``) are back-dated, by SQL.
* the change journal: small edits by the Copilot key, one whole session undone by the manager, then more edits.
* shield hits: real ones (the Claude key reads customers holding an IBAN, a card and an injection note), plus
  back-dated hit rows over 30 days pointing at demo audit rows (hits are not chained; no raw value is stored).
* beta Tasks (one done through the real runner, one queued, one cancelled) and event subscriptions with detected
  events, plus two security webhooks fired through the simulator.
* budgets (one near its cap), OAuth clients with live tokens, export targets (one run through the simulator), one
  evidence pack, then the usage rollup over the whole audit log.
Tests never rely on any of it (``MCP_DEMO_SCALE`` only changes the audit volume).
"""
import hashlib
import logging
import random
from datetime import timedelta

from odoo import api, fields, models

from ..engines import core_tools as T

_logger = logging.getLogger(__name__)

X = "mn_mcp_server.%s"


class McpGlassDemo(models.AbstractModel):
    _name = "mn.mcp.glass.demo"
    _description = "MCP cockpit demo builder"

    @api.model
    def _ref(self, name):
        return self.env.ref(X % name, raise_if_not_found=False)

    @api.model
    def _call(self, key, name, arguments):
        user_env = self.env(user=key.user_id.id, su=False, context={"lang": "en_US"})
        try:
            with self.env.cr.savepoint():
                return self.env["mn.mcp.engine"].sudo().tools_call(key, user_env, {"name": name,
                                                                                     "arguments": arguments})
        except Exception as exc:  # noqa: BLE001 - one failed demo call never stops the install
            _logger.info("MCP demo call %s skipped: %s", name, exc)
            return {}

    @api.model
    def _mcp_load_glass_demo(self):
        if self.env["mn.mcp.approval.request"].sudo().search_count([]):
            return False
        keys = {n: self._ref("demo_key_%s" % n) for n in ("claude", "chatgpt", "cursor", "copilot", "claude_ar")}
        if not all(keys.values()):
            return False
        rnd = random.Random(20261206)
        self._mcp_demo_journal(keys, rnd)
        self._mcp_demo_requests(keys, rnd)
        self._mcp_demo_shield(keys, rnd)
        self._mcp_demo_budgets(keys)
        self._mcp_demo_oauth()
        self._mcp_demo_export()
        self._mcp_demo_beta(keys)
        self.env.flush_all()
        self.env["mn.mcp.usage.day"].sudo()._mcp_rollup(full=True, settle_seconds=0)
        return True

    # ------------------------------------------------------------------ journal + one undone session
    @api.model
    def _mcp_demo_journal(self, keys, rnd):
        Partner = self.env["res.partner"]
        partners = Partner.search([("id", "in", [p.id for p in (self._ref("demo_partner_%02d" % i)
                                                                    for i in range(1, 21)) if p])])
        if len(partners) < 8:
            return
        copilot, chatgpt = keys["copilot"], keys["chatgpt"]
        cities = ["الرياض", "جدة", "Dubai", "Doha", "Kuwait City", "Manama"]
        # session 1 (Copilot): three small edits, then the manager undoes the whole session
        for p in partners[:2]:
            self._call(copilot, "odoo_write", {"model": "res.partner", "ids": p.ids,
                                               "values": {"city": rnd.choice(cities)}})
        self._call(copilot, "odoo_write", {"model": "res.partner", "ids": partners[2:3].ids,
                                           "values": {"phone": False, "website": "https://example.com"}})
        Session = self.env["mn.mcp.session"].sudo()
        session = Session.search([("api_key_id", "=", copilot.id)], order="id desc", limit=1)
        manager = self._ref("demo_user_manager")
        if session and manager:
            rows = session.journal_ids.filtered(lambda r: r.undo_state == "none")
            rows.with_user(manager).with_context(lang="en_US")._mcp_undo()
        # close the session window so the next calls open a new one
        self.env.cr.execute("UPDATE mn_mcp_session SET last_seen = last_seen - interval '2 hours', "
                            "started_at = started_at - interval '2 hours', client_name = %s WHERE api_key_id = %s",
                            ("Microsoft Copilot Studio", copilot.id))
        # session 2 (ChatGPT): edits and a new contact, kept
        for p in partners[3:6]:
            self._call(chatgpt, "odoo_write", {"model": "res.partner", "ids": p.ids,
                                               "values": {"comment": "Follow-up call booked by the assistant."}})
        self._call(chatgpt, "odoo_create", {"model": "res.partner", "values": {
            "name": "Al Noor Logistics", "city": "Abu Dhabi", "is_company": True}})
        self._call(copilot, "odoo_write", {"model": "res.partner", "ids": partners[6:7].ids,
                                           "values": {"city": "الخبر"}})
        self.env.cr.execute("UPDATE mn_mcp_session SET client_name = %s WHERE api_key_id = %s AND client_name IS NULL",
                            ("ChatGPT", chatgpt.id))
        self.env.cr.execute("UPDATE mn_mcp_session SET client_name = %s WHERE api_key_id = %s AND client_name IS NULL",
                            ("Microsoft Copilot Studio", copilot.id))
        Session.invalidate_model()

    # ------------------------------------------------------------------ approval requests
    @api.model
    def _mcp_demo_requests(self, keys, rnd):
        Req = self.env["mn.mcp.approval.request"].sudo()
        users = self.env["res.users"].sudo().with_context(active_test=False).search([])
        partners = self.env["res.partner"].search([("id", "not in", users.partner_id.ids + self.env.ref(
            "base.main_company").partner_id.ids), ("type", "=", "contact")], limit=60)
        if len(partners) < 6:
            return
        askers = [keys["copilot"], keys["claude"], keys["chatgpt"], keys["claude_ar"]]
        edits = [{"comment": "Moved to the key-account team."}, {"website": "https://nakheel.example"},
                 {"comment": "Payment terms: 30 days."}, {"city": "Riyadh"}, {"comment": "Credit hold lifted."},
                 {"comment": "عميل استراتيجي: مراجعة ربع سنوية."}, {"comment": "Statement sent by the assistant."}]
        made = Req.browse()
        for i in range(20):
            key = askers[i % len(askers)]
            n = 3 + rnd.randrange(0, 9)
            ids = rnd.sample(partners.ids, min(n, len(partners)))
            values = dict(edits[i % len(edits)])
            if "comment" in values:
                values["comment"] = "%s (%s)" % (values["comment"], i + 1)
            out = self._call(key, "odoo_write", {"model": "res.partner", "ids": ids, "values": values})
            rid = ((out or {}).get("_meta") or {}).get("mn_mcp/approval", {}).get("request_id")
            if rid:
                made |= Req.browse(rid)
        if not made:
            return
        approver, manager = self._ref("demo_user_approver"), self._ref("demo_user_manager")
        reqs = made.sorted("id")
        now = fields.Datetime.now()
        plan = ["approve"] * 6 + ["deny"] * 3 + ["expire"] * 2
        notes = {"deny": ["Too many contacts at once: split it by region.", "Not during the audit week.",
                          "يرجى التأكد من البيانات أولاً."]}
        for i, req in enumerate(reqs):
            what = plan[i] if i < len(plan) else "wait"
            decider = approver if req.user_id != approver else manager
            if what in ("approve", "deny"):
                note = notes["deny"][i % 3] if what == "deny" else False
                req.with_context(lang="en_US")._mcp_decide(what, decider, req.args_digest, note)
            elif what == "expire":
                req._mcp_set_state("expired")
                req._mcp_close_activities()
            # back-date (create_date / decided_at / executed_at are not in the request chain)
            if what == "wait":
                age = timedelta(hours=[0.4, 1.5, 2.5, 3.2, 5, 7, 11, 19, 30][(i - len(plan)) % 9])
            else:
                age = timedelta(days=1 + (i * 7) % 26, hours=rnd.randrange(1, 9))
            created = now - age
            decided = created + timedelta(minutes=rnd.randrange(12, 300))
            self.env.cr.execute(
                "UPDATE mn_mcp_approval_request SET create_date = %s, decided_at = CASE WHEN decided_at IS NULL "
                "THEN NULL ELSE %s END, executed_at = CASE WHEN executed_at IS NULL THEN NULL ELSE %s END "
                "WHERE id = %s", (created, decided, decided + timedelta(seconds=2), req.id))
        Req.invalidate_model()
        # the request chain hashes each row's create_date: the loader that wrote this history (nobody has seen it
        # yet, no request existed before) re-chains it once over the back-dated times, like the audit loader does
        from ..engines import hashchain
        self.env.cr.execute("UPDATE mn_mcp_chain_head SET last_hash = %s, rows = 0 WHERE chain = %s",
                            (hashchain.GENESIS, Req._mcp_chain_name))
        self.env["mn.mcp.chain.head"].invalidate_model()
        Req.search([]).sorted("id")._mcp_chain_link()

    # ------------------------------------------------------------------ shield hits
    @api.model
    def _mcp_demo_shield(self, keys, rnd):
        Audit = self.env["mn.mcp.audit"].sudo()
        claude = keys["claude"]
        ar = [p for p in (self._ref("demo_partner_ar_%02d" % i) for i in range(1, 9)) if p]
        if ar:
            self._call(claude, "odoo_search_read", {"model": "res.partner", "domain": [["id", "in", [p.id for p in ar]]],
                                                    "fields": ["name", "city", "comment"]})
            Audit.log(api_key_id=claude.id, method="tools/call", status="ok", tool_name="odoo_search_read",
                      model_target="res.partner", client_name="Claude", error_msg=False)
        rules = {n: self._ref("mcp_shield_rule_%s" % n) for n in ("iban", "card", "sa_id", "injection", "ae_id")}
        rules = {n: r for n, r in rules.items() if r}
        if not rules:
            return
        rows = Audit.search_read([("api_key_id", "in", [k.id for k in keys.values()]), ("status", "=", "ok"),
                                  ("tool_name", "in", ("odoo_search_read", "odoo_read_group", "partners_without_email")),
                                  ("create_date", ">=", fields.Datetime.now() - timedelta(days=30))],
                                 ["create_date", "api_key_id", "user_id", "company_id", "tool_name"], limit=4000)
        if not rows:
            return
        weights = {"iban": 5, "card": 2, "sa_id": 3, "injection": 2, "ae_id": 1}
        names = list(rules)
        paths = ["records[%d].comment", "records[%d].street", "records[%d].street2", "records[%d].name"]
        cols = ["rule_id", "kind", "action", "audit_id", "api_key_id", "user_id", "company_id", "surface", "path",
                "sha256", "score", "signals", "create_date", "write_date", "create_uid", "write_uid"]
        values = []
        for row in rnd.sample(rows, min(len(rows), max(12, len(rows) // 12))):
            name = rnd.choices(names, [weights.get(n, 1) for n in names])[0]
            rule = rules[name]
            injection = rule.kind == "injection"
            at = row["create_date"]
            values.append((
                rule.id, rule.kind, rule.action if not (name == "card" and rnd.random() < 0.15) else "block",
                row["id"], row["api_key_id"][0], (row["user_id"] or [None])[0],
                (row["company_id"] or [None])[0], row["tool_name"],
                rnd.choice(paths) % rnd.randrange(0, 20),
                hashlib.sha256(("demo-%s-%s" % (row["id"], name)).encode()).hexdigest(),
                rnd.randrange(55, 96) if injection else 0,
                "override_instructions,exfiltration" if injection else None,
                at, at, self.env.uid, self.env.uid))
        if values:
            T.sql_bulk_insert(self.env.cr, "mn_mcp_shield_hit", cols, values)
            self.env["mn.mcp.shield.hit"].invalidate_model()

    # ------------------------------------------------------------------ budgets
    @api.model
    def _mcp_demo_budgets(self, keys):
        Budget = self.env["mn.mcp.budget"].sudo().with_context(mail_create_nolog=True, tracking_disable=True)
        company = self.env.ref("base.main_company")
        made = [
            (Budget.create({"name": "Company AI tokens per month", "scope": "company", "company_id": company.id,
                            "period": "month", "cap_kind": "tokens", "cap": 2500000, "warn_pct": 80,
                            "action": "warn"}), 0.42),
            (Budget.create({"name": "Copilot Studio calls per day", "scope": "key",
                            "api_key_id": keys["copilot"].id, "period": "day", "cap_kind": "calls", "cap": 400,
                            "warn_pct": 80, "action": "warn"}), 0.86),
            (Budget.create({"name": "ChatGPT connector calls per month", "scope": "key",
                            "api_key_id": keys["chatgpt"].id, "period": "month", "cap_kind": "calls",
                            "cap": 9000, "warn_pct": 85, "action": "warn"}), 0.58),
            (Budget.create({"name": "Cursor tokens per day", "scope": "key", "api_key_id": keys["cursor"].id,
                            "period": "day", "cap_kind": "tokens", "cap": 300000, "warn_pct": 80,
                            "action": "warn"}), 0.23),
        ]
        for budget, share in made:
            _start, period_key = budget._mcp_period()
            used = int(budget.cap * share)
            col = "used_tokens" if budget.cap_kind == "tokens" else "used_calls"
            self.env.cr.execute("UPDATE mn_mcp_budget SET period_key = %s, " + col + " = %s WHERE id = %s",  # noqa: S608
                                (period_key, used, budget.id))
        Budget.invalidate_model()

    # ------------------------------------------------------------------ beta Tasks / Events + webhooks
    @api.model
    def _mcp_demo_beta(self, keys):
        """Tasks and Events (beta) and security webhooks, through their own code paths. Idempotent."""
        Task = self.env["mn.mcp.task"].sudo()
        if not Task.search_count([]):
            partners = self.env["res.partner"].sudo().search([("is_company", "=", True)], limit=40, order="id")
            done = Task._mcp_create(keys["cursor"], "odoo_search_read", {
                "model": "res.partner", "domain": [["is_company", "=", True]], "fields": ["name", "city"],
                "limit": 200})
            done._mcp_run()
            done2 = Task._mcp_create(keys["chatgpt"], "odoo_read_group", {
                "model": "res.partner", "domain": [], "groupby": ["country_id"], "fields": ["id:count"]})
            done2._mcp_run()
            Task._mcp_create(keys["claude"], "odoo_write", {
                "model": "res.partner", "ids": partners.ids, "values": {"comment": "Reviewed in the Q4 data clean-up."}})
            Task._mcp_create(keys["copilot"], "odoo_write", {
                "model": "res.partner", "ids": partners.ids[:12], "values": {"lang": "ar_001"}})._mcp_cancel()
        Sub = self.env["mn.mcp.event.sub"].sudo()
        if not Sub.search_count([]):
            new_customers = Sub.create({"name": "New contacts", "api_key_id": keys["claude"].id,
                                        "model_name": "res.partner", "trigger": "create",
                                        "domain": "[('is_company', '=', True)]", "delivery": "poll"})
            Sub.create({"name": "Contacts updated (to the sales channel)", "api_key_id": keys["chatgpt"].id,
                        "model_name": "res.partner", "trigger": "write", "delivery": "webhook",
                        "webhook_url": "https://hooks.nakheel.example/mcp/contacts"})
            self.env.flush_all()
            self.env.cr.execute("UPDATE mn_mcp_event_sub SET create_date = now() - interval '7 days'")
            Sub.invalidate_model()
            Sub.search([])._mcp_scan()
            Sub._mcp_poll(keys["claude"], new_customers.id, limit=10)
        Hook = self.env["mn.mcp.webhook"].sudo()
        if not Hook.search_count([]):
            Hook.create({"name": "Security channel (refused calls, quota)",
                         "url": "https://hooks.slack.example/services/nakheel/ai-security",
                         "event_types": "auth_fail,forbidden,over_quota"})
            Hook.create({"name": "On-call (errors)", "url": "https://oncall.nakheel.example/hooks/mcp",
                         "event_types": "error"})
            for status in ("forbidden", "over_quota", "auth_fail", "error", "forbidden"):
                try:
                    with self.env.cr.savepoint():
                        Hook.fire({"status": status, "tool": "odoo_write", "key": keys["copilot"].name})
                except Exception as exc:  # noqa: BLE001
                    _logger.info("MCP demo webhook skipped: %s", exc)

    # ------------------------------------------------------------------ OAuth clients + tokens
    @api.model
    def _mcp_demo_oauth(self):
        Client = self.env["mn.mcp.oauth.client"].sudo()
        Token = self.env["mn.mcp.oauth.token"].sudo()
        now = fields.Datetime.now()
        base = (self.env["ir.config_parameter"].sudo().get_str("web.base.url") or "").rstrip("/")
        rows = [("Claude (claude.ai)", "https://claude.ai/oauth/mcp-client-metadata", "demo_user_analyst", 2),
                ("ChatGPT connector", "chatgpt-connector-nakheel", "demo_user_manager", 1),
                ("Microsoft Copilot Studio", "copilot-studio-nakheel", "demo_user_arabic", 0),
                ("VS Code (GitHub Copilot)", "vscode-copilot-nakheel", "demo_user_auditor", 9)]
        for name, client_id, user_x, days_ago in rows:
            client = Client.create({"name": name, "client_id": client_id,
                                    "redirect_uris": "https://claude.ai/api/mcp/auth_callback"})
            self.env.cr.execute("UPDATE mn_mcp_oauth_client SET last_seen = %s WHERE id = %s",
                                (now - timedelta(days=days_ago, hours=1), client.id))
            user = self._ref(user_x)
            if user and days_ago < 5:
                try:
                    with self.env.cr.savepoint():
                        Token.issue(client, user, "odoo:read", base + T.MAIN_PATH)
                except Exception as exc:  # noqa: BLE001
                    _logger.info("MCP demo token skipped: %s", exc)
        Client.invalidate_model()

    # ------------------------------------------------------------------ export targets + evidence
    @api.model
    def _mcp_demo_export(self):
        Target = self.env["mn.mcp.export.target"].sudo()
        otlp = Target.create({"name": "Grafana Cloud (OTLP traces)", "kind": "otlp", "otlp_signal": "spans",
                              "endpoint": "https://otlp-gateway.grafana.example/otlp/v1/traces"})
        Target.create({"name": "Splunk HEC (SOC)", "kind": "splunk_hec",
                       "endpoint": "https://splunk.nakheel.example:8088/services/collector/event"})
        try:
            with self.env.cr.savepoint():
                otlp._mcp_export_once(max_rounds=3)
        except Exception as exc:  # noqa: BLE001
            _logger.info("MCP demo export skipped: %s", exc)
        today = fields.Date.context_today(self)
        try:
            with self.env.cr.savepoint():
                pack = self.env["mn.mcp.evidence"].sudo().create({
                    "company_id": self.env.ref("base.main_company").id,
                    "date_from": today - timedelta(days=30), "date_to": today - timedelta(days=1)})
                pack.action_mcp_generate()
        except Exception as exc:  # noqa: BLE001
            _logger.info("MCP demo evidence skipped: %s", exc)
