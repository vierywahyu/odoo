# -*- coding: utf-8 -*-
"""Demo audit history: 60 days of back-dated, hash-chained calls so Home and the Live Monitor photograph well.

Called once from ``demo/mcp_demo.xml``. Rows are written in chronological order with plain INSERTs (the ORM would
stamp ``create_date`` with now): each row's timestamp is part of its hashed payload BEFORE hashing, and nothing is
updated afterwards, so ``mn.mcp.audit._mcp_verify_chain()`` stays green. ``MCP_DEMO_SCALE`` (env, default 1.0)
scales the volume (tests run with 0.1). Tests never rely on these rows.
"""
import os
import random
from datetime import timedelta

from odoo import api, fields, models

from ..engines import core_tools as T
from ..engines import hashchain
from ..engines import tokens as TK

#: (tool, model, weight, typical latency ms, typical response chars)
DEMO_TOOLS = [
    ("odoo_search_read", "res.partner", 26, 140, 5200),
    ("odoo_read_group", "res.partner", 9, 210, 1800),
    ("odoo_search_count", "res.partner", 8, 60, 40),
    ("odoo_fields_get", "res.partner", 5, 320, 14000),
    ("odoo_name_search", "res.partner", 7, 70, 600),
    ("metric_partner_count", "res.partner", 6, 90, 220),
    ("metric_companies_by_country", "res.partner", 4, 160, 1400),
    ("partners_without_email", "res.partner", 6, 110, 2400),
    ("contacts_by_city", "res.partner", 4, 150, 1600),
    ("odoo_glossary", None, 3, 40, 900),
    ("odoo_describe_model", "res.partner", 3, 50, 1100),
    ("odoo_write", "res.partner", 4, 180, 30),
    ("odoo_create", "res.partner", 3, 220, 20),
    ("odoo_message_post", "res.partner", 2, 260, 40),
    ("odoo_unlink", "res.partner", 1, 90, 900),
]
CLIENTS = ["Claude", "Claude Desktop", "ChatGPT", "Cursor", "GitHub Copilot", "Microsoft Copilot Studio"]
#: the AI clients a key is used from (by a word of its name); other keys use CLIENTS
KEY_CLIENTS = (("Copilot", ["Microsoft Copilot Studio", "GitHub Copilot"]), ("ChatGPT", ["ChatGPT"]),
               ("Cursor", ["Cursor", "GitHub Copilot"]), ("Claude", ["Claude", "Claude Desktop"]))


class McpDemo(models.AbstractModel):
    _name = "mn.mcp.demo"
    _description = "MCP demo data loader"

    @api.model
    def _mcp_demo_scale(self):
        try:
            return max(0.02, float(os.environ.get("MCP_DEMO_SCALE") or 1.0))
        except ValueError:
            return 1.0

    @api.model
    def _mcp_key_clients(self, key):
        for word, clients in KEY_CLIENTS:
            if word.lower() in (key.name or "").lower():
                return clients
        return CLIENTS

    @api.model
    def _mcp_load_demo_audit(self, key_xmlids, days=30):
        Audit = self.env["mn.mcp.audit"].sudo()
        keys = [self.env.ref(x, raise_if_not_found=False) for x in key_xmlids]
        keys = [k for k in keys if k]
        if not keys or Audit.search_count([("api_key_id", "in", [k.id for k in keys])]):
            return 0
        rnd = random.Random(20261206)
        scale = self._mcp_demo_scale()
        now = fields.Datetime.now().replace(microsecond=0)
        start = now - timedelta(days=days)
        weights = [t[2] for t in DEMO_TOOLS]
        stamps = []
        for day in range(days + 1):
            base = start + timedelta(days=day)
            weekday = base.weekday()
            volume = 120 if weekday < 4 else (60 if weekday == 4 else 35)
            if base.date() == now.date():
                volume = 160  # the day the screenshots are taken reads as a working day
            volume = int(volume * (0.75 + 0.5 * rnd.random()) * (1 + day / (2.5 * days)) * scale)
            for _i in range(max(1, volume)):
                hour = min(23, max(0, int(rnd.gauss(12, 3.2))))
                if base.date() == now.date():  # today: the whole day's volume, up to now (the Home reads "today")
                    hour = rnd.randrange(0, now.hour + 1)
                at = base.replace(hour=hour, minute=rnd.randrange(60), second=rnd.randrange(60))
                if at <= now:
                    stamps.append(at)
        stamps.sort()
        self.env.flush_all()
        cr = self.env.cr
        heads = {}
        rows = 0
        for at in stamps:
            key = keys[min(len(keys) - 1, int(abs(rnd.gauss(0, 1.6))))]
            tool, model, _w, ms, size = rnd.choices(DEMO_TOOLS, weights)[0]
            if not key.perm_write and tool in ("odoo_write", "odoo_create", "odoo_message_post", "odoo_unlink"):
                tool, model, _w, ms, size = DEMO_TOOLS[0]
            roll = rnd.random()
            status, error = "ok", None
            if roll < 0.008 and tool in ("odoo_write", "odoo_unlink"):
                status, error = "held", "approval requested: APR/%s/%04d" % (at.year, rnd.randrange(1, 400))
            elif roll < 0.018:
                status, error = "forbidden", "Model 'hr.employee' out of scope"
                model = "hr.employee"
            elif roll < 0.026:
                status, error = "error", "Invalid field 'mobile_phone' on model 'res.partner'"
            elif roll < 0.03:
                status, error = "over_quota", "Rate limit (60/min) exceeded"
            latency = max(8, int(rnd.lognormvariate(0, 0.45) * ms))
            chars = max(20, int(size * (0.4 + rnd.random()))) if status == "ok" else 160
            payload_text = "x" * chars
            vals = {
                "api_key_id": key.id, "user_id": key.user_id.id, "company_id": key.company_id.id,
                "method": "tools/call", "tool_name": tool, "model_target": model, "record_ids": None,
                "args_hash": "%032x" % rnd.getrandbits(128), "ip": "10.0.%d.%d" % (rnd.randrange(4), rnd.randrange(2, 250)),
                "latency_ms": latency, "status": status, "error_msg": error,
                "trace_id": "%032x" % rnd.getrandbits(128), "est_tokens": TK.estimate(payload_text) if status == "ok" else 0,
                "bytes_out": chars if status == "ok" else 0, "client_name": rnd.choice(self._mcp_key_clients(key)),
            }
            ckey = key.company_id.id or 0
            if ckey not in heads:
                head_id, prev, _n = Audit._mcp_lock_head(ckey)
                heads[ckey] = [head_id, prev, 0, 0]
            prev = heads[ckey][1]
            row_hash = hashchain.link_hash(prev, Audit._mcp_payload(vals, at))
            cols = list(vals) + ["create_date", "write_date", "create_uid", "write_uid", "prev_hash", "row_hash"]
            values = [vals[c] for c in vals] + [at, at, self.env.uid, self.env.uid, prev, row_hash]
            ids = T.sql_bulk_insert(cr, "mn_mcp_audit", cols, [tuple(values)])
            heads[ckey][1] = row_hash
            heads[ckey][2] = ids[0]
            heads[ckey][3] += 1
            rows += 1
        for head_id, last_hash, last_id, added in heads.values():
            Audit._mcp_advance_head(head_id, last_hash, last_id, added)
        Audit.invalidate_model()
        for key in keys:
            n = Audit.search_count([("api_key_id", "=", key.id)])
            last = Audit.search([("api_key_id", "=", key.id)], order="id desc", limit=1)
            key.sudo().write({"total_calls": n, "last_used": last.create_date, "last_ip": last.ip})
        return rows
