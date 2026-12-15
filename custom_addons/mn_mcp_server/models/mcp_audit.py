# -*- coding: utf-8 -*-
"""Every MCP call gets logged: the single source of truth for what the AI did.

20.0 adds a tamper-evident chain (plan §2, D9):

* ``prev_hash`` / ``row_hash``: SHA-256 chain per company (``engines/hashchain.py``), written in ``create`` while the
  company's head row (``mn.mcp.audit.head``) is locked FOR UPDATE, so two concurrent requests can never fork the
  chain (the second one gets a serialization failure and Odoo retries the request).
* the hashed payload carries the row's own timestamp (``create_date``), so a back-dated loader (demo, migration)
  hashes the time it writes and nothing is updated afterwards.
* append-only: ``write`` / ``unlink`` are refused, also under sudo, unless the context carries the
  ``core_tools.INTERNAL`` sentinel (the retention purge ``_cron_cleanup`` and the migration backfill only).
* ``_mcp_verify_chain()`` recomputes every row; after a purge the oldest surviving row's ``prev_hash`` is the anchor.
* ``trace_id``, ``est_tokens`` (``engines/tokens.py``), ``bytes_out`` and ``client_name`` are written by the
  transport after the response is serialised.
"""
import hashlib
import json
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import UserError

from ..engines import core_tools as T
from ..engines import hashchain
from ..engines import retention

#: the fields that go into the chain, in this order (the payload is a dict: order does not matter for the hash)
CHAIN_FIELDS = ("api_key_id", "user_id", "method", "tool_name", "model_target", "record_ids", "args_hash", "ip",
                "latency_ms", "status", "error_msg", "trace_id", "est_tokens", "bytes_out", "client_name")
#: statuses that are not a failure: the call ran (ok) or waits for a human (held: approval or confirmation)
GOOD_STATUSES = ("ok", "held")


def _transport_meta():
    """The per-request meta of the /mn_mcp transport (it sets ``trace_id``), or None (playground, cron, tests)."""
    try:
        from odoo.http import request
        meta = request.httprequest.environ.get("mn_mcp.meta") if request else None
    except Exception:  # noqa: BLE001 - no request bound to this thread
        return None
    return meta if isinstance(meta, dict) and meta.get("trace_id") else None


class McpAuditHead(models.Model):
    """The last hash of each company's audit chain (one row per company; ``company_key`` 0 = no company)."""
    _name = "mn.mcp.audit.head"
    _description = "MCP audit chain head"

    company_key = fields.Integer(required=True, index=True)
    last_hash = fields.Char(default=hashchain.GENESIS)
    last_id = fields.Integer()
    rows = fields.Integer()

    _company_key_unique = models.Constraint("unique(company_key)", "One chain head per company.")


class McpAudit(models.Model):
    _name = "mn.mcp.audit"
    _description = "MCP audit log"
    _order = "create_date desc, id desc"

    create_date = fields.Datetime(readonly=True, index=True)
    api_key_id = fields.Many2one("mn.mcp.api_key", required=True, ondelete="restrict", index=True)
    user_id = fields.Many2one("res.users", readonly=True, index=True,
        help="The user the key ran as when the call was made (frozen at the call: the chain covers it).")
    company_id = fields.Many2one("res.company", readonly=True, index=True)
    method = fields.Char(required=True, index=True,
        help="JSON-RPC method that was called.")
    tool_name = fields.Char(string="Tool", index=True,
        help="Which tool the call asked for. 'method' only ever says "
             "tools/call, which does not tell you what the AI actually did.")
    model_target = fields.Char(string="Target model")
    record_ids = fields.Char(string="Target ids")
    args_hash = fields.Char(string="Args hash",
        help="SHA-256 of the request body, for non-repudiation.")
    ip = fields.Char()
    latency_ms = fields.Integer()
    status = fields.Selection([
        ("ok", "OK"),
        ("auth_fail", "Authentication failed"),
        ("forbidden", "Forbidden (out of scope)"),
        ("error", "Error"),
        ("over_quota", "Over quota or budget"),
        ("held", "Held for approval or confirmation"),
    ], required=True, default="ok", index=True)
    error_msg = fields.Char()
    # 20.0
    trace_id = fields.Char(index=True, help="W3C trace id of the call (traceparent header, or generated).")
    est_tokens = fields.Integer(string="Est. tokens", help="Estimated tokens of the response the AI read (~chars/4).")
    bytes_out = fields.Integer(string="Bytes out")
    client_name = fields.Char(string="Client", index=True, help="clientInfo.name / User-Agent of the AI client.")
    prev_hash = fields.Char(readonly=True, copy=False)
    row_hash = fields.Char(readonly=True, copy=False, index=True)

    @api.depends("tool_name", "method")
    def _compute_display_name(self):
        for rec in self:
            rec.display_name = "#%s · %s" % (rec.id or "", rec.tool_name or rec.method or "")

    # ------------------------------------------------------------------ chain
    @api.model
    def _mcp_payload(self, vals, at):
        """The canonical payload of one row (a dict of plain values)."""
        payload = {f: (vals.get(f) if vals.get(f) not in (None, False) else None) for f in CHAIN_FIELDS}
        payload["company_id"] = vals.get("company_id") or None
        payload["at"] = fields.Datetime.to_string(at) if at else None
        return payload

    @api.model
    def _mcp_record_payload(self):
        self.ensure_one()
        vals = {}
        for f in CHAIN_FIELDS:
            value = self[f]
            vals[f] = value.id if isinstance(value, models.BaseModel) else value
        vals["company_id"] = self.company_id.id
        return self._mcp_payload(vals, self.create_date)

    @api.model
    def _mcp_lock_head(self, company_key):
        """Lock (and create if missing) the chain head of a company; return (head_id, last_hash, rows)."""
        cr = self.env.cr
        cr.execute("""INSERT INTO mn_mcp_audit_head (company_key, last_hash, last_id, rows, create_uid, write_uid,
                                                     create_date, write_date)
                      VALUES (%s, %s, 0, 0, %s, %s, now() at time zone 'UTC', now() at time zone 'UTC')
                      ON CONFLICT (company_key) DO NOTHING""",
                   (company_key, hashchain.GENESIS, self.env.uid, self.env.uid))
        cr.execute("SELECT id, last_hash, rows FROM mn_mcp_audit_head WHERE company_key = %s FOR UPDATE",
                   (company_key,))
        return cr.fetchone()

    @api.model
    def _mcp_advance_head(self, head_id, last_hash, last_id, added):
        self.env.cr.execute("""UPDATE mn_mcp_audit_head SET last_hash = %s, last_id = %s, rows = rows + %s,
                                      write_date = now() at time zone 'UTC' WHERE id = %s""",
                            (last_hash, last_id, added, head_id))
        self.env["mn.mcp.audit.head"].invalidate_model()

    @api.model_create_multi
    def create(self, vals_list):
        Key = self.env["mn.mcp.api_key"].sudo()
        for vals in vals_list:
            key = Key.browse(vals.get("api_key_id")).exists()
            if key:
                vals.setdefault("user_id", key.user_id.id)
                vals.setdefault("company_id", key.company_id.id)
            for f in ("prev_hash", "row_hash"):
                vals.pop(f, None)
        records = super().create(vals_list)
        records.flush_recordset()
        cr = self.env.cr
        for company_key in sorted({r.company_id.id or 0 for r in records}):
            group = records.filtered(lambda r, k=company_key: (r.company_id.id or 0) == k).sorted("id")
            head_id, prev, _rows = self._mcp_lock_head(company_key)
            for rec in group:
                row_hash = hashchain.link_hash(prev, rec._mcp_record_payload())
                cr.execute("UPDATE mn_mcp_audit SET prev_hash = %s, row_hash = %s WHERE id = %s",
                           (prev, row_hash, rec.id))
                prev = row_hash
            self._mcp_advance_head(head_id, prev, group[-1].id, len(group))
        records.invalidate_recordset(["prev_hash", "row_hash"])
        return records

    def write(self, vals):
        if not T.is_internal(self.env):
            raise UserError(_("The MCP audit log is append-only: rows cannot be changed."))
        return super().write(vals)

    def unlink(self):
        if not T.is_internal(self.env):
            raise UserError(_("The MCP audit log is append-only: rows are removed only by the retention purge."))
        return super().unlink()

    @api.model
    def _mcp_verify_chain(self, company_key=None, since=None):
        """Recompute the chain of one company (``company_key`` = company id or 0) or of every company; ``since``
        (datetime) checks only the rows from then on (anchored at the first of them: the Home reading).

        Returns ``{"ok", "checked", "first_broken_id", "reason", "companies": {key: result}}``."""
        cr = self.env.cr
        self.flush_model()
        if company_key is None:
            cr.execute("SELECT DISTINCT COALESCE(company_id, 0) FROM mn_mcp_audit")
            keys = sorted(r[0] for r in cr.fetchall())
        else:
            keys = [company_key]
        out = {"ok": True, "checked": 0, "first_broken_id": None, "reason": "", "companies": {}}
        for key in keys:
            domain = [("company_id", "=", key or False)]
            if since:
                domain.append(("create_date", ">=", since))
            ids = self.sudo().with_context(active_test=False).search(domain, order="id").ids
            rows = []
            for chunk in retention.batches(ids, 5000):
                for rec in self.sudo().browse(chunk):
                    rows.append({"seq": rec.id, "payload": rec._mcp_record_payload(),
                                 "prev_hash": rec.prev_hash, "hash": rec.row_hash})
                self.invalidate_model()
            res = hashchain.verify(rows, anchored=True)
            out["companies"][key] = res
            out["checked"] += res["checked"]
            if not res["ok"] and out["ok"]:
                out.update(ok=False, first_broken_id=res["first_broken_seq"], reason=res["reason"])
        return out

    @api.model
    def _mcp_backfill_chain(self):
        """Chain the rows that have no hash yet (a 19.0 database after the upgrade), oldest first per company.
        Rows already chained are left alone; the new ones continue from each company's head. Returns the count."""
        cr = self.env.cr
        self.flush_model()
        cr.execute("SELECT DISTINCT COALESCE(company_id, 0) FROM mn_mcp_audit WHERE row_hash IS NULL")
        done = 0
        for (company_key,) in cr.fetchall():
            head_id, prev, _rows = self._mcp_lock_head(company_key)
            cr.execute("SELECT id FROM mn_mcp_audit WHERE row_hash IS NULL AND COALESCE(company_id, 0) = %s "
                       "ORDER BY id", (company_key,))
            ids = [r[0] for r in cr.fetchall()]
            last = 0
            for chunk in retention.batches(ids, 2000):
                for rec in self.sudo().browse(chunk):
                    row_hash = hashchain.link_hash(prev, rec._mcp_record_payload())
                    cr.execute("UPDATE mn_mcp_audit SET prev_hash = %s, row_hash = %s WHERE id = %s",
                               (prev, row_hash, rec.id))
                    prev, last = row_hash, rec.id
                self.invalidate_model()
            if ids:
                self._mcp_advance_head(head_id, prev, last, len(ids))
                done += len(ids)
        return done

    # ------------------------------------------------------------------ retention
    @api.model
    def _cron_cleanup(self):
        """Delete audit entries older than the configured retention (the single unlink path, INTERNAL)."""
        days = self.env["ir.config_parameter"].sudo().get_int("mn_mcp.audit_retention", 90)
        limit = retention.cutoff(fields.Datetime.now(), days)
        if limit is None:
            return 0
        old = self.sudo().search([("create_date", "<", fields.Datetime.to_string(limit))], order="id")
        n = len(old)
        for chunk in retention.batches(old.ids):
            self.sudo().with_context(**T.internal_ctx()).browse(chunk).unlink()
        return n

    # ------------------------------------------------------------------ writer
    @api.model
    def _mcp_args_hash(self, args):
        try:
            payload = json.dumps(args, default=str, sort_keys=True)
        except Exception:  # noqa: BLE001
            payload = str(args)
        return hashlib.sha256(payload.encode()).hexdigest()[:32]

    @api.model
    def log(self, **kw):
        """The one writer, called by the transport, the playground and the confirm guard."""
        args = kw.pop("args", None)
        if args is not None:
            kw["args_hash"] = self._mcp_args_hash(args)
        for f in ("error_msg", "client_name", "tool_name", "model_target"):
            if isinstance(kw.get(f), str):
                kw[f] = kw[f][:255]
        return self.sudo().create(kw)

    @api.model
    def _mcp_mark(self, status, note, **kw):
        """A hook decided the outcome of this call (held for a human, refused by a budget or the shield) without
        raising. Inside the /mn_mcp transport the transport's own row carries ``status`` + ``note`` (one row per
        call); elsewhere (playground, approved runs, tests) a row is written here."""
        meta = _transport_meta()
        if meta is not None:
            meta["status"] = status
            meta["note"] = (note or "")[:255]
            return self.browse()
        return self.log(status=status, error_msg=note, **kw)

    @api.model
    def _mcp_since(self, hours=24):
        return fields.Datetime.now() - timedelta(hours=hours)
