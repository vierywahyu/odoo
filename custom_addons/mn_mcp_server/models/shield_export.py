# -*- coding: utf-8 -*-
"""Audit export (plan wedge 7, lane L2): send the audit log to an OpenTelemetry collector (OTLP/JSON), a Splunk HTTP
Event Collector or a generic webhook.

* A cursor on the audit id: every row is sent once, in order; the cursor moves only after the receiver accepted the
  batch, so a failed run is retried from the same row.
* Bodies come from ``engines/otlp.py`` (spans or logs, HEC events), cut under ``max_bytes``.
* Every request goes through ``mn.mcp.connector._mcp_call()``: the simulator answers until Settings > External calls
  is on (plan D9). The secret is write-only (field groups ``.``: only the server reads it).
"""
import hashlib
import hmac
import json
import logging
import re
import urllib.error
import urllib.request

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError
from odoo.tools.safe_eval import safe_eval

from ..engines import otlp

_logger = logging.getLogger(__name__)
_HEX32 = re.compile(r"^[0-9a-f]{32}$")


class McpConnector(models.AbstractModel):
    _inherit = "mn.mcp.connector"

    @api.model
    def _mcp_call(self, kind, url, payload=None, headers=None, timeout=4, method="POST"):
        """Foundation gateway, plus: a ``str`` / ``bytes`` payload is sent as is (Splunk HEC bodies are concatenated
        JSON objects; a signed webhook body must be the exact bytes that were signed)."""
        if not isinstance(payload, (str, bytes)) or not self._mcp_external_on():
            return super()._mcp_call(kind, url, payload=payload, headers=headers, timeout=timeout, method=method)
        data = payload.encode() if isinstance(payload, str) else payload
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (admin-configured URL)
                body = resp.read(65536).decode("utf-8", "replace")
                return {"ok": True, "status": resp.status, "body": body, "simulated": False, "error": "",
                        "kind": kind, "url": url}
        except (urllib.error.URLError, OSError, ValueError) as exc:
            _logger.info("MCP %s call to %s failed: %s", kind, url, exc)
            return {"ok": False, "status": getattr(exc, "code", 0) or 0, "body": "", "simulated": False,
                    "error": str(exc)[:255], "kind": kind, "url": url}


class McpExportTarget(models.Model):
    _name = "mn.mcp.export.target"
    _description = "MCP audit export target"
    _order = "name"

    name = fields.Char(required=True, copy=False)
    active = fields.Boolean(default=True)
    kind = fields.Selection([("otlp", "OpenTelemetry (OTLP/HTTP JSON)"), ("splunk_hec", "Splunk HEC"),
                             ("webhook", "Generic webhook")], required=True, default="otlp")
    otlp_signal = fields.Selection([("spans", "Traces (spans)"), ("logs", "Logs")], default="spans",
                                   string="OTLP signal")
    endpoint = fields.Char(required=True,
                           help="Full URL: e.g. https://collector.example.com:4318/v1/traces, "
                                "https://splunk.example.com:8088/services/collector/event")
    secret = fields.Char(compute="_compute_secret", inverse="_inverse_secret", readonly=False,
                         help="Bearer token / HEC token / webhook signing key. Write-only: it is never shown again.")
    secret_store = fields.Char(groups=".", copy=False)
    has_secret = fields.Boolean(compute="_compute_secret")
    filter_domain = fields.Char(string="Only rows", default="[]",
                                help="Domain on the audit log, e.g. [('status', '!=', 'ok')]. Empty = every row.")
    batch_rows = fields.Integer(default=500, help="Audit rows read per round.")
    max_bytes = fields.Integer(default=1000000, help="Largest request body.")
    timeout = fields.Integer(default=4, help="Seconds per request.")
    last_audit_id = fields.Integer(string="Cursor (last audit id sent)", default=0)
    last_run = fields.Datetime(readonly=True)
    last_status = fields.Selection([("never", "Never run"), ("ok", "Sent"), ("simulated", "Simulated"),
                                    ("failed", "Failed")], default="never", readonly=True)
    last_error = fields.Char(readonly=True)
    sent_rows = fields.Integer(readonly=True)
    sent_batches = fields.Integer(readonly=True)
    last_batch_bytes = fields.Integer(readonly=True)

    # ------------------------------------------------------------------ secret (write-only)
    def _compute_secret(self):
        stored = {r.id: bool(r.secret_store) for r in self.sudo()}
        for rec in self:
            rec.secret = False
            rec.has_secret = stored.get(rec.id, False)

    def _inverse_secret(self):
        for rec in self:
            if rec.secret:
                rec.sudo().secret_store = rec.secret
        # the clear value never stays in the cache for the rest of the transaction
        self.invalidate_recordset(["secret", "has_secret"])

    def _mcp_secret(self):
        self.ensure_one()
        return self.sudo().secret_store or ""

    # ------------------------------------------------------------------ rows and bodies
    @api.constrains("filter_domain")
    def _check_filter(self):
        for rec in self:
            try:
                dom = safe_eval(rec.filter_domain or "[]")
                self.env["mn.mcp.audit"].sudo().search_count(dom + [("id", "=", 0)])
            except Exception as exc:  # noqa: BLE001
                raise ValidationError(_("The row filter is not a valid domain on the audit log: %s", exc)) from None

    @api.model
    def _mcp_audit_row(self, rec):
        """One audit record as the plain row ``engines/otlp.py`` reads (no arguments, only their hash)."""
        trace = (rec.trace_id or "").lower()
        row = {
            "id": rec.id, "ts": rec.create_date, "duration_ms": rec.latency_ms, "method": rec.method,
            "tool": rec.tool_name or None, "model": rec.model_target or None, "user": rec.user_id.login or None,
            "key": rec.api_key_id.name or None, "client": rec.client_name or None,
            "company": rec.company_id.name or None, "status": rec.status, "ok": rec.status in ("ok", "held"),
            "error": rec.error_msg or None, "bytes_out": rec.bytes_out, "est_tokens": rec.est_tokens,
            "chain_hash": rec.row_hash or None,
        }
        if _HEX32.match(trace) and trace.strip("0"):
            row["trace_id"] = trace
        return row

    def _mcp_bodies(self, rows):
        """(bodies, headers) for one chunk of rows."""
        self.ensure_one()
        secret = self._mcp_secret()
        headers = {}
        if self.kind == "splunk_hec":
            bodies = otlp.export_batches(rows, kind="hec", max_bytes=self.max_bytes or 1000000)
            if secret:
                headers["Authorization"] = "Splunk %s" % secret
            return bodies, headers
        if self.kind == "otlp":
            bodies = otlp.export_batches(rows, kind=self.otlp_signal or "spans", max_bytes=self.max_bytes or 1000000,
                                         resource_attrs={"service.instance.id": self.env.cr.dbname})
            if secret:
                headers["Authorization"] = "Bearer %s" % secret
            return bodies, headers
        events = [otlp.hec_event(r, source="odoo:mn_mcp") for r in rows]
        bodies = [json.dumps({"source": "mn_mcp_server", "events": batch}, default=str, sort_keys=True)
                  for batch in otlp.batch_by_size(events, max(1, (self.max_bytes or 1000000) - 64))]
        return bodies, headers

    def _mcp_send(self, body, headers):
        self.ensure_one()
        headers = dict(headers)
        if self.kind == "webhook":
            secret = self._mcp_secret()
            if secret:
                raw = body.encode() if isinstance(body, str) else body
                headers["X-Mcp-Signature"] = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        return self.env["mn.mcp.connector"]._mcp_call("export_%s" % self.kind, self.endpoint, body,
                                                      headers=headers, timeout=self.timeout or 4)

    # ------------------------------------------------------------------ run
    def _mcp_export_once(self, max_rounds=10):
        """Send the rows after the cursor, chunk by chunk. Returns ``{"rows", "batches", "ok", "simulated"}``."""
        self.ensure_one()
        Audit = self.env["mn.mcp.audit"].sudo()
        domain = safe_eval(self.filter_domain or "[]")
        cursor = self.last_audit_id
        out = {"rows": 0, "batches": 0, "ok": True, "simulated": False, "error": ""}
        last_bytes = 0
        for _round in range(max_rounds):
            recs = Audit.search(domain + [("id", ">", cursor)], order="id asc", limit=max(1, self.batch_rows or 500))
            if not recs:
                break
            bodies, headers = self._mcp_bodies([self._mcp_audit_row(r) for r in recs])
            for body in bodies:
                res = self._mcp_send(body, headers)
                if not res.get("ok"):
                    out.update(ok=False, error=(res.get("error") or "HTTP %s" % res.get("status"))[:255])
                    break
                out["batches"] += 1
                out["simulated"] = out["simulated"] or bool(res.get("simulated"))
                last_bytes = len(body if isinstance(body, (str, bytes)) else json.dumps(body, default=str))
            if not out["ok"]:
                break
            cursor = recs[-1].id
            out["rows"] += len(recs)
            if len(recs) < (self.batch_rows or 500):
                break
        vals = {"last_run": fields.Datetime.now(), "last_audit_id": cursor,
                "sent_rows": self.sent_rows + out["rows"], "sent_batches": self.sent_batches + out["batches"]}
        if not out["ok"]:
            vals.update(last_status="failed", last_error=out["error"])
        elif out["batches"]:
            vals.update(last_status="simulated" if out["simulated"] else "ok", last_error=False,
                        last_batch_bytes=last_bytes)
        self.sudo().write(vals)
        _logger.info("MCP export %s (%s): %s rows, %s batches, ok=%s, simulated=%s", self.name, self.kind,
                     out["rows"], out["batches"], out["ok"], out["simulated"])
        return out

    @api.model
    def _cron_export(self):
        for target in self.sudo().search([("active", "=", True)]):
            try:
                with self.env.cr.savepoint():
                    target._mcp_export_once()
            except Exception:  # noqa: BLE001 - one broken target never stops the others
                _logger.exception("MCP export target %s failed", target.id)

    # ------------------------------------------------------------------ buttons
    def action_mcp_export_now(self):
        self.ensure_one()
        res = self._mcp_export_once()
        return self._mcp_notify(
            _("%(rows)s audit rows sent in %(batches)s requests%(sim)s.", rows=res["rows"], batches=res["batches"],
              sim=_(" (simulated: external calls are off)") if res["simulated"] else "")
            if res["ok"] else _("Export stopped: %s", res["error"]),
            "success" if res["ok"] else "danger")

    def action_mcp_send_test(self):
        """One synthetic row to the endpoint; the cursor does not move."""
        self.ensure_one()
        row = {"id": 0, "ts": fields.Datetime.now(), "duration_ms": 1, "method": "tools/call",
               "tool": "odoo_search_read", "model": "res.partner", "user": self.env.user.login,
               "status": "ok", "ok": True, "client": "mn_mcp_server test"}
        bodies, headers = self._mcp_bodies([row])
        res = self._mcp_send(bodies[0], headers)
        if res.get("simulated"):
            msg, tone = _("Test request built and answered by the simulator (external calls are off in Settings)."), \
                "info"
        elif res.get("ok"):
            msg, tone = _("The endpoint answered HTTP %s.", res.get("status")), "success"
        else:
            msg, tone = _("The endpoint did not accept the test: %s", res.get("error") or res.get("status")), "danger"
        return self._mcp_notify(msg, tone)

    def action_mcp_reset_cursor(self):
        self.write({"last_audit_id": 0})

    def _mcp_notify(self, message, tone):
        return {"type": "ir.actions.client", "tag": "display_notification",
                "params": {"title": self.display_name, "message": message, "type": tone, "sticky": False}}
