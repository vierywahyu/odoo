# -*- coding: utf-8 -*-
"""External calls (plan D9): every outbound HTTP call of the app goes through ``mn.mcp.connector._mcp_call()``.

Off by default: until Settings › MCP › "External calls" is switched on, the call is answered by the built-in
simulator (no network traffic) and the result says ``"simulated": True``. Webhooks use it today; lanes add SIEM / OTLP
export and IdP JWKS fetches. (The OAuth client-metadata fetch of a connecting AI client is part of the OAuth flow
itself and stays in ``mn.mcp.oauth.client``.)
"""
import json
import logging
import urllib.error
import urllib.request

from odoo import api, models

_logger = logging.getLogger(__name__)


class McpConnector(models.AbstractModel):
    _name = "mn.mcp.connector"
    _description = "MCP external call gateway"

    @api.model
    def _mcp_external_on(self):
        return self.env["ir.config_parameter"].sudo().get_bool("mn_mcp.external_calls", False)

    @api.model
    def _mcp_call(self, kind, url, payload=None, headers=None, timeout=4, method="POST"):
        """POST ``payload`` (JSON) to ``url``. Returns ``{"ok", "status", "body", "simulated", "error"}``."""
        if not self._mcp_external_on():
            return {"ok": True, "status": 200, "body": "", "simulated": True, "error": "",
                    "kind": kind, "url": url}
        data = json.dumps(payload or {}, default=str).encode()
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
