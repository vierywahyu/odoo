# -*- coding: utf-8 -*-
"""Server Card (SEP-2127) and AI Catalog discovery documents (lane L4).

* ``/mn_mcp/server-card``: the spec's recommended location, ``<streamable-http-url>/server-card``. Always served.
* ``/.well-known/mcp/server-card/mn_mcp``: a path-suffixed well-known form (asked for by the plan; the spec does
  not recommend a ``.well-known`` card, it is harmless and always served).
* Root forms, served only while Enterprise's native MCP is absent (plan D4, same rule as the OAuth well-knowns):
  ``/mcp/server-card``, ``/.well-known/mcp/server-card`` and the site-wide AI Catalog ``/.well-known/ai-catalog.json``.
  ``models/agentux_ir_http.py`` drops them from the routing map; ``_blocked()`` answers 404 as a second layer.
Public, read-only, CORS ``*``, no credentials, no tools.
"""
import json

from odoo import http
from odoo.http import request

from ..engines import core_tools as T
from ..engines import servercard as SC
from .oauth import base_url

CARD_PATH = T.MAIN_PATH + "/server-card"
CARD_WELL_KNOWN = "/.well-known/mcp/server-card" + T.MAIN_PATH
#: root forms (alias rule of plan D4)
ALIAS_CARD_URLS = frozenset({T.ALIAS_PATH + "/server-card", "/.well-known/mcp/server-card",
                             "/.well-known/ai-catalog.json"})


def _blocked():
    path = request.httprequest.path.rstrip("/") or "/"
    return path in ALIAS_CARD_URLS and not request.env["ir.http"].sudo()._mcp_alias_allowed()


def _doc(payload, media_type):
    return request.make_response(json.dumps(payload, ensure_ascii=False), headers=[
        ("Content-Type", "%s; charset=utf-8" % media_type),
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Methods", "GET, OPTIONS"),
        ("Cache-Control", "public, max-age=3600"),
    ])


class McpServerCard(http.Controller):

    @http.route([CARD_PATH, CARD_WELL_KNOWN, T.ALIAS_PATH + "/server-card", "/.well-known/mcp/server-card"],
                type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, save_session=False)
    def server_card(self, **kw):
        if _blocked() or not request.env["ir.config_parameter"].sudo().get_bool("mn_mcp.enabled", True):
            return request.make_response("", status=404)
        return _doc(request.env["mn.mcp.engine"].sudo()._mcp_server_card(base_url()), SC.CARD_MEDIA_TYPE)

    @http.route("/.well-known/ai-catalog.json", type="http", auth="public", methods=["GET", "OPTIONS"],
                csrf=False, save_session=False)
    def ai_catalog(self, **kw):
        if _blocked() or not request.env["ir.config_parameter"].sudo().get_bool("mn_mcp.enabled", True):
            return request.make_response("", status=404)
        base = base_url()
        return _doc(SC.ai_catalog(base, base + CARD_PATH), SC.CATALOG_MEDIA_TYPE)
