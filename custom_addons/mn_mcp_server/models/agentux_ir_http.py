# -*- coding: utf-8 -*-
"""Plan D4 for lane L4's root discovery URLs: ``/mcp/server-card``, ``/.well-known/mcp/server-card`` and
``/.well-known/ai-catalog.json`` leave the routing map when Enterprise's native MCP is present (the path-suffixed
``/mn_mcp/server-card`` and ``/.well-known/mcp/server-card/mn_mcp`` always stay)."""
from odoo import models

from ..controllers.agentux_server_card import ALIAS_CARD_URLS
from ..engines import core_tools as T


class IrHttpAgentux(models.AbstractModel):
    _inherit = "ir.http"

    def _generate_routing_rules(self, modules, converters):
        rules = list(super()._generate_routing_rules(modules, converters))
        pairs = [(url, self._mcp_endpoint_module(endpoint)) for url, endpoint in rules]
        if self._mcp_native_present(pairs):
            rules = [(url, endpoint) for url, endpoint in rules
                     if not (url in ALIAS_CARD_URLS and self._mcp_endpoint_module(endpoint) == T.OWN_MODULE)]
        return rules
