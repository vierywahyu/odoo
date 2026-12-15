# -*- coding: utf-8 -*-
"""Plan D4: the ``/mcp`` alias (and the 19.0 OAuth paths and bare root well-knowns) exists only while Enterprise's
native MCP server is absent.

Detection (``_mcp_native_present``) = a module named in ``mn_mcp.native_modules`` (comma-separated; empty by default,
the native module's technical name is not hard-coded) is installed, OR another module registers a route on ``/mcp``.
When it answers True the alias rules are dropped from the routing map, so the native server keeps its URL; the
controllers also answer 404 on an alias path as a second layer (``_mcp_alias_allowed``).
"""
from odoo import api, models

from ..engines import core_tools as T


class IrHttp(models.AbstractModel):
    _inherit = "ir.http"

    def _generate_routing_rules(self, modules, converters):
        rules = list(super()._generate_routing_rules(modules, converters))
        pairs = [(url, self._mcp_endpoint_module(endpoint)) for url, endpoint in rules]
        if self._mcp_native_present(pairs):
            rules = [(url, endpoint) for url, endpoint in rules
                     if not (url in T.ALIAS_URLS and self._mcp_endpoint_module(endpoint) == T.OWN_MODULE)]
        return rules

    @api.model
    def _mcp_endpoint_module(self, endpoint):
        fn = getattr(endpoint, "original_endpoint", None) or endpoint
        fn = getattr(fn, "__func__", fn)
        return T.owning_module(getattr(fn, "__module__", ""))

    @api.model
    def _mcp_native_present(self, pairs=None):
        """True when Enterprise's (or any other module's) native MCP server is present."""
        candidates = (self.env["ir.config_parameter"].sudo().get_str("mn_mcp.native_modules", "") or "").split(",")
        if any(c.strip() for c in candidates):
            installed = self.env["ir.module.module"].sudo().search(
                [("state", "in", ("installed", "to upgrade")),
                 ("name", "in", [c.strip() for c in candidates if c.strip()])]).mapped("name")
            if T.native_module_installed(installed, candidates):
                return True
        if pairs is None:
            pairs = [(rule.rule, self._mcp_endpoint_module(rule.endpoint))
                     for rule in self.routing_map().iter_rules()]
        return T.native_route_claimed(pairs)

    @api.model
    def _mcp_alias_allowed(self):
        return not self._mcp_native_present()
