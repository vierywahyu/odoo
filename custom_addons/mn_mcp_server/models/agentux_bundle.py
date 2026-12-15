# -*- coding: utf-8 -*-
"""Tool bundles (plan wedge 8): a named set of tools a key or an OAuth client sees.

A connection with no bundle sees the whole catalogue (19.0 behaviour). A connection with one or more bundles sees
their union plus the ``odoo_find_tools`` meta-tool, and a call to any other tool is refused before policy and
dispatch. A bundle lists built-in tool names, custom tools and metrics; custom tools and metrics living on one of its
models join automatically. Models are soft-checked (``"model" in env``): a bundle whose models are not installed
stays harmless and shows as not available.
"""
import re

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

#: always visible, whatever the bundle
ALWAYS = frozenset({"odoo_find_tools"})
CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def split_names(text):
    """``"a, b\\nc"`` -> ``["a", "b", "c"]`` (order kept, duplicates dropped)."""
    out = []
    for part in re.split(r"[\s,;]+", text or ""):
        part = part.strip()
        if part and part not in out:
            out.append(part)
    return out


class McpBundle(models.Model):
    _name = "mn.mcp.bundle"
    _description = "MCP tool bundle"
    _order = "sequence, code"

    name = fields.Char(required=True, translate=True)
    code = fields.Char(required=True, copy=False, index=True,
                       help="Technical code: lowercase letters, digits and underscores.")
    sequence = fields.Integer(default=10)
    active = fields.Boolean(default=True)
    description = fields.Text(translate=True)
    tags = fields.Char(help="Free words (comma separated) that describe the bundle, e.g. finance, receivables.")
    tool_names = fields.Text(string="Built-in tools",
                             help="Built-in tool names, one per line or comma separated, e.g. odoo_search_read.")
    custom_tool_ids = fields.Many2many("mn.mcp.tool", "mn_mcp_bundle_tool_rel", "bundle_id", "tool_id",
                                       string="Custom tools", groups="mn_mcp_server.group_mcp_manager,mn_mcp_server.group_mcp_auditor")
    metric_ids = fields.Many2many("mn.mcp.metric", "mn_mcp_bundle_metric_rel", "bundle_id", "metric_id",
                                  string="Metrics")
    model_names = fields.Char(string="Models",
                              help="Comma-separated models. Custom tools and metrics on these models join the "
                                   "bundle automatically. Models that are not installed are ignored.")
    key_ids = fields.Many2many("mn.mcp.api_key", "mn_mcp_bundle_key_rel", "bundle_id", "key_id",
                               string="API keys", groups="mn_mcp_server.group_mcp_manager,mn_mcp_server.group_mcp_auditor")
    client_ids = fields.Many2many("mn.mcp.oauth.client", "mn_mcp_bundle_client_rel", "bundle_id", "client_id",
                                  string="OAuth clients",
                                  groups="mn_mcp_server.group_mcp_manager,mn_mcp_server.group_mcp_auditor")
    available = fields.Boolean(compute="_compute_health",
                               help="False when the bundle names models and none of them is installed.")
    missing_models = fields.Char(compute="_compute_health")
    unknown_tools = fields.Char(compute="_compute_health", help="Built-in names that are not tools of this server.")
    tool_count = fields.Integer(compute="_compute_health", string="Tools")

    _code_uniq = models.Constraint("unique(code)", "Bundle codes must be unique.")

    @api.constrains("code")
    def _check_code(self):
        for bundle in self:
            if not CODE_RE.match(bundle.code or ""):
                raise ValidationError(_("'%s' is not a usable bundle code: lowercase letters, digits and "
                                        "underscores, starting with a letter.", bundle.code))

    def _mcp_models(self):
        """(installed, missing) model names of this bundle."""
        self.ensure_one()
        names = split_names(self.model_names)
        return [m for m in names if m in self.env], [m for m in names if m not in self.env]

    @api.depends("tool_names", "model_names", "custom_tool_ids", "metric_ids")
    def _compute_health(self):
        builtin = {t["name"] for t in self.env["mn.mcp.engine"]._builtin_tools()}
        for bundle in self:
            installed, missing = bundle._mcp_models()
            bundle.missing_models = ", ".join(missing)
            bundle.available = bool(installed) or not missing
            bundle.unknown_tools = ", ".join(n for n in split_names(bundle.tool_names) if n not in builtin)
            bundle.tool_count = len(bundle._mcp_tool_names() - ALWAYS)

    def _mcp_tool_names(self):
        """The tool names the bundles in ``self`` allow (a set; ``odoo_find_tools`` always included)."""
        names = set(ALWAYS)
        # names only (no data): read past the caller's ACL so a user's key form and the engine agree
        Tool = self.env["mn.mcp.tool"].sudo()
        Metric = self.env["mn.mcp.metric"].sudo()
        for bundle in self.sudo().filtered("active"):
            names.update(split_names(bundle.tool_names))
            names.update(bundle.custom_tool_ids.mapped("name"))
            names.update("metric_%s" % n for n in bundle.metric_ids.mapped("name"))
            installed, _missing = bundle._mcp_models()
            if installed:
                names.update(Tool.search([("model_name", "in", installed)]).mapped("name"))
                names.update("metric_%s" % n for n in Metric.search([("model_name", "in", installed)]).mapped("name"))
        return names
