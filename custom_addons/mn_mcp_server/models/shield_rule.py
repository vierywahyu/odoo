# -*- coding: utf-8 -*-
"""Response shield (plan wedge 5, lane L2): what leaves Odoo is checked before the AI reads it.

* ``mn.mcp.shield.rule``: one PII rule (a built-in pattern, a custom regex, or a whole field) or one prompt-injection
  rule (a score threshold), with an action (mask / drop / flag / block for PII; wrap / strip / flag / block for
  injection), a field scope, and a reach: every key, the keys of some shield profiles, or named keys. Users in an
  exempt group (default rules: MCP managers) are not shielded.
* ``mn.mcp.shield.profile``: a named set of rules a key is given (one profile per key); a profile may leave the
  global rules out.
* ``mn.mcp.shield.hit``: one finding: rule, audit row, path inside the response, SHA-256 of the matched value. Never
  the raw value. Append-only (the audit row is linked once, by the INTERNAL funnel).

The engine applies the shield in ``mn.mcp.engine._mcp_shield`` (every tools/call result) and after
``resources_read`` (every resources/read result); see ``shield_engine.py``.
"""
import re

from odoo import _, api, fields, models
from odoo.fields import Domain
from odoo.exceptions import UserError, ValidationError

from ..engines import core_tools as T
from ..engines import inject
from ..engines import redact

PII_KEYS = [
    ("card", "Payment card number (Luhn)"),
    ("iban", "IBAN (mod-97)"),
    ("sa_national_id", "Saudi national ID / iqama"),
    ("eg_national_id", "Egyptian national ID"),
    ("ae_emirates_id", "Emirates ID"),
    ("phone", "Phone number"),
    ("email", "E-mail address"),
    ("ip", "IP address"),
    ("custom", "Custom regular expression"),
    ("field", "Whole value of the listed fields"),
]
PII_ACTIONS = ("mask", "drop", "flag", "block")
INJECTION_ACTIONS = ("wrap", "strip", "flag", "block")


class McpShieldProfile(models.Model):
    _name = "mn.mcp.shield.profile"
    _description = "MCP shield profile"
    _order = "sequence, name"

    name = fields.Char(required=True, copy=False, translate=True)
    sequence = fields.Integer(default=10)
    active = fields.Boolean(default=True)
    description = fields.Text(translate=True)
    include_global = fields.Boolean(
        string="Apply global rules", default=True,
        help="Keys on this profile also get every rule that applies to all keys. Switch off for a profile that "
             "uses only its own rules.")
    rule_ids = fields.Many2many("mn.mcp.shield.rule", "mn_mcp_shield_rule_profile_rel", "profile_id", "rule_id",
                                string="Rules", help="Rules whose reach is 'Profiles' and that name this profile.")
    api_key_ids = fields.Many2many("mn.mcp.api_key", "mn_mcp_shield_profile_key_rel", "profile_id", "key_id",
                                   string="API keys", help="Keys that use this profile (one profile per key).")
    key_count = fields.Integer(compute="_compute_key_count")

    _name_unique = models.Constraint("unique(name)", "A shield profile name must be unique.")

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        self.env["mn.mcp.api_key"].invalidate_model(["shield_profile_id"])
        return records

    def write(self, vals):
        res = super().write(vals)
        if "api_key_ids" in vals:
            self.env["mn.mcp.api_key"].invalidate_model(["shield_profile_id"])
        return res

    @api.depends("api_key_ids")
    def _compute_key_count(self):
        for rec in self:
            rec.key_count = len(rec.api_key_ids)

    @api.constrains("api_key_ids")
    def _check_one_profile_per_key(self):
        for rec in self:
            for key in rec.api_key_ids:
                others = self.search([("api_key_ids", "in", key.id), ("id", "!=", rec.id)])
                if others:
                    raise ValidationError(_("The key %(key)s already uses the shield profile %(profile)s.",
                                            key=key.display_name, profile=others[0].display_name))


class McpShieldRule(models.Model):
    _name = "mn.mcp.shield.rule"
    _description = "MCP shield rule"
    _order = "sequence, id"

    name = fields.Char(required=True, translate=True)
    sequence = fields.Integer(default=10)
    active = fields.Boolean(default=True)
    kind = fields.Selection([("pii", "Personal data"), ("injection", "Prompt injection")],
                            required=True, default="pii")
    pattern_key = fields.Selection(PII_KEYS, string="Pattern", default="card",
                                   help="A built-in pattern (checksums where the format has one), a custom "
                                        "regular expression, or the whole value of the listed fields.")
    regex = fields.Char(string="Regular expression",
                        help="Python regular expression, checked when the rule is saved.")
    field_names = fields.Char(string="Only in fields",
                              help="Comma-separated field names (e.g. vat, bank_account). Empty = every value.")
    action = fields.Selection([
        ("mask", "Mask (keep the last four)"),
        ("drop", "Drop the value"),
        ("flag", "Flag only (log the hit)"),
        ("block", "Block the whole response"),
        ("wrap", "Wrap as untrusted content"),
        ("strip", "Strip the suspicious text"),
    ], required=True, default="mask")
    threshold = fields.Integer(default=inject.DEFAULT_THRESHOLD,
                               help="Prompt injection: score (0-100) from which a text is treated. Lower catches "
                                    "more, with more false alarms.")
    scope = fields.Selection([("global", "All keys"), ("profiles", "Profiles"), ("keys", "Named keys")],
                             string="Reach", required=True, default="global")
    profile_ids = fields.Many2many("mn.mcp.shield.profile", "mn_mcp_shield_rule_profile_rel", "rule_id",
                                   "profile_id", string="Profiles")
    api_key_ids = fields.Many2many("mn.mcp.api_key", "mn_mcp_shield_rule_key_rel", "rule_id", "key_id",
                                   string="API keys")
    exempt_group_ids = fields.Many2many("res.groups", "mn_mcp_shield_rule_exempt_rel", "rule_id", "group_id",
                                        string="Not for",
                                        help="Keys whose user is in one of these groups are not shielded by this "
                                             "rule.")
    hit_count = fields.Integer(compute="_compute_hit_count")

    # ------------------------------------------------------------------ checks
    @api.depends("kind")
    def _compute_hit_count(self):
        Hit = self.env["mn.mcp.shield.hit"]
        counts = dict(Hit._read_group([("rule_id", "in", self.ids)], ["rule_id"], ["__count"])) if self.ids else {}
        for rec in self:
            rec.hit_count = counts.get(rec, 0)

    @api.onchange("kind")
    def _onchange_kind(self):
        if self.kind == "injection" and self.action not in INJECTION_ACTIONS:
            self.action = "wrap"
        elif self.kind == "pii" and self.action not in PII_ACTIONS:
            self.action = "mask"

    @api.constrains("kind", "action", "pattern_key", "regex", "field_names", "threshold")
    def _check_rule(self):
        for rec in self:
            if rec.kind == "injection":
                if rec.action not in INJECTION_ACTIONS:
                    raise ValidationError(_("A prompt-injection rule wraps, strips, flags or blocks."))
                if not 1 <= rec.threshold <= 100:
                    raise ValidationError(_("The threshold is a score from 1 to 100."))
                continue
            if rec.action not in PII_ACTIONS:
                raise ValidationError(_("A personal-data rule masks, drops, flags or blocks."))
            if rec.pattern_key == "custom":
                if not rec.regex:
                    raise ValidationError(_("A custom rule needs a regular expression."))
                try:
                    rx = re.compile(rec.regex)
                except re.error as exc:
                    raise ValidationError(_("The regular expression is not valid: %s", exc)) from None
                if rx.match(""):
                    raise ValidationError(_("The regular expression matches empty text: it would match everywhere."))
            if rec.pattern_key == "field" and not rec._mcp_fields():
                raise ValidationError(_("A whole-field rule needs at least one field name."))
            try:
                redact.compile_rules([rec._mcp_engine_rule()])
            except (ValueError, re.error) as exc:
                raise ValidationError(_("This rule cannot run: %s", exc)) from None

    # ------------------------------------------------------------------ engine view
    def _mcp_fields(self):
        return [f.strip() for f in (self.field_names or "").split(",") if f.strip()]

    def _mcp_engine_rule(self):
        """The plain dict ``engines/redact.py`` reads (``name`` = the rule id, so a hit maps back to this record)."""
        self.ensure_one()
        rule = {"name": str(self.id or 0), "action": "flag" if self.action == "block" else self.action}
        if self.pattern_key == "custom":
            rule["regex"] = self.regex
        elif self.pattern_key and self.pattern_key != "field":
            rule["pattern"] = self.pattern_key
        fields_ = self._mcp_fields()
        if fields_:
            rule["fields"] = fields_
        return rule

    @api.model
    def _mcp_profile_of(self, key):
        return self.env["mn.mcp.shield.profile"].sudo().search([("api_key_ids", "in", key.id)], limit=1)

    @api.model
    def _mcp_rules_for(self, key):
        """Active rules that reach ``key`` (sudo: the key's user never reads the rule table)."""
        if not key:
            return self.browse()
        Rule = self.sudo()
        profile = self._mcp_profile_of(key)
        domains = [[("scope", "=", "keys"), ("api_key_ids", "in", key.id)]]
        if profile:
            domains.append([("scope", "=", "profiles"), ("profile_ids", "in", profile.id)])
        if not profile or profile.include_global:
            domains.append([("scope", "=", "global")])
        rules = Rule.search(Domain.OR(domains), order="sequence, id")
        groups = key.user_id.sudo().all_group_ids
        return rules.filtered(lambda r: not (r.exempt_group_ids & groups))

    def action_mcp_open_hits(self):
        self.ensure_one()
        action = self.env["ir.actions.act_window"]._for_xml_id("mn_mcp_server.action_mcp_shield_hit")
        action["domain"] = [("rule_id", "=", self.id)]
        return action

    def unlink(self):
        if self.env["mn.mcp.shield.hit"].sudo().search_count([("rule_id", "in", self.ids)]):
            raise UserError(_("This rule has logged hits: archive it instead, so the evidence keeps its rule."))
        return super().unlink()


class McpShieldHit(models.Model):
    _name = "mn.mcp.shield.hit"
    _description = "MCP shield hit"
    _order = "id desc"

    create_date = fields.Datetime(readonly=True, index=True)
    rule_id = fields.Many2one("mn.mcp.shield.rule", readonly=True, ondelete="set null", index=True)
    kind = fields.Selection([("pii", "Personal data"), ("injection", "Prompt injection")], readonly=True)
    action = fields.Char(readonly=True)
    audit_id = fields.Many2one("mn.mcp.audit", string="Audit row", readonly=True, ondelete="cascade", index=True)
    api_key_id = fields.Many2one("mn.mcp.api_key", readonly=True, ondelete="set null", index=True)
    user_id = fields.Many2one("res.users", readonly=True, ondelete="set null")
    company_id = fields.Many2one("res.company", readonly=True, index=True)
    surface = fields.Char(readonly=True, help="tools/call tool name, or resources/read.")
    path = fields.Char(readonly=True, help="Where in the response the value was (e.g. records[3].street).")
    sha256 = fields.Char(string="SHA-256", readonly=True,
                         help="SHA-256 of the matched value: proves which value was shielded without storing it.")
    score = fields.Integer(readonly=True, help="Prompt-injection score (0-100).")
    signals = fields.Char(readonly=True, help="Prompt-injection signals that fired.")

    @api.model
    def _mcp_link_audit(self, hit_ids, audit_row):
        """Give the hits of one call their audit row (once; the only write a hit ever gets)."""
        hits = self.sudo().browse(hit_ids).exists().filtered(lambda h: not h.audit_id)
        if hits:
            hits.with_context(**T.internal_ctx()).write({"audit_id": audit_row.id})
        return hits

    def write(self, vals):
        if not T.is_internal(self.env):
            raise UserError(_("Shield hits are append-only."))
        return super().write(vals)

    def unlink(self):
        if not T.is_internal(self.env):
            raise UserError(_("Shield hits are append-only: they go with their audit row."))
        return super().unlink()


class McpApiKey(models.Model):
    _inherit = "mn.mcp.api_key"

    shield_profile_id = fields.Many2one(
        "mn.mcp.shield.profile", string="Shield profile", compute="_compute_shield_profile_id",
        inverse="_inverse_shield_profile_id",
        groups="mn_mcp_server.group_mcp_manager,mn_mcp_server.group_mcp_auditor",
        help="Which response-shield rules apply to this key. Empty = the global rules.")

    def _compute_shield_profile_id(self):
        Profile = self.env["mn.mcp.shield.profile"]
        for key in self:
            key.shield_profile_id = Profile.search([("api_key_ids", "in", key.id)], limit=1) if key.id else False

    def _inverse_shield_profile_id(self):
        Profile = self.env["mn.mcp.shield.profile"]
        wanted = {key.id: key.shield_profile_id for key in self}  # read before any write invalidates the field
        for key in self:
            target = wanted[key.id]
            for old in Profile.search([("api_key_ids", "in", key.id)]):
                if old != target:
                    old.api_key_ids = [(3, key.id)]
            if target:
                target.api_key_ids = [(4, key.id)]
