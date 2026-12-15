# -*- coding: utf-8 -*-
"""Skills over MCP (SEP-2640, extension ``io.modelcontextprotocol/skills``): business playbooks from the semantic
layer.

A skill is served as one file, ``skill://<name>/SKILL.md``: YAML frontmatter (``name``, ``description``) then the
playbook, the tools to use, the business terms (glossary) and the agreed numbers (metrics) it links. The manifest
(``skills/list`` / ``skills/get``) carries the SHA-256 digest and byte size of the exact UTF-8 bytes
``resources/read`` serves, computed in the caller's language and scope, so a host can verify what it loads.
Glossary terms and metrics on models the key cannot reach are left out, as everywhere else.
"""
import hashlib
import json
import re

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .agentux_bundle import split_names

#: Agent Skills name rule: lowercase letters, digits and single hyphens, 1..64
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SCHEME = "skill://"
FILE = "SKILL.md"
MIME = "text/markdown"


def skill_uri(name):
    return "%s%s/%s" % (SCHEME, name, FILE)


def parse_uri(uri):
    """``skill://<name>/SKILL.md`` -> name, else None."""
    if not isinstance(uri, str) or not uri.startswith(SCHEME) or not uri.endswith("/" + FILE):
        return None
    name = uri[len(SCHEME):-len(FILE) - 1]
    return name if NAME_RE.match(name or "") and len(name) <= 64 else None


class McpSkill(models.Model):
    _name = "mn.mcp.skill"
    _description = "MCP skill (playbook)"
    _order = "sequence, name"

    name = fields.Char(required=True, copy=False, index=True,
                       help="Skill name: lowercase letters, digits and hyphens, e.g. month-end-close.")
    title = fields.Char(required=True, translate=True)
    description = fields.Char(required=True, translate=True,
                              help="One sentence: what the skill does and when to use it. Hosts show it to the "
                                   "model to decide whether to load the skill.")
    body = fields.Text(string="Playbook", required=True, translate=True,
                       help="The steps, in Markdown. Refer to tools by name.")
    sequence = fields.Integer(default=10)
    active = fields.Boolean(default=True)
    tool_names = fields.Char(string="Tools", help="Tool names the playbook uses, comma separated.")
    glossary_ids = fields.Many2many("mn.mcp.glossary", "mn_mcp_skill_glossary_rel", "skill_id", "glossary_id",
                                    string="Business terms")
    metric_ids = fields.Many2many("mn.mcp.metric", "mn_mcp_skill_metric_rel", "skill_id", "metric_id",
                                  string="Metrics")
    uri = fields.Char(compute="_compute_uri", string="URI")

    _name_uniq = models.Constraint("unique(name)", "Skill names must be unique.")

    @api.constrains("name")
    def _check_name(self):
        for skill in self:
            if not NAME_RE.match(skill.name or "") or len(skill.name) > 64:
                raise ValidationError(_("'%s' is not a usable skill name: lowercase letters, digits and single "
                                        "hyphens, at most 64 characters.", skill.name))

    @api.depends("name")
    def _compute_uri(self):
        for skill in self:
            skill.uri = skill_uri(skill.name) if skill.name else False

    # ------------------------------------------------------------------ rendering
    def _mcp_frontmatter(self):
        self.ensure_one()
        return {"name": self.name, "description": self.description or self.title or self.name}

    def _mcp_markdown(self, key=None):
        """SKILL.md as served to ``key`` (None = no key: model-bound terms and metrics are left out)."""
        self.ensure_one()
        fm = self._mcp_frontmatter()

        def allowed(model_name):
            if not model_name:
                return True
            return bool(key) and key.is_model_allowed(model_name)

        lines = ["---", "name: %s" % fm["name"],
                 # a JSON string is a valid YAML double-quoted scalar: quotes, colons and newlines stay safe
                 "description: %s" % json.dumps(fm["description"], ensure_ascii=False), "---", "",
                 "# %s" % (self.title or self.name), "", (self.body or "").strip(), ""]
        tools = split_names(self.tool_names)
        if tools:
            lines += ["## " + _("Tools"), ""] + ["- `%s`" % t for t in tools] + [""]
        terms = [g for g in self.glossary_ids if g.active and allowed(g.model_name)]
        if terms:
            lines += ["## " + _("Business terms"), ""]
            for g in terms:
                lines.append("- **%s**: %s" % (g.term, " ".join((g.definition or "").split())))
            lines.append("")
        metrics = [m for m in self.metric_ids if m.active and allowed(m.model_name)]
        if metrics:
            lines += ["## " + _("Metrics"), ""]
            for m in metrics:
                lines.append("- `metric_%s`: %s" % (m.name, " ".join((m.description or "").split())))
            lines.append("")
        return "\n".join(lines).rstrip("\n") + "\n"

    def _mcp_entry(self, key=None):
        """The ``skills/list`` entry: uri, frontmatter, manifest (digest + size of the bytes served)."""
        self.ensure_one()
        raw = self._mcp_markdown(key).encode("utf-8")
        uri = skill_uri(self.name)
        return {"uri": uri, "frontmatter": self._mcp_frontmatter(),
                "resources": [{"uri": uri, "digest": "sha256:%s" % hashlib.sha256(raw).hexdigest(),
                               "size": len(raw)}]}

    @api.model
    def _mcp_resolve(self, uri):
        name = parse_uri(uri)
        if not name:
            return self.browse()
        return self.search([("name", "=", name), ("active", "=", True)], limit=1)
