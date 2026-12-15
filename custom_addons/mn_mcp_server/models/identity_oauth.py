# -*- coding: utf-8 -*-
"""Lane L3 identity: OAuth client grants and token extras for the two headless grants.

* ``mn.mcp.oauth.client`` gains ``grant_types`` (space separated, RFC 7591 names), a bound service user, a scope cap
  and a key template for ``client_credentials``; the client secret is generated here, stored as SHA-256 and shown once.
* ``mn.mcp.oauth.token`` gains ``idp_id`` / ``grant_type`` / ``assertion_jti``. Tokens of the two new grants are
  minted through the same hidden-key path as ``authorization_code`` (``issue`` -> ``_provision_key``) and carry no
  refresh token: the client goes back to its identity provider (or its secret) for a new one.
* Deactivating a client (or an identity provider, see ``identity_idp.py``) revokes its tokens and their hidden keys;
  ``authenticate`` also refuses a token whose client or identity provider is inactive.
"""
import hashlib
import logging
import secrets

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .mcp_oauth import _hash

_logger = logging.getLogger(__name__)

GRANT_AUTH_CODE = "authorization_code"
GRANT_REFRESH = "refresh_token"
GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
GRANT_CLIENT_CREDENTIALS = "client_credentials"
DEFAULT_GRANTS = "%s %s" % (GRANT_AUTH_CODE, GRANT_REFRESH)

SCOPE_LEVEL = {"odoo:read": 1, "odoo:write": 2, "odoo:admin": 3}
LEVEL_SCOPE = {v: k for k, v in SCOPE_LEVEL.items()}
SCOPE_SELECTION = [("odoo:read", "Read"), ("odoo:write", "Read and write"), ("odoo:admin", "Read, write and delete")]
#: values a key template passes on to the hidden key (the permission flags come from the scope)
TEMPLATE_FIELDS = ("allowed_models", "allowed_methods", "daily_quota", "rate_per_minute", "ip_allowlist")
#: groups an identity provider or a headless client never acts as
ADMIN_GROUPS = ("base.group_system", "base.group_erp_manager")


class McpOAuthError(Exception):
    """An OAuth error response: ``code`` (RFC 6749 §5.2), ``description``, HTTP ``status``."""

    def __init__(self, code, description="", status=400):
        super().__init__("%s: %s" % (code, description) if description else code)
        self.code = code
        self.description = description
        self.status = status


def scope_level(scope):
    """Highest level named in a space-separated scope string (0 when none). Unknown scopes raise invalid_scope."""
    words = (scope or "").split() if isinstance(scope, str) else list(scope or [])
    unknown = [w for w in words if w not in SCOPE_LEVEL]
    if unknown:
        raise McpOAuthError("invalid_scope", "unknown scope %s" % unknown[0][:40])
    return max([SCOPE_LEVEL[w] for w in words] or [0])


def cap_scope(granted_level, *requested):
    """The scope actually issued: the granted level, capped by every requested scope that is not empty."""
    level = granted_level
    for req in requested:
        lvl = scope_level(req)
        if lvl:
            level = min(level, lvl)
    if level <= 0:
        raise McpOAuthError("invalid_scope", "no scope is granted")
    return LEVEL_SCOPE[level]


def user_refusal(user):
    """Why ``user`` may not be the subject of a headless token ('' when fine)."""
    if not user or not user.exists():
        return "no user"
    if not user.active:
        return "user is archived"
    if user.id == 1:
        return "the superuser never signs in"
    if user.share:
        return "portal users cannot hold an MCP token"
    if any(user.has_group(g) for g in ADMIN_GROUPS):
        return "administrators sign in with a key, not through this grant"
    return ""


class McpOauthClientIdentity(models.Model):
    _inherit = "mn.mcp.oauth.client"

    # headless clients have no redirect; the consent flow still demands an exact match, so an empty list refuses it
    redirect_uris = fields.Text(required=False)
    client_secret_hash = fields.Char(groups="mn_mcp_server.group_mcp_manager")
    grant_types = fields.Char(default=DEFAULT_GRANTS,
                              help="Grants this client may use, space separated (RFC 7591 names).")
    allow_authorization_code = fields.Boolean(string="Browser sign-in (authorization code)",
                                              compute="_compute_grant_flags", inverse="_inverse_grant_flags")
    allow_jwt_bearer = fields.Boolean(string="Company sign-in (ID-JAG)", compute="_compute_grant_flags",
                                      inverse="_inverse_grant_flags",
                                      help="Accept identity assertions issued by an Identity Provider for this client.")
    allow_client_credentials = fields.Boolean(string="Headless agent (client credentials)",
                                              compute="_compute_grant_flags", inverse="_inverse_grant_flags",
                                              help="The client authenticates with its secret alone and acts as "
                                                   "the service user.")
    service_user_id = fields.Many2one("res.users", string="Service user", ondelete="restrict",
                                      domain=[("share", "=", False)],
                                      help="Every call of a client-credentials token runs as this user.")
    cc_scope = fields.Selection(SCOPE_SELECTION, string="Headless scope", default="odoo:read")
    key_template_id = fields.Many2one("mn.mcp.api_key", string="Key template", ondelete="set null",
                                      help="Models, methods, quota, rate and IP allowlist copied onto the hidden "
                                           "key of every headless token.")
    has_secret = fields.Boolean(compute="_compute_has_secret", string="Secret set")

    @api.depends("grant_types")
    def _compute_grant_flags(self):
        for r in self:
            grants = (r.grant_types or DEFAULT_GRANTS).split()
            r.allow_authorization_code = GRANT_AUTH_CODE in grants
            r.allow_jwt_bearer = GRANT_JWT_BEARER in grants
            r.allow_client_credentials = GRANT_CLIENT_CREDENTIALS in grants

    def _inverse_grant_flags(self):
        for r in self:
            grants = []
            if r.allow_authorization_code:
                grants += [GRANT_AUTH_CODE, GRANT_REFRESH]
            if r.allow_jwt_bearer:
                grants.append(GRANT_JWT_BEARER)
            if r.allow_client_credentials:
                grants.append(GRANT_CLIENT_CREDENTIALS)
            r.grant_types = " ".join(grants)

    def _compute_has_secret(self):
        for r in self:
            r.has_secret = bool(r.sudo().client_secret_hash)

    def _mcp_allows(self, grant_type):
        self.ensure_one()
        return grant_type in (self.grant_types or DEFAULT_GRANTS).split()

    @api.constrains("service_user_id", "grant_types")
    def _check_service_user(self):
        for r in self:
            if r.service_user_id:
                why = user_refusal(r.service_user_id)
                if why:
                    raise ValidationError(_("This service user cannot be used: %s.", why))

    # ------------------------------------------------------------------ secret
    def action_generate_secret(self):
        """Mint a new client secret, store its SHA-256 and show it once (the old one stops working)."""
        self.ensure_one()
        raw = secrets.token_urlsafe(40)
        self.sudo().write({"client_secret_hash": hashlib.sha256(raw.encode()).hexdigest()})
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": _("Client secret for %s: copy it now, it is not shown again", self.client_id),
                "message": raw,
                "type": "warning",
                "sticky": True,
            },
        }

    def _mcp_check_secret(self, raw):
        self.ensure_one()
        stored = self.sudo().client_secret_hash or ""
        if not stored or not raw:
            return False
        return secrets.compare_digest(stored, hashlib.sha256(raw.encode()).hexdigest())

    # ------------------------------------------------------------------ revocation
    def write(self, vals):
        res = super().write(vals)
        if "active" in vals and not vals["active"]:
            self.env["mn.mcp.oauth.token"].sudo().with_context(active_test=False).search(
                [("client_id_ref", "in", self.ids), ("revoked", "=", False)])._mcp_revoke()
        return res

    # ------------------------------------------------------------------ client_credentials
    def _mcp_client_credentials(self, requested_scope, audience):
        """Issue a token for a confidential client acting as its service user. Raises McpOAuthError."""
        self.ensure_one()
        if self.source != "manual" or not self._mcp_allows(GRANT_CLIENT_CREDENTIALS):
            raise McpOAuthError("unauthorized_client", "client_credentials is not enabled for this client")
        why = user_refusal(self.service_user_id)
        if why:
            raise McpOAuthError("unauthorized_client", "service user: %s" % why)
        scope = cap_scope(scope_level(self.cc_scope or "odoo:read"), requested_scope)
        return self.env["mn.mcp.oauth.token"]._mcp_issue_direct(
            self, self.service_user_id, scope, audience, GRANT_CLIENT_CREDENTIALS, template=self.key_template_id)


class McpOauthTokenIdentity(models.Model):
    _inherit = "mn.mcp.oauth.token"

    idp_id = fields.Many2one("mn.mcp.idp", string="Identity Provider", ondelete="set null", index=True,
                             groups="mn_mcp_server.group_mcp_manager")
    grant_type = fields.Selection([
        ("authorization_code", "Authorization code"),
        ("jwt_bearer", "ID-JAG (company sign-in)"),
        ("client_credentials", "Client credentials"),
    ], default="authorization_code")
    assertion_jti = fields.Char(index=True, copy=False, groups="mn_mcp_server.group_mcp_manager",
                                help="jti of the identity assertion exchanged (refused when presented again).")

    def _mcp_revoke(self):
        """Revoke tokens and their hidden keys (the INTERNAL path of a deactivated client or identity provider)."""
        tokens = self.sudo()
        if tokens:
            tokens.write({"revoked": True})
            tokens.mapped("api_key_id").write({"state": "revoked"})
        return len(tokens)

    @api.model
    def _mcp_issue_direct(self, client, user, scope, audience, grant_type, idp=None, jti=None, template=None):
        """Mint an access token without refresh token through the hidden-key path of ``issue``."""
        issued = self.issue(client, user, scope, audience)
        token = self.sudo().search([("access_hash", "=", _hash(issued["access_token"]))], limit=1)
        token.write({
            "refresh_hash": False,
            "refresh_expires_at": token.expires_at,   # autovacuum clears it once expired
            "grant_type": "jwt_bearer" if grant_type == GRANT_JWT_BEARER else grant_type,
            "idp_id": idp.id if idp else False,
            "assertion_jti": jti or False,
        })
        key_vals = {}
        if template:
            key_vals = {f: template[f] for f in TEMPLATE_FIELDS}
        label = idp.name if idp else _("client credentials")
        key_vals["name"] = "OAuth · %s · %s · %s" % (client.name, label, user.name)
        key_vals["company_id"] = user.company_id.id
        token.api_key_id.sudo().write(key_vals)
        issued.pop("refresh_token", None)
        return issued

    @api.model
    def authenticate(self, raw_token, audience=None):
        key = super().authenticate(raw_token, audience)
        if not key:
            return key
        token = self.sudo().search([("access_hash", "=", _hash(raw_token))], limit=1)
        if (not token.client_id_ref.active or (token.idp_id and not token.idp_id.active)
                or key.state != "active"):
            return self.env["mn.mcp.api_key"].browse()
        return key
