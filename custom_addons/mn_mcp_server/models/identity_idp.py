# -*- coding: utf-8 -*-
"""Lane L3 identity: Identity Providers for Enterprise-Managed Authorization (ID-JAG, plan wedge 4).

Flow (plan §3): an MCP client presents an Identity Assertion JWT Authorization Grant issued by the company IdP
(Okta, Entra, Google, Keycloak...) at ``/mn_mcp/oauth/token`` with ``grant_type=urn:ietf:params:oauth:grant-type:
jwt-bearer``. ``mn.mcp.idp._mcp_exchange`` finds the IdP by the ``iss`` claim, verifies the signature against the
IdP's JWKS (``engines/jwt.py``: RS256 / ES256 / PS256 only), the audience (our issuer), times, typ
``oauth-id-jag+jwt``, the client binding and a one-time ``jti``; then maps the subject to one internal user (or
creates it just in time with mapped groups) and mints our access token through the hidden-key path.

JWKS are fetched only through ``mn.mcp.connector._mcp_call`` (simulator until Settings > External calls is on);
the JSON can also be pasted. Deactivating an IdP revokes every token it issued.
"""
import json
import logging
from datetime import timedelta

from odoo import Command, _, api, fields, models
from odoo.exceptions import UserError, ValidationError

from ..engines import jwt as J
from .identity_oauth import (ADMIN_GROUPS, GRANT_JWT_BEARER, SCOPE_SELECTION, McpOAuthError, cap_scope,
                             scope_level, user_refusal)
from .mcp_oauth import _audience_matches

_logger = logging.getLogger(__name__)

JWKS_STALE_SECONDS = 300


class McpIdp(models.Model):
    _name = "mn.mcp.idp"
    _description = "MCP Identity Provider"
    _order = "sequence, name"

    name = fields.Char(required=True, copy=False)
    sequence = fields.Integer(default=10)
    active = fields.Boolean(default=True)
    company_id = fields.Many2one("res.company", required=True, default=lambda s: s.env.company, index=True,
                                 help="Users created just in time belong to this company.")
    issuer = fields.Char(required=True, copy=False, index=True,
                         help="The exact 'iss' of the identity assertions, e.g. https://acme.okta.com")
    jwks_url = fields.Char(string="JWKS URL", help="Where the provider publishes its signing keys. Fetched only "
                                                    "when Settings > External calls is on; otherwise paste the JSON.")
    jwks_json = fields.Text(string="Signing keys (JWKS)", help="Public keys only: {\"keys\": [...]}")
    jwks_fetched_at = fields.Datetime(string="Keys fetched", readonly=True)
    jwks_status = fields.Char(string="Last fetch", readonly=True)
    jwks_key_count = fields.Integer(compute="_compute_jwks_key_count", string="Usable keys")
    audience = fields.Char(help="Expected 'aud'. Empty = this server's issuer (<host>/mn_mcp).")
    allowed_client_ids = fields.Text(string="Allowed client IDs",
                                     help="One per line. Empty = every OAuth client with company sign-in turned on.")
    max_assertion_lifetime = fields.Integer(default=600, help="Seconds between iat and exp; longer is refused.")
    user_claim = fields.Selection([("email", "Email"), ("upn", "UPN / preferred username"), ("sub", "Subject (sub)")],
                                  default="email", required=True,
                                  help="Claim that names the Odoo user. 'sub' matches linked users only.")
    groups_claim = fields.Char(default="groups", help="Claim that lists the user's groups or roles.")
    jit = fields.Boolean(string="Create users just in time",
                         help="Create an internal user on first sign-in when none matches.")
    jit_template_user_id = fields.Many2one("res.users", string="Template user",
                                           context={"active_test": False}, ondelete="set null",
                                           help="Groups copied onto users created just in time.")
    default_scope = fields.Selection(SCOPE_SELECTION, default="odoo:read", required=True,
                                     help="Scope every mapped user gets; group mappings may raise it.")
    key_template_id = fields.Many2one("mn.mcp.api_key", string="Key template", ondelete="set null",
                                      help="Models, methods, quota, rate and IP allowlist copied onto the hidden key.")
    mapping_ids = fields.One2many("mn.mcp.idp.mapping", "idp_id", string="Group mapping", copy=True)
    link_ids = fields.One2many("mn.mcp.idp.link", "idp_id", string="Linked users")
    token_ids = fields.One2many("mn.mcp.oauth.token", "idp_id")
    token_count = fields.Integer(compute="_compute_token_count", string="Active tokens")

    _issuer_uniq = models.Constraint("unique(issuer)", "Another identity provider already has this issuer.")

    @api.depends("jwks_json")
    def _compute_jwks_key_count(self):
        for r in self:
            try:
                r.jwks_key_count = len(J.parse_jwks(r.jwks_json)) if r.jwks_json else 0
            except J.JWTError:
                r.jwks_key_count = 0

    def _compute_token_count(self):
        now = fields.Datetime.now()
        Token = self.env["mn.mcp.oauth.token"].sudo()
        for r in self:
            r.token_count = Token.search_count([("idp_id", "=", r.id), ("revoked", "=", False),
                                                ("expires_at", ">", now)])

    @api.constrains("jwks_json")
    def _check_jwks(self):
        for r in self:
            if r.jwks_json:
                try:
                    J.parse_jwks(r.jwks_json)
                except J.JWTError:
                    raise ValidationError(_("The signing keys are not a JWKS document ({\"keys\": [...]})."))
                if '"d"' in r.jwks_json.replace(" ", ""):
                    raise ValidationError(_("This JWKS holds a private key. Paste the public keys only."))

    @api.constrains("issuer", "jwks_url")
    def _check_urls(self):
        for r in self:
            if r.jwks_url and not r.jwks_url.startswith("https://"):
                raise ValidationError(_("The JWKS URL must use https."))
            if r.issuer and r.issuer != r.issuer.strip():
                raise ValidationError(_("The issuer must not start or end with spaces."))

    # ------------------------------------------------------------------ revocation
    def write(self, vals):
        res = super().write(vals)
        if "active" in vals and not vals["active"]:
            self._mcp_revoke_tokens()
        return res

    def unlink(self):
        self._mcp_revoke_tokens()
        return super().unlink()

    def _mcp_revoke_tokens(self):
        return self.env["mn.mcp.oauth.token"].sudo().search(
            [("idp_id", "in", self.ids), ("revoked", "=", False)])._mcp_revoke()

    def action_view_tokens(self):
        self.ensure_one()
        return {
            "type": "ir.actions.act_window",
            "name": _("Tokens issued through %s", self.name),
            "res_model": "mn.mcp.oauth.token",
            "view_mode": "list",
            "domain": [("idp_id", "=", self.id)],
        }

    # ------------------------------------------------------------------ JWKS
    def action_refresh_jwks(self):
        self.ensure_one()
        if not self.jwks_url:
            raise UserError(_("Set a JWKS URL first, or paste the keys."))
        ok = self._mcp_fetch_jwks()
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {"title": _("Signing keys"), "message": self.jwks_status,
                       "type": "success" if ok else "warning"},
        }

    def _mcp_fetch_jwks(self):
        """Fetch the JWKS through the connector. Keeps the cached keys unless the answer is a usable JWKS."""
        self.ensure_one()
        res = self.env["mn.mcp.connector"]._mcp_call("idp_jwks", self.jwks_url, None, method="GET")
        now = fields.Datetime.now()
        if res.get("simulated"):
            self.sudo().write({"jwks_status": _("External calls are off: keys kept, paste them or switch "
                                                "Settings > External calls on."), "jwks_fetched_at": now})
            return False
        if not res.get("ok"):
            self.sudo().write({"jwks_status": _("Fetch failed (%s): keys kept.", (res.get("error") or
                                                                                  res.get("status"))),
                               "jwks_fetched_at": now})
            return False
        try:
            keys = J.parse_jwks(res.get("body") or "")
        except J.JWTError:
            keys = []
        if not keys:
            self.sudo().write({"jwks_status": _("The answer held no usable signing key: keys kept."),
                               "jwks_fetched_at": now})
            return False
        doc = json.loads(res["body"])
        public = {"keys": [{k: v for k, v in jwk.items() if k not in ("d", "p", "q", "dp", "dq", "qi", "k")}
                           for jwk in (doc.get("keys") if isinstance(doc, dict) else doc) or []
                           if isinstance(jwk, dict)]}
        self.sudo().write({"jwks_json": json.dumps(public, indent=1), "jwks_fetched_at": now,
                           "jwks_status": _("%s usable keys fetched.", len(keys))})
        return True

    def _mcp_stale(self):
        self.ensure_one()
        return bool(self.jwks_url) and (not self.jwks_fetched_at or
                                        fields.Datetime.now() - self.jwks_fetched_at
                                        > timedelta(seconds=JWKS_STALE_SECONDS))

    # ------------------------------------------------------------------ lookup
    @api.model
    def _mcp_our_issuer(self):
        """Our issuer outside a request (wizard): mn_mcp.public_url, else web.base.url, + /mn_mcp."""
        ICP = self.env["ir.config_parameter"].sudo()
        base = (ICP.get_str("mn_mcp.public_url") or ICP.get_str("web.base.url") or "").rstrip("/")
        return base + "/mn_mcp"

    @api.model
    def _mcp_for_issuer(self, iss):
        if not isinstance(iss, str) or not iss:
            return self.browse()
        found = self.sudo().search([("issuer", "=", iss), ("active", "=", True)])
        return found if len(found) == 1 else self.browse()

    def _mcp_allowed_clients(self):
        self.ensure_one()
        return [c.strip() for c in (self.allowed_client_ids or "").splitlines() if c.strip()]

    @staticmethod
    def _mcp_claim_values(value):
        if isinstance(value, str):
            return [v for v in value.replace(",", " ").split() if v]
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value if v not in (None, "")]
        return []

    def _mcp_matching_lines(self, claims):
        self.ensure_one()
        values = set(self._mcp_claim_values(claims.get(self.groups_claim or "groups")))
        return self.mapping_ids.filtered(lambda l: l.claim_value == "*" or l.claim_value in values)

    def _mcp_granted_level(self, lines):
        self.ensure_one()
        return max([scope_level(self.default_scope)] + [scope_level(l.scope) for l in lines if l.scope])

    # ------------------------------------------------------------------ verification
    def _mcp_verify(self, assertion, audience):
        """Signature + registered claims + typ. Refetches the JWKS once on an unknown kid when the cache is stale."""
        self.ensure_one()
        for attempt in (0, 1):
            try:
                return J.verify(assertion, self.jwks_json or "", self.issuer, audience,
                                required_claims=J.IDJAG_REQUIRED, expected_typ=J.IDJAG_TYP, return_header=True)
            except J.JWTError as exc:
                if attempt == 0 and exc.reason in ("unknown_kid", "invalid_jwks") and self._mcp_stale() \
                        and self._mcp_fetch_jwks():
                    continue
                raise

    def _mcp_audience(self, our_issuer):
        self.ensure_one()
        return (self.audience or "").strip() or our_issuer

    def _mcp_resource(self, grant, accepted):
        """The resource the token is bound to: the one the assertion names (must be ours), else our main path."""
        if not grant["resource"]:
            return accepted[0]
        for res in grant["resource"]:
            for ours in accepted:
                if _audience_matches(ours, res):
                    return ours
        raise McpOAuthError("invalid_target", "resource_mismatch")

    # ------------------------------------------------------------------ users
    def _mcp_claim_for_user(self, claims):
        self.ensure_one()
        if self.user_claim == "email":
            value = claims.get("email")
        elif self.user_claim == "upn":
            value = claims.get("upn") or claims.get("preferred_username")
        else:
            value = claims.get("sub")
        return value.strip() if isinstance(value, str) else ""

    def _mcp_match_user(self, claims):
        """(user, how): how is 'link', 'match', 'jit' (user None: would be created), or a refusal reason."""
        self.ensure_one()
        sub = claims.get("sub")
        Users = self.env["res.users"].sudo()
        link = self.env["mn.mcp.idp.link"].sudo().search([("idp_id", "=", self.id), ("subject", "=", sub)], limit=1)
        if link:
            why = user_refusal(link.user_id)
            return (link.user_id, "link") if not why else (None, why)
        value = self._mcp_claim_for_user(claims)
        if self.user_claim != "sub" and value:
            low = value.lower()
            cands = Users.search(["|", ("login", "ilike", value), ("email", "ilike", value),
                                  ("share", "=", False)], limit=50)
            cands = cands.filtered(lambda u: (u.login or "").lower() == low or (u.email or "").lower() == low)
            if len(cands) > 1:
                return None, "several users match %s" % self.user_claim
            if cands:
                why = user_refusal(cands)
                return (cands, "match") if not why else (None, why)
        if self.jit:
            return None, "jit"
        return None, "no user matches the %s claim" % self.user_claim

    def _mcp_jit_groups(self, lines):
        self.ensure_one()
        groups = self.env.ref("base.group_user")
        if self.jit_template_user_id:
            groups |= self.jit_template_user_id.sudo().group_ids
        groups |= lines.mapped("group_ids")
        blocked = self.env["res.groups"]
        for xid in ADMIN_GROUPS:
            g = self.env.ref(xid, raise_if_not_found=False)
            if g:
                blocked |= g
        return groups.filtered(lambda g: g not in blocked and not (g.all_implied_ids & blocked))

    def _mcp_jit_create(self, claims, lines):
        self.ensure_one()
        value = self._mcp_claim_for_user(claims)
        email = claims.get("email") if isinstance(claims.get("email"), str) else False
        login = value if self.user_claim != "sub" else (email or "idp-%s-%s" % (self.id, claims.get("sub")))
        if not login:
            raise McpOAuthError("invalid_grant", "no %s claim to create the user from" % self.user_claim)
        name = claims.get("name") if isinstance(claims.get("name"), str) and claims.get("name") else login
        user = self.env["res.users"].sudo().with_context(no_reset_password=True, mail_create_nolog=True).create({
            "name": name[:128],
            "login": login[:128],
            "email": email or (login if "@" in login else False),
            "company_id": self.company_id.id,
            "company_ids": [Command.set(self.company_id.ids)],
            "group_ids": [Command.set(self._mcp_jit_groups(lines).ids)],
        })
        _logger.info("MCP identity: user %s created just in time by %s", user.login, self.name)
        return user

    # ------------------------------------------------------------------ the exchange
    @api.model
    def _mcp_exchange(self, assertion, client, our_issuer, accepted, requested_scope=""):
        """Validate an ID-JAG for ``client`` and issue our access token. Raises McpOAuthError."""
        if not client._mcp_allows(GRANT_JWT_BEARER):
            raise McpOAuthError("unauthorized_client", "company sign-in is not enabled for this client")
        try:
            _h, unverified, _d, _s = J.decode_unverified(assertion or "")
        except J.JWTError:
            raise McpOAuthError("invalid_grant", "malformed")
        idp = self._mcp_for_issuer(unverified.get("iss"))
        if not idp:
            raise McpOAuthError("invalid_grant", "unknown_issuer")
        audience = idp._mcp_audience(our_issuer)
        try:
            header, claims = idp._mcp_verify(assertion, audience)
            grant = J.idjag_validate(claims, header=header, audience=audience, client_id=client.client_id,
                                     max_lifetime=idp.max_assertion_lifetime or None)
        except J.JWTError as exc:
            raise McpOAuthError("invalid_grant", exc.reason)
        allowed = idp._mcp_allowed_clients()
        if allowed and client.client_id not in allowed:
            raise McpOAuthError("invalid_grant", "client_not_allowed")
        resource = idp._mcp_resource(grant, accepted)
        Token = self.env["mn.mcp.oauth.token"].sudo()
        if Token.search_count([("idp_id", "=", idp.id), ("assertion_jti", "=", grant["jti"])]):
            raise McpOAuthError("invalid_grant", "replayed")
        lines = idp._mcp_matching_lines(claims)
        scope = cap_scope(idp._mcp_granted_level(lines), grant["scopes"], requested_scope)
        user, how = idp._mcp_match_user(claims)
        if how == "jit":
            user = idp._mcp_jit_create(claims, lines)
        elif not user:
            raise McpOAuthError("invalid_grant", how)
        if how != "link" and claims.get("sub"):
            self.env["mn.mcp.idp.link"].sudo().create({"idp_id": idp.id, "subject": claims["sub"],
                                                       "user_id": user.id})
        template = lines.filtered("key_template_id")[:1].key_template_id or idp.key_template_id
        return Token._mcp_issue_direct(client, user, scope, resource, GRANT_JWT_BEARER, idp=idp,
                                       jti=grant["jti"], template=template)


class McpIdpMapping(models.Model):
    _name = "mn.mcp.idp.mapping"
    _description = "MCP Identity Provider group mapping"
    _order = "sequence, id"

    idp_id = fields.Many2one("mn.mcp.idp", required=True, ondelete="cascade", index=True)
    sequence = fields.Integer(default=10)
    claim_value = fields.Char(required=True, help="A value of the groups claim; * matches every user.")
    group_ids = fields.Many2many("res.groups", string="Odoo groups",
                                 help="Given to users created just in time.")
    scope = fields.Selection(SCOPE_SELECTION, help="Raises the scope of tokens for users with this value.")
    key_template_id = fields.Many2one("mn.mcp.api_key", string="Key template", ondelete="set null")

    @api.constrains("group_ids")
    def _check_groups(self):
        blocked = self.env["res.groups"]
        for xid in ADMIN_GROUPS:
            g = self.env.ref(xid, raise_if_not_found=False)
            if g:
                blocked |= g
        for line in self:
            if (line.group_ids | line.group_ids.mapped("all_implied_ids")) & blocked:
                raise ValidationError(_("An identity provider never grants administrator groups."))


class McpIdpLink(models.Model):
    _name = "mn.mcp.idp.link"
    _description = "MCP Identity Provider user link"
    _order = "create_date desc"
    _rec_name = "subject"

    idp_id = fields.Many2one("mn.mcp.idp", required=True, ondelete="cascade", index=True)
    subject = fields.Char(required=True, index=True, help="The provider's 'sub' for this person.")
    user_id = fields.Many2one("res.users", required=True, ondelete="cascade", domain=[("share", "=", False)])

    _subject_uniq = models.Constraint("unique(idp_id, subject)", "This subject is already linked.")
