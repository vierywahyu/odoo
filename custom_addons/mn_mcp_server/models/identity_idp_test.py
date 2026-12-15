# -*- coding: utf-8 -*-
"""Lane L3 identity: "Test assertion" wizard.

Paste an identity assertion (JWT) and see each verification step the token endpoint runs. Nothing is issued, no
user is created, the jti is not consumed, and the pasted token is cleared after the run: the report shows header
fields and claim names, never the token or its signature.
"""
from datetime import datetime, timezone

from odoo import _, fields, models

from ..engines import jwt as J

OK, BAD, INFO = "✓", "✗", "·"


class McpIdpTest(models.TransientModel):
    _name = "mn.mcp.idp.test"
    _description = "MCP Identity Provider assertion test"

    idp_id = fields.Many2one("mn.mcp.idp", string="Identity Provider",
                             help="Empty = found from the assertion's issuer.")
    client_id = fields.Char(string="Client ID", help="The OAuth client that would present the assertion.")
    assertion = fields.Text(help="The JWT. Cleared after the test.")
    report = fields.Text(readonly=True)
    passed = fields.Boolean(readonly=True)

    def _mcp_steps(self, token):
        """[(sigil, text)] and whether every step passed. Never echoes the token."""
        steps = []
        try:
            header, claims, _d, _s = J.decode_unverified(token)
        except J.JWTError:
            return [(BAD, _("Structure: not a JWT (three base64url parts)."))], False
        steps.append((OK, _("Structure: header alg=%(alg)s, kid=%(kid)s, typ=%(typ)s",
                            alg=header.get("alg"), kid=header.get("kid") or "-", typ=header.get("typ") or "-")))
        exp = claims.get("exp")
        exp_txt = (datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                   if isinstance(exp, (int, float)) and not isinstance(exp, bool) else "-")
        steps.append((INFO, _("Claims: iss=%(iss)s, aud=%(aud)s, client_id=%(cid)s, exp=%(exp)s; present: %(names)s",
                              iss=claims.get("iss"), aud=claims.get("aud"), cid=claims.get("client_id"),
                              exp=exp_txt, names=", ".join(sorted(claims)))))
        Idp = self.env["mn.mcp.idp"]
        idp = self.idp_id or Idp._mcp_for_issuer(claims.get("iss"))
        if not idp:
            steps.append((BAD, _("Issuer: no active identity provider has this issuer.")))
            return steps, False
        if idp.issuer != claims.get("iss"):
            steps.append((BAD, _("Issuer: the assertion's iss is not %s.", idp.issuer)))
            return steps, False
        steps.append((OK, _("Issuer: %s.", idp.name)))
        audience = idp._mcp_audience(Idp._mcp_our_issuer())
        try:
            header, claims = J.verify(token, idp.jwks_json or "", idp.issuer, audience,
                                      required_claims=J.IDJAG_REQUIRED, expected_typ=J.IDJAG_TYP,
                                      return_header=True)
        except J.JWTError as exc:
            steps.append((BAD, _("Signature, audience, times and typ: refused (%s).", exc.reason)))
            return steps, False
        steps.append((OK, _("Signature: verified with key %(kid)s; audience %(aud)s; times and typ valid.",
                            kid=header.get("kid") or "-", aud=audience)))
        try:
            grant = J.idjag_validate(claims, header=header, audience=audience, client_id=self.client_id or None,
                                     max_lifetime=idp.max_assertion_lifetime or None)
        except J.JWTError as exc:
            steps.append((BAD, _("ID-JAG claims: refused (%s).", exc.reason)))
            return steps, False
        steps.append((OK, _("ID-JAG claims: sub, client_id, jti, iat present; lifetime within %s s.",
                            idp.max_assertion_lifetime)))
        allowed = idp._mcp_allowed_clients()
        if allowed and grant["client_id"] not in allowed:
            steps.append((BAD, _("Client: %s is not in the allowed client IDs.", grant["client_id"])))
            return steps, False
        steps.append((OK, _("Client: %s accepted.", grant["client_id"])))
        lines = idp._mcp_matching_lines(claims)
        user, how = idp._mcp_match_user(claims)
        if how in ("link", "match"):
            steps.append((OK, _("User: %(name)s (%(login)s).", name=user.name, login=user.login)))
        elif how == "jit":
            steps.append((OK, _("User: none yet; one would be created just in time.")))
        else:
            steps.append((BAD, _("User: %s.", how)))
            return steps, False
        level = idp._mcp_granted_level(lines)
        steps.append((INFO, _("Mapping: %(n)s matching line(s); highest scope %(scope)s.", n=len(lines),
                              scope={1: "odoo:read", 2: "odoo:write", 3: "odoo:admin"}.get(level))))
        return steps, True

    def action_run(self):
        self.ensure_one()
        steps, passed = self._mcp_steps((self.assertion or "").strip())
        report = "\n".join("%s %s" % s for s in steps)
        report += "\n\n" + (_("Result: this assertion would be accepted.") if passed
                            else _("Result: this assertion would be refused."))
        self.write({"report": report, "passed": passed, "assertion": False})
        return {
            "type": "ir.actions.act_window",
            "res_model": self._name,
            "res_id": self.id,
            "view_mode": "form",
            "target": "new",
            "name": _("Test assertion"),
        }
