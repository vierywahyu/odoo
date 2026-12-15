# -*- coding: utf-8 -*-
"""Lane L3 identity: ID-JAG jwt-bearer grant, client credentials, Identity Providers, JIT + group mapping,
revocation, metadata. No demo dependency: every key, IdP, client and user is made here; assertions are signed with
the engine's test helpers against a JWKS stored on the record."""
import base64
import json
import time
import uuid

from cryptography.hazmat.primitives.asymmetric import rsa

from odoo.exceptions import ValidationError
from odoo.tests import HttpCase, new_test_user, tagged
from odoo.tools import mute_logger

from ..engines import jwt as J
from ..models.identity_oauth import GRANT_CLIENT_CREDENTIALS, GRANT_JWT_BEARER, McpOAuthError
from ..models.mcp_oauth import _hash
from .common import McpCase

IDP_ISS = "https://idp.acme.test"
PUBLIC = "http://odoo.acme.test"
US = PUBLIC + "/mn_mcp"
ACCEPTED = [US, PUBLIC + "/mcp"]
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWKS = json.dumps({"keys": [J.public_jwk(KEY.public_key(), "k1", alg="RS256")]})


def assertion(key=KEY, kid="k1", typ=J.IDJAG_TYP, **kw):
    now = int(time.time())
    claims = {"iss": IDP_ISS, "aud": US, "sub": "okta|alice", "email": "alice@acme.test", "client_id": "agent-1",
              "jti": uuid.uuid4().hex, "iat": now, "exp": now + 300, "scope": "odoo:read",
              "groups": ["mcp-users"]}
    claims.update(kw)
    claims = {k: v for k, v in claims.items() if v is not None}
    return J.sign_rs256(claims, key, kid=kid, typ=typ)


class IdentityFixtures:

    @classmethod
    def make_fixtures(cls, env):
        cls.alice = new_test_user(env, login="t.idj.alice", email="alice@acme.test", name="Alice Idj",
                                  groups="base.group_user,base.group_partner_manager")
        cls.service = new_test_user(env, login="t.idj.service", name="Service Agent", groups="base.group_user")
        cls.sales = env["res.groups"].create({"name": "T IdJ Sales"})
        cls.idp = env["mn.mcp.idp"].create({
            "name": "Acme IdP", "issuer": IDP_ISS, "jwks_json": JWKS, "allowed_client_ids": "agent-1",
            "user_claim": "email", "default_scope": "odoo:read",
            "mapping_ids": [(0, 0, {"claim_value": "mcp-writers", "scope": "odoo:write",
                                    "group_ids": [(6, 0, cls.sales.ids)]})],
        })
        Client = env["mn.mcp.oauth.client"]
        cls.agent = Client.create({"name": "Agent", "client_id": "agent-1", "redirect_uris": "https://a/cb",
                                   "grant_types": "authorization_code refresh_token " + GRANT_JWT_BEARER})
        cls.robot = Client.create({"name": "Robot", "client_id": "robot-1", "service_user_id": cls.service.id,
                                   "grant_types": GRANT_CLIENT_CREDENTIALS, "cc_scope": "odoo:write"})
        cls.robot_secret = cls._secret(cls.robot)

    @staticmethod
    def _secret(client):
        action = client.action_generate_secret()
        return action["params"]["message"]


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestIdentityModels(McpCase, IdentityFixtures):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.make_fixtures(cls.env)

    def exchange(self, token, client=None, scope=""):
        return self.env["mn.mcp.idp"]._mcp_exchange(token, client or self.agent, US, ACCEPTED, scope)

    def reason(self, token, **kw):
        with self.assertRaises(McpOAuthError) as cm:
            self.exchange(token, **kw)
        return cm.exception.code, cm.exception.description

    # ------------------------------------------------------------------ ID-JAG
    def test_happy_path_maps_the_user_by_email(self):
        issued = self.exchange(assertion())
        self.assertNotIn("refresh_token", issued)
        self.assertEqual(issued["scope"], "odoo:read")
        key = self.env["mn.mcp.oauth.token"].authenticate(issued["access_token"], audience=ACCEPTED)
        self.assertEqual(key.user_id, self.alice)
        self.assertTrue(key.perm_read)
        self.assertFalse(key.perm_write)
        token = self.env["mn.mcp.oauth.token"].search([("access_hash", "=", _hash(issued["access_token"]))])
        self.assertEqual((token.idp_id, token.grant_type), (self.idp, "jwt_bearer"))
        self.assertFalse(token.refresh_hash)
        self.assertTrue(self.env["mn.mcp.idp.link"].search([("idp_id", "=", self.idp.id),
                                                             ("subject", "=", "okta|alice")]))

    def test_scope_is_capped_by_mapping(self):
        self.assertEqual(self.exchange(assertion(scope="odoo:admin"))["scope"], "odoo:read")
        issued = self.exchange(assertion(scope="odoo:admin", groups=["mcp-writers"]))
        self.assertEqual(issued["scope"], "odoo:write")
        self.assertEqual(self.exchange(assertion(groups="mcp-writers"), scope="odoo:read")["scope"], "odoo:read")
        self.assertEqual(self.reason(assertion(scope="odoo:everything"))[0], "invalid_scope")

    def test_jit_creates_user_with_mapped_groups(self):
        self.assertEqual(self.reason(assertion(email="bob@acme.test", sub="okta|bob"))[1],
                         "no user matches the email claim")
        self.idp.jit = True
        issued = self.exchange(assertion(email="bob@acme.test", sub="okta|bob", name="Bob New",
                                         groups=["mcp-writers"]))
        bob = self.env["res.users"].search([("login", "=", "bob@acme.test")])
        self.assertEqual(bob.name, "Bob New")
        self.assertIn(self.sales, bob.group_ids)
        self.assertTrue(bob.has_group("base.group_user"))
        self.assertFalse(bob.has_group("base.group_system"))
        key = self.env["mn.mcp.oauth.token"].authenticate(issued["access_token"], audience=ACCEPTED)
        self.assertEqual(key.user_id, bob)
        # second sign-in reuses the link, no second user
        self.exchange(assertion(email="bob@acme.test", sub="okta|bob"))
        self.assertEqual(self.env["res.users"].search_count([("login", "=", "bob@acme.test")]), 1)

    def test_mapping_never_grants_admin_groups(self):
        with self.assertRaises(ValidationError):
            self.env["mn.mcp.idp.mapping"].create({"idp_id": self.idp.id, "claim_value": "x",
                                                    "group_ids": [(6, 0, self.env.ref("base.group_system").ids)]})

    def test_admin_is_never_the_subject(self):
        admin = self.env.ref("base.user_admin")
        admin.email = "boss@acme.test"
        self.assertIn("administrators", self.reason(assertion(email="boss@acme.test", sub="okta|boss"))[1])

    @mute_logger("odoo.addons.mn_mcp_server.models.identity_idp")
    def test_refusals(self):
        cases = {
            "bad_signature": assertion(key=OTHER),
            "wrong_aud": assertion(aud="https://elsewhere/mn_mcp"),
            "expired": assertion(iat=int(time.time()) - 900, exp=int(time.time()) - 300),
            "typ_mismatch": assertion(typ="JWT"),
            "unknown_kid": assertion(kid="k9"),
            "missing_claim": assertion(jti=None),
            "client_mismatch": assertion(client_id="other-agent"),
            "lifetime_too_long": assertion(exp=int(time.time()) + 3600),
        }
        for expected, token in cases.items():
            self.assertEqual(self.reason(token), ("invalid_grant", expected), expected)
        self.assertEqual(self.reason(assertion(iss="https://evil.test")), ("invalid_grant", "unknown_issuer"))
        self.assertEqual(self.reason("not-a-jwt"), ("invalid_grant", "malformed"))
        self.assertEqual(self.reason(assertion(resource="https://other/mcp"))[0], "invalid_target")

    def test_jti_is_single_use(self):
        token = assertion()
        self.exchange(token)
        self.assertEqual(self.reason(token), ("invalid_grant", "replayed"))

    def test_client_must_enable_the_grant_and_be_allowed(self):
        self.assertEqual(self.reason(assertion(client_id="robot-1"), client=self.robot)[0], "unauthorized_client")
        other = self.env["mn.mcp.oauth.client"].create({"name": "O", "client_id": "agent-2",
                                                        "grant_types": GRANT_JWT_BEARER})
        self.assertEqual(self.reason(assertion(client_id="agent-2"), client=other),
                         ("invalid_grant", "client_not_allowed"))

    def test_deactivated_idp_revokes_its_tokens(self):
        issued = self.exchange(assertion())
        Token = self.env["mn.mcp.oauth.token"]
        self.assertTrue(Token.authenticate(issued["access_token"], audience=ACCEPTED))
        self.idp.active = False
        self.assertFalse(Token.authenticate(issued["access_token"], audience=ACCEPTED))
        token = Token.search([("access_hash", "=", _hash(issued["access_token"]))])
        self.assertTrue(token.revoked)
        self.assertEqual(token.api_key_id.state, "revoked")
        self.assertEqual(self.reason(assertion()), ("invalid_grant", "unknown_issuer"))

    def test_key_template_applies(self):
        tpl = self.key_for(self.users["manager"], name="tpl", allowed_models="res.partner,res.country",
                           daily_quota=7)
        self.idp.key_template_id = tpl
        key = self.env["mn.mcp.oauth.token"].authenticate(self.exchange(assertion())["access_token"],
                                                          audience=ACCEPTED)
        self.assertEqual((key.allowed_models, key.daily_quota), ("res.partner,res.country", 7))

    def test_jwks_fetch_goes_through_the_connector_simulator(self):
        self.idp.jwks_url = "https://idp.acme.test/keys"
        self.assertFalse(self.idp._mcp_fetch_jwks())
        self.assertEqual(self.idp.jwks_json, JWKS)  # simulator: keys kept
        self.assertEqual(self.idp.jwks_key_count, 1)
        with self.assertRaises(ValidationError):
            self.idp.jwks_json = json.dumps({"keys": [{"kty": "RSA", "n": "AQ", "e": "AQAB", "d": "AQ"}]})

    # ------------------------------------------------------------------ client credentials
    def test_client_credentials(self):
        self.assertTrue(self.robot._mcp_check_secret(self.robot_secret))
        self.assertFalse(self.robot._mcp_check_secret("wrong"))
        self.assertFalse(self.robot.with_user(self.users["auditor"]).fields_get().get("client_secret_hash"))
        issued = self.robot._mcp_client_credentials("odoo:admin", US)
        self.assertEqual(issued["scope"], "odoo:write")
        self.assertNotIn("refresh_token", issued)
        key = self.env["mn.mcp.oauth.token"].authenticate(issued["access_token"], audience=ACCEPTED)
        self.assertEqual(key.user_id, self.service)
        self.robot.active = False
        self.assertFalse(self.env["mn.mcp.oauth.token"].authenticate(issued["access_token"], audience=ACCEPTED))

    def test_client_credentials_needs_the_grant_and_a_proper_service_user(self):
        with self.assertRaises(McpOAuthError):
            self.agent._mcp_client_credentials("", US)
        with self.assertRaises(ValidationError):
            self.robot.service_user_id = self.env.ref("base.user_admin")

    # ------------------------------------------------------------------ wizard
    def test_assertion_wizard_shows_steps_not_the_token(self):
        token = assertion()
        wiz = self.env["mn.mcp.idp.test"].create({"assertion": token, "client_id": "agent-1"})
        self.env["ir.config_parameter"].set_str("mn_mcp.public_url", PUBLIC)
        wiz.action_run()
        self.assertTrue(wiz.passed, wiz.report)
        self.assertFalse(wiz.assertion)
        self.assertNotIn(token.split(".")[2], wiz.report)
        self.assertIn("Alice Idj", wiz.report)
        self.assertFalse(self.env["mn.mcp.oauth.token"].search_count([("assertion_jti", "!=", False)]))
        wiz2 = self.env["mn.mcp.idp.test"].create({"assertion": assertion(key=OTHER)})
        wiz2.action_run()
        self.assertFalse(wiz2.passed)
        self.assertIn("bad_signature", wiz2.report)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestIdentityHttp(HttpCase, IdentityFixtures):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env = cls.env(context=dict(cls.env.context, no_reset_password=True, mail_create_nolog=True))
        cls.env["ir.config_parameter"].set_str("mn_mcp.public_url", PUBLIC)
        cls.make_fixtures(cls.env)

    def token_call(self, data, auth=None):
        headers = {}
        if auth:
            headers["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % auth).encode()).decode()
        return self.url_open("/mn_mcp/oauth/token", data=data, headers=headers)

    def tools_call(self, access):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "odoo_search", "arguments": {"model": "res.partner", "limit": 2}}}
        return self.url_open("/mn_mcp", data=json.dumps(body),
                             headers={"Content-Type": "application/json", "Authorization": "Bearer " + access})

    def test_metadata_lists_both_grants(self):
        body = self.url_open("/.well-known/oauth-authorization-server/mn_mcp").json()
        self.assertIn(GRANT_JWT_BEARER, body["grant_types_supported"])
        self.assertIn(GRANT_CLIENT_CREDENTIALS, body["grant_types_supported"])
        self.assertIn("authorization_code", body["grant_types_supported"])
        self.assertIn("client_secret_basic", body["token_endpoint_auth_methods_supported"])
        self.assertEqual(body["issuer"], US)

    def test_idjag_token_works_on_tools_call_as_the_mapped_user(self):
        res = self.token_call({"grant_type": GRANT_JWT_BEARER, "client_id": "agent-1", "assertion": assertion()})
        self.assertEqual(res.status_code, 200, res.text)
        issued = res.json()
        self.assertEqual(issued["token_type"], "Bearer")
        self.assertNotIn("refresh_token", issued)
        call = self.tools_call(issued["access_token"])
        self.assertEqual(call.status_code, 200, call.text)
        payload = call.json()
        self.assertIn("result", payload, payload)
        self.assertFalse(payload["result"].get("isError"), payload)
        token = self.env["mn.mcp.oauth.token"].search([("access_hash", "=", _hash(issued["access_token"]))])
        audit = self.env["mn.mcp.audit"].search([("api_key_id", "=", token.api_key_id.id)], order="id desc",
                                                limit=1)
        self.assertEqual(audit.user_id, self.alice)
        # deactivating the IdP cuts the live token off
        self.idp.active = False
        self.env.flush_all()
        self.assertEqual(self.tools_call(issued["access_token"]).status_code, 401)

    def test_idjag_refusals_are_oauth_json(self):
        for token, reason in ((assertion(key=OTHER), "bad_signature"), (assertion(aud="https://x/mn_mcp"), "wrong_aud"),
                              (assertion(iss="https://unknown.test"), "unknown_issuer"),
                              (assertion(typ="JWT"), "typ_mismatch"),
                              (assertion(iat=int(time.time()) - 900, exp=int(time.time()) - 300), "expired")):
            res = self.token_call({"grant_type": GRANT_JWT_BEARER, "client_id": "agent-1", "assertion": token})
            self.assertEqual(res.status_code, 400, reason)
            self.assertEqual(res.json(), {"error": "invalid_grant", "error_description": reason})
        res = self.token_call({"grant_type": GRANT_JWT_BEARER, "client_id": "nobody", "assertion": assertion()})
        self.assertEqual((res.status_code, res.json()["error"]), (401, "invalid_client"))
        res = self.token_call({"grant_type": GRANT_JWT_BEARER, "client_id": "agent-1"})
        self.assertEqual(res.json()["error"], "invalid_request")

    def test_client_credentials_basic_and_post(self):
        res = self.token_call({"grant_type": GRANT_CLIENT_CREDENTIALS, "scope": "odoo:read"},
                              auth=("robot-1", self.robot_secret))
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["scope"], "odoo:read")
        self.assertEqual(self.tools_call(res.json()["access_token"]).status_code, 200)
        res = self.token_call({"grant_type": GRANT_CLIENT_CREDENTIALS, "client_id": "robot-1",
                               "client_secret": self.robot_secret})
        self.assertEqual(res.json()["scope"], "odoo:write")
        res = self.token_call({"grant_type": GRANT_CLIENT_CREDENTIALS, "client_id": "robot-1",
                               "client_secret": "wrong"})
        self.assertEqual((res.status_code, res.json()["error"]), (401, "invalid_client"))
        res = self.token_call({"grant_type": GRANT_CLIENT_CREDENTIALS}, auth=("robot-1", ""))
        self.assertEqual(res.status_code, 401)
        res = self.token_call({"grant_type": GRANT_CLIENT_CREDENTIALS, "client_id": "robot-1",
                               "client_secret": self.robot_secret, "resource": "https://other/mcp"})
        self.assertEqual(res.json()["error"], "invalid_target")

    def test_other_grants_still_reach_the_foundation(self):
        res = self.token_call({"grant_type": "password", "client_id": "agent-1"})
        self.assertEqual(res.json()["error"], "unsupported_grant_type")
