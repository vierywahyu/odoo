"""engines/jwt.py (ID-JAG / JWKS verification): ported from build/mcp20_engines/tests/test_jwt.py, values computed by
hand. Pure engine, no database."""
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from odoo.tests import BaseCase, tagged

from ..engines import jwt as J

NOW = 1_800_000_000
IDP = "https://idp.example.com"
US = "https://odoo.example.com/mn_mcp"

RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
JWKS = {"keys": [J.public_jwk(RSA_KEY.public_key(), "r1"), J.public_jwk(EC_KEY.public_key(), "e1"),
                 {"kty": "oct", "k": "c2VjcmV0", "kid": "sym"}, {"kty": "RSA", "kid": "enc", "use": "enc", "n": "AQ", "e": "AQAB"}]}


def claims(**kw):
    c = {"iss": IDP, "aud": US, "sub": "u-42", "exp": NOW + 300, "iat": NOW, "jti": "j-1", "client_id": "claude"}
    c.update(kw)
    return {k: v for k, v in c.items() if v is not None}


def forge(header, payload, sig=b""):
    seg = J.b64url_encode(json.dumps(header).encode()) + "." + J.b64url_encode(json.dumps(payload).encode())
    return seg + "." + J.b64url_encode(sig)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestIdentityJwtVerify(BaseCase):
    def reason(self, token, **kw):
        args = dict(jwks=JWKS, issuer=IDP, audience=US, now=NOW)
        args.update(kw)
        with self.assertRaises(J.JWTError) as cm:
            J.verify(token, **args)
        return cm.exception.reason

    def test_good_rs256(self):
        tok = J.sign_rs256(claims(), RSA_KEY, kid="r1")
        self.assertEqual(J.verify(tok, JWKS, IDP, US, now=NOW)["sub"], "u-42")

    def test_good_es256(self):
        tok = J.sign_es256(claims(), EC_KEY, kid="e1")
        self.assertEqual(J.verify(tok, JWKS, IDP, US, now=NOW)["sub"], "u-42")
        self.assertEqual(len(J.b64url_decode(tok.split(".")[2])), 64)

    def test_good_ps256(self):
        tok = J.sign_ps256(claims(), RSA_KEY, kid="r1")
        self.assertEqual(J.verify(tok, JWKS, IDP, US, now=NOW)["sub"], "u-42")

    def test_jwks_as_json_string_and_aud_list(self):
        tok = J.sign_rs256(claims(aud=["other", US]), RSA_KEY, kid="r1")
        self.assertTrue(J.verify(tok, json.dumps(JWKS), IDP, US, now=NOW))

    def test_bad_signature(self):
        tok = J.sign_rs256(claims(), RSA_OTHER, kid="r1")
        self.assertEqual(self.reason(tok), "bad_signature")
        h, p, s = J.sign_es256(claims(), EC_KEY, kid="e1").split(".")
        tampered = h + "." + J.b64url_encode(json.dumps(claims(sub="admin")).encode()) + "." + s
        self.assertEqual(self.reason(tampered), "bad_signature")

    def test_es256_der_signature_refused(self):
        h, p, _s = J.sign_es256(claims(), EC_KEY, kid="e1").split(".")
        der = EC_KEY.sign((h + "." + p).encode(), ec.ECDSA(__import__("cryptography.hazmat.primitives.hashes",
                                                                       fromlist=["SHA256"]).SHA256()))
        self.assertEqual(self.reason(h + "." + p + "." + J.b64url_encode(der)), "bad_signature")

    def test_wrong_aud(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(aud="https://else"), RSA_KEY, kid="r1")), "wrong_aud")

    def test_wrong_iss(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(iss="https://evil"), RSA_KEY, kid="r1")), "wrong_iss")

    def test_expired_and_leeway(self):
        tok = J.sign_rs256(claims(exp=NOW - 30), RSA_KEY, kid="r1")
        self.assertTrue(J.verify(tok, JWKS, IDP, US, now=NOW))  # within 60 s leeway
        self.assertEqual(self.reason(tok, leeway=0), "expired")
        self.assertEqual(self.reason(J.sign_rs256(claims(exp=NOW - 61), RSA_KEY, kid="r1")), "expired")

    def test_nbf_future(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(nbf=NOW + 120), RSA_KEY, kid="r1")), "not_yet_valid")

    def test_iat_future(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(iat=NOW + 600, exp=NOW + 900), RSA_KEY, kid="r1")),
                         "iat_future")

    def test_alg_none(self):
        for alg in ("none", "None", "NONE"):
            self.assertEqual(self.reason(forge({"alg": alg, "kid": "r1"}, claims())), "alg_not_allowed")

    def test_alg_confusion_hs256_with_public_key(self):
        pem = RSA_KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)
        h = J.b64url_encode(json.dumps({"alg": "HS256", "kid": "r1"}).encode())
        p = J.b64url_encode(json.dumps(claims()).encode())
        sig = hmac.new(pem, (h + "." + p).encode(), hashlib.sha256).digest()
        self.assertEqual(self.reason(h + "." + p + "." + J.b64url_encode(sig)), "alg_not_allowed")
        self.assertEqual(self.reason(forge({"alg": "HS512", "kid": "sym"}, claims())), "alg_not_allowed")

    def test_unknown_kid(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(), RSA_KEY, kid="nope")), "unknown_kid")
        # no kid + several keys = ambiguous
        self.assertEqual(self.reason(J.sign_rs256(claims(), RSA_KEY)), "unknown_kid")
        # the enc-only and symmetric entries are never used
        self.assertEqual(self.reason(J.sign_rs256(claims(), RSA_KEY, kid="enc")), "unknown_kid")
        self.assertEqual(self.reason(J.sign_rs256(claims(), RSA_KEY, kid="sym")), "unknown_kid")

    def test_no_kid_single_key(self):
        jwks = {"keys": [J.public_jwk(RSA_KEY.public_key())]}
        self.assertTrue(J.verify(J.sign_rs256(claims(), RSA_KEY), jwks, IDP, US, now=NOW))

    def test_key_type_mismatch(self):
        tok = forge({"alg": "ES256", "kid": "r1"}, claims(), b"\0" * 64)
        self.assertEqual(self.reason(tok), "key_mismatch")
        jwks = {"keys": [J.public_jwk(RSA_KEY.public_key(), "r1", alg="PS256")]}
        self.assertEqual(self.reason(J.sign_rs256(claims(), RSA_KEY, kid="r1"), jwks=jwks), "key_mismatch")

    def test_weak_rsa_key(self):
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        jwks = {"keys": [J.public_jwk(small.public_key(), "s")]}
        self.assertEqual(self.reason(J.sign_rs256(claims(), small, kid="s"), jwks=jwks), "weak_key")

    def test_typ_mismatch(self):
        tok = J.sign_rs256(claims(), RSA_KEY, kid="r1", typ="JWT")
        self.assertEqual(self.reason(tok, expected_typ=J.IDJAG_TYP), "typ_mismatch")
        ok = J.sign_rs256(claims(), RSA_KEY, kid="r1", typ="application/oauth-id-jag+jwt")
        self.assertTrue(J.verify(ok, JWKS, IDP, US, now=NOW, expected_typ=J.IDJAG_TYP))

    def test_missing_claim_and_malformed(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(exp=None), RSA_KEY, kid="r1")), "missing_claim")
        self.assertEqual(self.reason("a.b"), "malformed")
        self.assertEqual(self.reason("!!.??.xx"), "malformed")
        self.assertEqual(self.reason(J.sign_rs256(claims(exp="soon"), RSA_KEY, kid="r1")), "malformed")

    def test_no_issuer_or_audience_fails_closed(self):
        tok = J.sign_rs256(claims(), RSA_KEY, kid="r1")
        self.assertEqual(self.reason(tok, issuer=None), "config")
        self.assertEqual(self.reason(tok, audience=None), "config")
        self.assertEqual(self.reason(tok, audience=""), "config")

    def test_crit_refused(self):
        tok = J.sign_rs256(claims(), RSA_KEY, kid="r1", header_extra={"crit": ["exp"]})
        self.assertEqual(self.reason(tok), "crit_unsupported")

    def test_invalid_jwks(self):
        self.assertEqual(self.reason(J.sign_rs256(claims(), RSA_KEY, kid="r1"), jwks="not json"), "invalid_jwks")

    def test_ec_point_not_on_curve_skipped(self):
        bad = dict(J.public_jwk(EC_KEY.public_key(), "e1"))
        bad["y"] = J.b64url_encode(b"\x01" * 32)
        self.assertEqual(J.parse_jwks({"keys": [bad]}), [])


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestIdentityIdJag(BaseCase):
    def mint(self, **kw):
        return J.sign_rs256(claims(**kw), RSA_KEY, kid="r1", typ=J.IDJAG_TYP)

    def test_good_idjag(self):
        g = J.verify_idjag(self.mint(resource=US + "/mcp", scope="odoo.read odoo.write"), JWKS, IDP, US,
                           client_id="claude", resource=US + "/mcp", now=NOW)
        self.assertEqual((g["sub"], g["client_id"], g["scopes"]), ("u-42", "claude", ["odoo.read", "odoo.write"]))

    def test_idjag_typ_required(self):
        tok = J.sign_rs256(claims(), RSA_KEY, kid="r1")  # plain JWT, e.g. an ID token replayed
        with self.assertRaises(J.JWTError) as cm:
            J.verify_idjag(tok, JWKS, IDP, US, now=NOW)
        self.assertEqual(cm.exception.reason, "typ_mismatch")

    def test_idjag_missing_client_id_and_jti(self):
        for missing in ("client_id", "jti", "sub", "iat"):
            with self.assertRaises(J.JWTError) as cm:
                J.verify_idjag(self.mint(**{missing: None}), JWKS, IDP, US, now=NOW)
            self.assertEqual(cm.exception.reason, "missing_claim", missing)

    def test_idjag_client_and_resource_binding(self):
        with self.assertRaises(J.JWTError) as cm:
            J.verify_idjag(self.mint(), JWKS, IDP, US, client_id="chatgpt", now=NOW)
        self.assertEqual(cm.exception.reason, "client_mismatch")
        with self.assertRaises(J.JWTError) as cm:
            J.verify_idjag(self.mint(resource="https://other/mcp"), JWKS, IDP, US, resource=US + "/mcp", now=NOW)
        self.assertEqual(cm.exception.reason, "resource_mismatch")

    def test_idjag_aud_must_be_us(self):
        with self.assertRaises(J.JWTError) as cm:
            J.verify_idjag(self.mint(aud="https://another-as"), JWKS, IDP, US, now=NOW)
        self.assertEqual(cm.exception.reason, "wrong_aud")

    def test_idjag_validate_direct_and_lifetime(self):
        hdr = {"alg": "RS256", "typ": J.IDJAG_TYP}
        self.assertEqual(J.idjag_validate(claims(), header=hdr, audience=US)["jti"], "j-1")
        with self.assertRaises(J.JWTError) as cm:
            J.idjag_validate(claims(exp=NOW + 7200), header=hdr, max_lifetime=300)
        self.assertEqual(cm.exception.reason, "lifetime_too_long")
        with self.assertRaises(J.JWTError) as cm:
            J.idjag_validate(claims(), header={"alg": "RS256", "typ": "JWT"})
        self.assertEqual(cm.exception.reason, "typ_mismatch")

