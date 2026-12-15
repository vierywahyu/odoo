"""Minimal JWS / JWT verification for IdP assertions (pure Python + ``cryptography``, no Odoo import).

- Algorithms: RS256, ES256, PS256 only. ``none`` (any case) and every HS* are refused before any key lookup or
  crypto (``alg_not_allowed``), so an HS256 token "signed" with the public key never reaches HMAC.
- JWKS: RSA (n, e; >= 2048 bits) and EC P-256 (x, y; 32 bytes each). Keys with ``use`` other than ``sig``,
  unknown ``kty`` or broken material are skipped. ``jku`` / ``x5u`` headers are never fetched.
- ``verify(token, jwks, issuer, audience, now=None, leeway=60, required_claims=..., expected_typ=None)``
  returns the claims dict or raises ``JWTError(reason)``.
- ``idjag_validate(claims, header=None, ...)`` checks Identity Assertion JWT Authorization Grant semantics
  (draft-ietf-oauth-identity-assertion-authz-grant, MCP Enterprise-Managed Authorization): header typ
  ``oauth-id-jag+jwt``; required iss, sub, aud (our authorization server issuer), client_id, jti, exp, iat;
  optional resource, scope. ``verify_idjag`` = verify + idjag_validate.
- ``sign_rs256`` / ``sign_es256`` / ``sign_ps256`` and ``public_jwk`` exist for tests and the IdP simulator.

Reason keys (``JWTError.reason``): config (no issuer / audience given: never fails open), malformed, alg_not_allowed, crit_unsupported, invalid_jwks, unknown_kid,
key_mismatch, weak_key, bad_signature, wrong_iss, wrong_aud, expired, not_yet_valid, iat_future,
missing_claim, typ_mismatch, client_mismatch, resource_mismatch, lifetime_too_long.
"""
import base64
import binascii
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ALLOWED_ALGS = ("RS256", "ES256", "PS256")
IDJAG_TYP = "oauth-id-jag+jwt"
IDJAG_REQUIRED = ("iss", "sub", "aud", "client_id", "jti", "exp", "iat")
DEFAULT_REQUIRED = ("iss", "aud", "exp")
MIN_RSA_BITS = 2048


class JWTError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(reason if not detail else "%s: %s" % (reason, detail))
        self.reason = reason
        self.detail = detail


# ---------------------------------------------------------------- base64url

def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s):
    if isinstance(s, str):
        s = s.encode("ascii")
    if b"=" in s or b"+" in s or b"/" in s:
        raise JWTError("malformed", "base64url")
    try:
        return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise JWTError("malformed", "base64url")


def _b64_int(s):
    return int.from_bytes(b64url_decode(s), "big")


# ---------------------------------------------------------------- JWKS

class Key:
    __slots__ = ("kid", "kty", "alg", "key")

    def __init__(self, kid, kty, alg, key):
        self.kid, self.kty, self.alg, self.key = kid, kty, alg, key


def parse_jwk(jwk):
    """One JWK dict -> Key, or None when the entry is unusable for signature verification."""
    if not isinstance(jwk, dict):
        return None
    if jwk.get("use") not in (None, "sig"):
        return None
    ops = jwk.get("key_ops")
    if ops is not None and "verify" not in ops:
        return None
    kty = jwk.get("kty")
    try:
        if kty == "RSA":
            n, e = _b64_int(jwk["n"]), _b64_int(jwk["e"])
            pub = rsa.RSAPublicNumbers(e, n).public_key()
        elif kty == "EC":
            if jwk.get("crv") != "P-256":
                return None
            xb, yb = b64url_decode(jwk["x"]), b64url_decode(jwk["y"])
            if len(xb) != 32 or len(yb) != 32:
                return None
            pub = ec.EllipticCurvePublicNumbers(int.from_bytes(xb, "big"), int.from_bytes(yb, "big"),
                                                ec.SECP256R1()).public_key()
        else:
            return None
    except (KeyError, TypeError, ValueError, JWTError):
        return None
    return Key(jwk.get("kid"), kty, jwk.get("alg"), pub)


def parse_jwks(jwks):
    """Accept a JWKS dict ({"keys": [...]}), a JSON string of one, or a list of JWKs."""
    if isinstance(jwks, (str, bytes)):
        try:
            jwks = json.loads(jwks)
        except ValueError:
            raise JWTError("invalid_jwks")
    if isinstance(jwks, dict):
        jwks = jwks.get("keys")
    if not isinstance(jwks, list):
        raise JWTError("invalid_jwks")
    return [k for k in (parse_jwk(j) for j in jwks) if k is not None]


def _kty_for(alg):
    return "EC" if alg.startswith("ES") else "RSA"


def select_key(keys, kid, alg):
    if kid is not None:
        cands = [k for k in keys if k.kid == kid]
    else:
        cands = keys if len(keys) == 1 else []
    if not cands:
        raise JWTError("unknown_kid")
    key = cands[0]
    if key.kty != _kty_for(alg) or (key.alg and key.alg != alg):
        raise JWTError("key_mismatch")
    if key.kty == "RSA" and key.key.key_size < MIN_RSA_BITS:
        raise JWTError("weak_key")
    return key


# ---------------------------------------------------------------- parsing

def decode_unverified(token):
    """(header, claims, signing_input, signature) without checking anything but the shape."""
    if not isinstance(token, str):
        raise JWTError("malformed")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        raise JWTError("malformed")
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError):
        raise JWTError("malformed")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise JWTError("malformed")
    sig = b64url_decode(parts[2]) if parts[2] else b""
    return header, claims, (parts[0] + "." + parts[1]).encode("ascii"), sig


def _verify_sig(alg, key, data, sig):
    try:
        if alg == "RS256":
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256":
            key.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        elif alg == "ES256":
            if len(sig) != 64:
                raise JWTError("bad_signature")
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            key.verify(der, data, ec.ECDSA(hashes.SHA256()))
        else:
            raise JWTError("alg_not_allowed")
    except InvalidSignature:
        raise JWTError("bad_signature")


def _typ_ok(actual, expected):
    if actual is None:
        return False
    a = str(actual).lower()
    if a.startswith("application/"):
        a = a[len("application/"):]
    return a == expected.lower()


def _num(claims, name):
    v = claims.get(name)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise JWTError("malformed", name)
    return v


# ---------------------------------------------------------------- verify

def verify(token, jwks, issuer, audience, now=None, leeway=60, required_claims=DEFAULT_REQUIRED,
           expected_typ=None, algorithms=ALLOWED_ALGS, return_header=False):
    """Verify signature and registered claims. Returns claims (or (header, claims) with return_header)."""
    if not issuer or not audience:
        raise JWTError("config", "issuer and audience are required")
    header, claims, data, sig = decode_unverified(token)
    alg = header.get("alg")
    allowed = [a for a in algorithms if a in ALLOWED_ALGS]
    if not isinstance(alg, str) or alg not in allowed:
        raise JWTError("alg_not_allowed", str(alg)[:20])
    if header.get("crit"):
        raise JWTError("crit_unsupported")
    if expected_typ is not None and not _typ_ok(header.get("typ"), expected_typ):
        raise JWTError("typ_mismatch")
    keys = jwks if isinstance(jwks, list) and all(isinstance(k, Key) for k in jwks) and jwks else parse_jwks(jwks)
    key = select_key(keys, header.get("kid"), alg)
    _verify_sig(alg, key.key, data, sig)

    for name in required_claims:
        if name not in claims:
            raise JWTError("missing_claim", name)
    if claims.get("iss") != issuer:
        raise JWTError("wrong_iss")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    wanted = audience if isinstance(audience, (list, tuple, set)) else [audience]
    if not any(a in auds for a in wanted if a):
        raise JWTError("wrong_aud")
    now = time.time() if now is None else now
    if "exp" in claims and now > _num(claims, "exp") + leeway:
        raise JWTError("expired")
    if "nbf" in claims and now + leeway < _num(claims, "nbf"):
        raise JWTError("not_yet_valid")
    if "iat" in claims and _num(claims, "iat") > now + leeway:
        raise JWTError("iat_future")
    return (header, claims) if return_header else claims


def idjag_validate(claims, header=None, audience=None, client_id=None, resource=None, max_lifetime=None):
    """ID-JAG claim semantics after ``verify``. Returns a normalised grant dict or raises JWTError.

    ``audience``: our authorization server issuer (aud must contain it). ``client_id``: the OAuth client
    authenticated at the token endpoint (must equal the claim). ``resource``: the protected resource we
    serve (when the assertion names one, it must match). ``max_lifetime``: optional cap on exp - iat (s).
    """
    if header is not None and not _typ_ok(header.get("typ"), IDJAG_TYP):
        raise JWTError("typ_mismatch")
    for name in IDJAG_REQUIRED:
        if claims.get(name) in (None, "", []):
            raise JWTError("missing_claim", name)
    for name in ("iss", "sub", "client_id", "jti"):
        if not isinstance(claims[name], str):
            raise JWTError("malformed", name)
    exp, iat = _num(claims, "exp"), _num(claims, "iat")
    aud = claims["aud"]
    auds = aud if isinstance(aud, list) else [aud]
    if audience is not None and audience not in auds:
        raise JWTError("wrong_aud")
    if client_id is not None and claims["client_id"] != client_id:
        raise JWTError("client_mismatch")
    res = claims.get("resource")
    res_list = res if isinstance(res, list) else ([res] if res else [])
    if resource is not None and res_list and resource not in res_list:
        raise JWTError("resource_mismatch")
    if max_lifetime is not None and exp - iat > max_lifetime:
        raise JWTError("lifetime_too_long")
    scope = claims.get("scope") or ""
    return {
        "iss": claims["iss"], "sub": claims["sub"], "client_id": claims["client_id"], "jti": claims["jti"],
        "exp": exp, "iat": iat, "aud": auds, "resource": res_list,
        "scopes": scope.split() if isinstance(scope, str) else list(scope),
        "email": claims.get("email"), "tenant": claims.get("tenant"),
    }


def verify_idjag(token, jwks, idp_issuer, our_issuer, client_id=None, resource=None, now=None, leeway=60,
                 max_lifetime=None):
    """Full ID-JAG check: signature by the IdP's JWKS, iss = IdP, aud = us, typ, claims, client binding."""
    header, claims = verify(token, jwks, idp_issuer, our_issuer, now=now, leeway=leeway,
                            required_claims=IDJAG_REQUIRED, expected_typ=IDJAG_TYP, return_header=True)
    return idjag_validate(claims, header=header, audience=our_issuer, client_id=client_id, resource=resource,
                          max_lifetime=max_lifetime)


# ---------------------------------------------------------------- signing (tests / IdP simulator only)

def _sign(alg, claims, private_key, kid=None, typ="JWT", header_extra=None):
    header = {"alg": alg, "typ": typ}
    if kid is not None:
        header["kid"] = kid
    header.update(header_extra or {})
    seg = (b64url_encode(json.dumps(header, separators=(",", ":")).encode()) + "." +
           b64url_encode(json.dumps(claims, separators=(",", ":")).encode()))
    data = seg.encode("ascii")
    if alg == "RS256":
        sig = private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "PS256":
        sig = private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    elif alg == "ES256":
        r, s = decode_dss_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        raise ValueError("unsupported alg")
    return seg + "." + b64url_encode(sig)


def sign_rs256(claims, private_key, kid=None, typ="JWT", header_extra=None):
    return _sign("RS256", claims, private_key, kid, typ, header_extra)


def sign_ps256(claims, private_key, kid=None, typ="JWT", header_extra=None):
    return _sign("PS256", claims, private_key, kid, typ, header_extra)


def sign_es256(claims, private_key, kid=None, typ="JWT", header_extra=None):
    return _sign("ES256", claims, private_key, kid, typ, header_extra)


def public_jwk(public_key, kid=None, alg=None):
    """Public key -> JWK dict (RSA or EC P-256)."""
    if isinstance(public_key, rsa.RSAPublicKey):
        nums = public_key.public_numbers()
        n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
        e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
        jwk = {"kty": "RSA", "n": b64url_encode(n), "e": b64url_encode(e), "use": "sig"}
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        nums = public_key.public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": b64url_encode(nums.x.to_bytes(32, "big")),
               "y": b64url_encode(nums.y.to_bytes(32, "big")), "use": "sig"}
    else:
        raise ValueError("unsupported key type")
    if kid is not None:
        jwk["kid"] = kid
    if alg is not None:
        jwk["alg"] = alg
    return jwk
