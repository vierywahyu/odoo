# -*- coding: utf-8 -*-
"""Lane L3 identity: the two headless grants on the token endpoint, and their advertisement.

``/mn_mcp/oauth/token`` (and the D4 alias) gains:
* ``grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`` with ``assertion`` = an Identity Assertion JWT
  Authorization Grant (MCP Enterprise-Managed Authorization) -> ``mn.mcp.idp._mcp_exchange``;
* ``grant_type=client_credentials`` for a confidential, pre-registered client bound to a service user.
Client authentication: ``client_secret_basic`` or ``client_secret_post``; a client that has a secret must send it.
Every other grant goes to the foundation handler unchanged. Errors are RFC 6749 §5.2 JSON.
"""
import json
import logging
from urllib.parse import unquote_plus

from odoo import http
from odoo.http import request

from ..engines import core_tools as T
from ..models.identity_oauth import GRANT_CLIENT_CREDENTIALS, GRANT_JWT_BEARER, McpOAuthError
from .oauth import McpOauth, _alias_blocked, _json, _not_found, _oauth_error, base_url, issuer

_logger = logging.getLogger(__name__)

HEADLESS = (GRANT_JWT_BEARER, GRANT_CLIENT_CREDENTIALS)


def _client_auth(kw):
    """(client_id, secret, method) from HTTP Basic (RFC 6749 §2.3.1, form-encoded parts) or the form body."""
    auth = request.httprequest.authorization
    if auth and (auth.type or "").lower() == "basic" and auth.username:
        return unquote_plus(auth.username), unquote_plus(auth.password or ""), "basic"
    return kw.get("client_id") or "", kw.get("client_secret") or "", "post"


def _accepted_resources():
    root = base_url()
    return [root + T.MAIN_PATH, root + T.ALIAS_PATH]


class McpOauthIdentity(McpOauth):

    @http.route()
    def authorization_server_metadata(self, **kw):
        response = super().authorization_server_metadata(**kw)
        if response.status_code != 200:
            return response
        doc = json.loads(response.get_data())
        for grant in HEADLESS:
            if grant not in doc["grant_types_supported"]:
                doc["grant_types_supported"].append(grant)
        if "client_secret_basic" not in doc["token_endpoint_auth_methods_supported"]:
            doc["token_endpoint_auth_methods_supported"].append("client_secret_basic")
        return _json(doc)

    @http.route()
    def token(self, **kw):
        grant_type = kw.get("grant_type")
        if grant_type not in HEADLESS:
            return super().token(**kw)
        if _alias_blocked():
            return _not_found()
        try:
            return _json(self._mcp_headless(grant_type, kw))
        except McpOAuthError as exc:
            _logger.info("MCP OAuth %s refused: %s %s", grant_type, exc.code, exc.description)
            return _oauth_error(exc.code, exc.description or None, status=exc.status)

    def _mcp_headless(self, grant_type, kw):
        client_id, secret, _method = _client_auth(kw)
        # never resolve() here: a URL client_id would trigger a metadata fetch from an unauthenticated request
        client = request.env["mn.mcp.oauth.client"].sudo().search([("client_id", "=", client_id)], limit=1) \
            if client_id else request.env["mn.mcp.oauth.client"]
        if not client or not client.active:
            raise McpOAuthError("invalid_client", "", status=401)
        if grant_type == GRANT_CLIENT_CREDENTIALS or client.has_secret:
            if not client._mcp_check_secret(secret):
                raise McpOAuthError("invalid_client", "", status=401)
        accepted = _accepted_resources()
        if grant_type == GRANT_CLIENT_CREDENTIALS:
            resource = kw.get("resource") or ""
            if resource:
                match = [r for r in accepted if r.rstrip("/").lower() == resource.rstrip("/").lower()]
                if not match:
                    raise McpOAuthError("invalid_target", "resource is not this server")
                resource = match[0]
            return client._mcp_client_credentials(kw.get("scope") or "", resource or accepted[0])
        assertion = kw.get("assertion") or ""
        if not assertion:
            raise McpOAuthError("invalid_request", "assertion is required")
        return request.env["mn.mcp.idp"].sudo()._mcp_exchange(assertion, client, issuer(), accepted,
                                                                kw.get("scope") or "")
