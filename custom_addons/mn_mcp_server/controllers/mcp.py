# -*- coding: utf-8 -*-
"""MCP transport.

Authenticate, negotiate a protocol revision, frame a response. Everything the
protocol actually *does* lives in ``mn.mcp.engine`` — see the note at the top
of that file for why.
"""
import json
import logging
import re
import secrets
import time

from odoo import http, fields
from odoo.http import request

from . import confirm as C
from . import protocol as P
from ..engines import core_tools as T
from ..engines import tokens as TK
from ..models.mcp_engine import McpForbidden

_logger = logging.getLogger(__name__)

JSONRPC = "2.0"
# Kept for the module version string reported to clients.
SERVER_VERSION = "20.0.5.0.0"
_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")


def _err(code, message, rpc_id=None, data=None):
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": JSONRPC, "id": rpc_id, "error": error}


def _ok(result, rpc_id=None):
    return {"jsonrpc": JSONRPC, "id": rpc_id, "result": result}


class McpController(http.Controller):

    @http.route([T.MAIN_PATH, T.ALIAS_PATH], type="http", auth="public", methods=["POST", "OPTIONS"],
                csrf=False, cors="*", save_session=False)
    def mcp(self, **kw):
        """``/mn_mcp`` always; ``/mcp`` only while Enterprise's native MCP is absent (plan D4)."""
        if request.httprequest.path.rstrip("/") == T.ALIAS_PATH \
                and not request.env["ir.http"].sudo()._mcp_alias_allowed():
            return request.make_response("", status=404)
        # per-request state lives in the WSGI environ: a controller instance is shared by every thread
        meta = request.httprequest.environ["mn_mcp.meta"] = {
            "trace_id": self._trace_id(), "client_name": self._client_name()}
        response = self._mcp_handle(**kw)
        response.headers["Mcp-Trace-Id"] = meta["trace_id"]
        return response

    def _meta(self):
        return request.httprequest.environ.setdefault("mn_mcp.meta", {})

    def _trace_id(self):
        match = _TRACEPARENT.match((request.httprequest.headers.get("traceparent") or "").strip().lower())
        return match.group(1) if match else secrets.token_hex(16)

    def _client_name(self, body=None):
        params = (body or {}).get("params") or {}
        info = params.get("clientInfo") or (params.get("_meta") or {}).get(P.META_CLIENT_INFO) or {}
        name = info.get("name") if isinstance(info, dict) else None
        return (name or request.httprequest.headers.get("User-Agent") or "")[:120]

    def _mcp_handle(self, **kw):  # noqa: C901 — one request, one linear path
        if request.httprequest.method == "OPTIONS":
            return request.make_response("", headers=[
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Methods", "POST, OPTIONS"),
                ("Access-Control-Allow-Headers",
                 "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name, traceparent"),
            ])

        env = request.env(su=True)
        enabled = env["ir.config_parameter"].get_bool("mn_mcp.enabled", True)
        if not enabled:
            return self._respond(_err(P.ERR_DISABLED, "MCP endpoint disabled"), status=503)

        # Read the raw JSON body. Some clients POST JSON without the
        # 'application/json' content-type; Werkzeug then parses the body into
        # form keys and request.httprequest.data is empty — recover it from kw
        # (ignoring the optional ?key= auth param).
        raw = request.httprequest.data
        if not raw and kw:
            raw = (next((k for k in kw if k != "key"), "") or "").encode()
        try:
            body = json.loads(raw or b"{}")
        except Exception:  # noqa: BLE001
            return self._respond(_err(P.ERR_PARSE, "Parse error"))

        if not isinstance(body, dict):
            return self._respond(_err(P.ERR_INVALID_REQUEST, "Invalid request"))
        rpc_id = body.get("id")
        method = body.get("method")
        self._meta()["client_name"] = self._client_name(body)
        params = body.get("params") or {}
        ip = request.httprequest.remote_addr

        # The revision is settled per request: from 2026-07-28 there is no
        # handshake to settle it once, so it travels in _meta or the header.
        revision, unsupported = P.negotiate(body, request.httprequest.headers)
        if unsupported and method == "initialize":
            # Pre-2026 handshake: a server that does not speak the requested version answers with one it does
            # (the newest revision that still has initialize); the client decides whether to go on.
            revision, unsupported = P.LATEST_HANDSHAKE_REVISION, False
        if unsupported:
            return self._respond(_err(
                P.err_code(P.ERR_UNSUPPORTED_VERSION, P.LATEST_REVISION),
                "Unsupported protocol version",
                rpc_id, data={"supported": list(P.SUPPORTED_REVISIONS)}), status=400)

        # 2026-07-28 requires Mcp-Method / Mcp-Name on every POST so proxies
        # can route without parsing the body. We validate rather than demand:
        # rejecting a request whose headers are merely absent would break
        # clients that otherwise follow the spec, but a header that CONTRADICTS
        # the body is a routing bug worth surfacing.
        header_method = request.httprequest.headers.get("Mcp-Method")
        if header_method and method and header_method != method:
            return self._respond(_err(
                P.err_code(P.ERR_HEADER_MISMATCH, revision),
                "Mcp-Method header '%s' does not match body method '%s'"
                % (header_method, method), rpc_id), status=400)

        # JSON-RPC notifications carry no "id" and MUST NOT receive a response.
        # MCP clients send 'notifications/initialized' right after initialize and
        # before tools/list; replying with an error aborts the handshake.
        if "id" not in body or (method or "").startswith("notifications/"):
            return request.make_response("", status=202, headers=[
                ("Access-Control-Allow-Origin", "*"),
            ])

        # Auth token: prefer the Authorization header (mcp-remote, SDK clients),
        # but also accept it in the URL (?key=…) so MCP clients that only take a
        # URL — like Claude's native "custom connector" — can authenticate too.
        token = (request.httprequest.headers.get("Authorization") or "").replace("Bearer ", "").strip()
        from_url = False
        if not token:
            # Only a *static API key* may travel in the URL, and only because
            # Claude's custom-connector dialog has no header field. OAuth
            # access tokens must never be accepted here — the spec forbids
            # tokens in the query string, and a URL leaks into history, proxy
            # logs and screenshots.
            token = (request.httprequest.args.get("key") or "").strip()
            from_url = bool(token)

        api_key = env["mn.mcp.api_key"].authenticate(token)
        if not api_key and token and not from_url:
            # Not a static key — try it as an OAuth access token, bound to
            # this server as its audience (RFC 8707).
            api_key = env["mn.mcp.oauth.token"].authenticate(
                token, audience=self._accepted_resources())

        # server/discover is unauthenticated: a client must be able to learn
        # which revisions we speak before it has credentials, and the answer
        # leaks nothing about the database.
        if method == "server/discover":
            found = P.discover(SERVER_VERSION)
            # lanes add extension capabilities (L5: io.modelcontextprotocol/tasks while the beta is on)
            found["capabilities"] = env["mn.mcp.engine"]._mcp_capabilities(found["capabilities"])
            return self._respond(_ok(found, rpc_id))

        # initialize is open. Removed in 2026-07-28, kept here because the
        # installed base of older clients still opens with it.
        if method == "initialize":
            # echo the client's requested protocol version when supplied, so
            # newer clients (2025-xx-xx) negotiate cleanly; fall back otherwise.
            return self._respond(_ok({
                "protocolVersion": revision,
                "serverInfo": P.server_info(SERVER_VERSION),
                "capabilities": env["mn.mcp.engine"]._mcp_capabilities(P.capabilities(revision)),
            }, rpc_id))

        if not api_key:
            env["mn.mcp.webhook"].fire({"event": "auth_fail", "status": "auth_fail",
                                        "ip": ip, "method": method})
            return self._respond(
                _err(P.ERR_AUTH, "Authentication failed", rpc_id),
                status=401, extra_headers=[("WWW-Authenticate", self._challenge())])

        # IP allowlist
        if not api_key.is_ip_allowed(ip):
            self._audit(env, api_key, method, "forbidden", params, ip, error="IP %s not in allowlist" % ip)
            return self._respond(_err(P.ERR_IP, "IP %s not allowed" % ip, rpc_id), status=403)

        # Rate limit
        if not api_key.check_rate_limit():
            self._audit(env, api_key, method, "over_quota", params, ip,
                        error="Rate limit (%s/min) exceeded" % api_key.rate_per_minute)
            env["mn.mcp.webhook"].fire({"event": "rate_limit", "status": "over_quota",
                                        "key": api_key.name, "ip": ip})
            return self._respond(
                _err(P.ERR_RATE_LIMIT, "Rate limit exceeded — try again in 60s", rpc_id),
                status=429, extra_headers=[("Retry-After", "60")])

        start = time.time()
        # tool descriptions, errors and views speak the language of the key's user, whatever the request carries
        lang_ctx = dict(request.env.context, lang=api_key.user_id.sudo().lang or "en_US")
        engine = env["mn.mcp.engine"].with_context(lang=lang_ctx["lang"])
        try:
            user_env = request.env(user=api_key.user_id.id, su=False, context=lang_ctx)

            if method == "tools/list":
                result = engine.tools_list(params, key=api_key)
            elif method == "tools/call":
                result = engine.tools_call(api_key, user_env, params)
            elif method == "resources/list":
                result = engine.resources_list(api_key, params)
            elif method == "resources/templates/list":
                result = engine.resource_templates(params)
            elif method == "resources/read":
                result = engine.resources_read(api_key, user_env, params)
            elif method == "prompts/list":
                result = engine.prompts_list(params)
            elif method == "prompts/get":
                result = engine.prompts_get(params)
            elif method == "ping" and not P.is_at_least(revision, P.STATELESS_FROM):
                # Removed in 2026-07-28; still answered for older clients.
                result = {}
            elif method == "logging/setLevel" and not P.is_at_least(revision, P.STATELESS_FROM):
                result = {}
            else:
                # extension methods: L4 skills/list, skills/get; L5 tasks/get, tasks/update, tasks/cancel.
                # None = not handled
                result = engine._mcp_extra_method(api_key, user_env, method, params)
                if result is None:
                    result = engine._mcp_method(api_key, user_env, method, params)
                if result is None:
                    return self._respond(_err(P.ERR_METHOD_NOT_FOUND,
                                              "Method '%s' not found" % method, rpc_id))

            latency = int((time.time() - start) * 1000)
            api_key.sudo().write({
                "last_used": fields.Datetime.now(),
                "last_ip": ip,
                "total_calls": api_key.total_calls + 1,
            })
            result = P.decorate_result(result, revision, method, SERVER_VERSION)
            payload = json.dumps(_ok(result, rpc_id))
            # the audit row is written after serialisation, so bytes_out and est_tokens are the real figures
            self._audit(env, api_key, method, "ok", params, ip, latency=latency, payload=payload,
                        tool_name=params.get("name"),
                        model_target=(params.get("arguments") or {}).get("model"))
            return self._respond_raw(payload)
        except McpForbidden as e:
            self._audit(env, api_key, method, "forbidden", params, ip, error=str(e),
                        tool_name=params.get("name"),
                        model_target=(params.get("arguments") or {}).get("model"))
            env["mn.mcp.webhook"].fire({"event": "forbidden", "status": "forbidden",
                                        "key": api_key.name, "ip": ip, "msg": str(e)})
            return self._respond(_err(getattr(e, "code", P.ERR_FORBIDDEN), str(e), rpc_id))
        except Exception as e:  # noqa: BLE001
            _logger.exception("MCP error")
            # the failed call may have left the cursor unusable: roll back its writes, keep the audit row
            request.env.cr.rollback()
            self._audit(env, api_key, method, "error", params, ip, error=str(e)[:255],
                        tool_name=params.get("name") if isinstance(params, dict) else None)
            return self._respond(_err(P.ERR_INTERNAL, "Internal error: %s" % e, rpc_id))

    # ───────────── helpers ───────────────────────────────────────────
    def _audit(self, env, api_key, method, status, params, ip, latency=0, payload=None, error=None,
               tool_name=None, model_target=None):
        """One chained audit row (``mn.mcp.audit.log``) with the 20.0 usage figures."""
        meta = self._meta()
        if status == "ok" and meta.get("status"):
            # a hook decided the call without raising (held for approval / confirmation, budget, shield block)
            status, error = meta["status"], error or meta.get("note")
        env["mn.mcp.audit"].log(
            api_key_id=api_key.id, method=method or "?", status=status, latency_ms=latency,
            args=params, ip=ip, error_msg=error, tool_name=tool_name, model_target=model_target,
            trace_id=meta.get("trace_id"), client_name=meta.get("client_name"),
            bytes_out=TK.size_bytes(payload) if payload else 0,
            est_tokens=TK.estimate(payload) if payload else 0,
        )

    def _called_path(self):
        """The MCP path this request came in on (/mn_mcp or the /mcp alias)."""
        path = request.httprequest.path.rstrip("/")
        return T.ALIAS_PATH if path == T.ALIAS_PATH else T.MAIN_PATH

    def _canonical_resource(self):
        """The RFC 8707 identifier of the endpoint the client called."""
        from .oauth import base_url
        return "%s%s" % (base_url(), self._called_path())

    def _accepted_resources(self):
        """Both paths name this one server: a token bound to <host>/mcp (issued by 19.0) keeps working."""
        from .oauth import base_url
        root = base_url()
        return ["%s%s" % (root, T.MAIN_PATH), "%s%s" % (root, T.ALIAS_PATH)]

    def _challenge(self):
        """RFC 6750 challenge naming our metadata document (RFC 9728 path-suffixed for the path called).

        This is the whole point of the discovery chain: a client that gets a
        401 learns from this header where to find the authorization server,
        with no configuration from the user.
        """
        from .oauth import base_url
        from ..models.mcp_oauth import SCOPES_SUPPORTED
        meta = "%s/.well-known/oauth-protected-resource%s" % (base_url(), self._called_path())
        return ('Bearer resource_metadata="%s", scope="%s"'
                % (meta, " ".join(SCOPES_SUPPORTED[:1])))

    def _wants_sse(self):
        """Streamable HTTP: the client offers SSE, so we may frame in SSE.

        This is a framing choice, not a different protocol — the body is the
        same single JSON-RPC response. Clients built on the official SDK's
        StreamableHTTPClientTransport send this Accept header and handle either
        answer; sending SSE when they asked for it avoids the transport falling
        back to a second, plainer request.
        """
        accept = (request.httprequest.headers.get("Accept") or "")
        return "text/event-stream" in accept

    def _respond(self, body, status=200, extra_headers=None):
        return self._respond_raw(json.dumps(body), status=status, extra_headers=extra_headers)

    def _respond_raw(self, payload, status=200, extra_headers=None):
        if self._wants_sse() and status == 200:
            # One event, then the stream ends. A long-lived stream would need
            # a session to correlate with, and 2026-07-28 deliberately has no
            # sessions — so there is nothing here worth keeping open.
            headers = [("Content-Type", "text/event-stream"),
                       ("Cache-Control", "no-cache, no-transform"),
                       ("X-Accel-Buffering", "no"),
                       ("Access-Control-Allow-Origin", "*")]
            if extra_headers:
                headers.extend(extra_headers)
            return request.make_response(
                "event: message\ndata: %s\n\n" % payload, status=status, headers=headers)

        headers = [("Content-Type", "application/json"),
                   ("Access-Control-Allow-Origin", "*")]
        if extra_headers:
            headers.extend(extra_headers)
        return request.make_response(payload, status=status, headers=headers)
