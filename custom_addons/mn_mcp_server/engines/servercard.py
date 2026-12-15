"""MCP Server Card + AI Catalog documents (SEP-2127, Final; schema ``/v1/``) and per-client connect configs.

Pure Python, stdlib only, no Odoo import.

Verified 2026-12-06 against modelcontextprotocol.io/seps/2127-mcp-server-cards and the extension repo
(modelcontextprotocol/ext-server-card ``schema.ts`` + ``docs/discovery.md``): ``$schema`` URL, reverse-DNS ``name``
with exactly one ``/``, ``description`` 1..100 characters, ``remotes[].type = "streamable-http"`` with an absolute
URL, ``supportedProtocolVersions``, ``headers[]`` as KeyValueInput (``name``, ``description``, ``isRequired``,
``isSecret``), media type ``application/mcp-server-card+json``, recommended location
``<streamable-http-url>/server-card``, AI Catalog at ``/.well-known/ai-catalog.json`` (``specVersion``,
``entries[{identifier, type, url}]``, media type ``application/ai-catalog+json``). Cards never carry credentials
or primitives.
"""
import json
import re
from urllib.parse import urlsplit

SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"
CARD_MEDIA_TYPE = "application/mcp-server-card+json"
CATALOG_MEDIA_TYPE = "application/ai-catalog+json"
CATALOG_SPEC_VERSION = "1.0"
NAME_RE = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
SERVER_SLUG = "mn_mcp"


def reverse_dns(base_url):
    """``https://erp.example.com:8069`` -> ``com.example.erp``; ``localhost`` stays ``localhost``."""
    host = (urlsplit(base_url or "").hostname or "localhost").lower()
    if re.match(r"^[\d.]+$", host) or ":" in host:
        return re.sub(r"[^a-z0-9.-]", "-", host)
    return ".".join(reversed([p for p in host.split(".") if p])) or "localhost"


def card_name(base_url, slug=SERVER_SLUG):
    return "%s/%s" % (reverse_dns(base_url), slug)


def _clip(text, n):
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[:n - 1].rstrip() + "…"


def server_card(base_url, endpoint_path, version, protocol_versions, title, description, website=None):
    """The Server Card of one endpoint. ``base_url`` = the public origin, ``endpoint_path`` = ``/mn_mcp``."""
    base = (base_url or "").rstrip("/")
    card = {
        "$schema": SCHEMA_URL,
        "name": card_name(base),
        "version": version,
        "description": _clip(description, 100),
        "title": _clip(title, 100),
        "remotes": [{
            "type": "streamable-http",
            "url": base + endpoint_path,
            "supportedProtocolVersions": list(protocol_versions),
            "headers": [{
                "name": "Authorization",
                "description": "Bearer <API key or OAuth access token>. OAuth clients discover the authorization "
                               "server from the 401 challenge.",
                "isRequired": False,
                "isSecret": True,
            }],
        }],
    }
    if website:
        card["websiteUrl"] = website
    return card


def ai_catalog(base_url, card_url, slug=SERVER_SLUG):
    """A one-entry AI Catalog pointing at the card."""
    host = (urlsplit(base_url or "").hostname or "localhost").lower()
    return {"specVersion": CATALOG_SPEC_VERSION, "entries": [{
        "identifier": "urn:air:%s:mcp:%s" % (host, slug),
        "type": CARD_MEDIA_TYPE,
        "url": card_url,
    }]}


def validate_card(card):
    """List of problems (empty = valid) against the ``/v1/`` rules this module relies on."""
    problems = []
    if card.get("$schema") != SCHEMA_URL:
        problems.append("$schema")
    if not NAME_RE.match(card.get("name") or "") or not 3 <= len(card.get("name") or "") <= 200:
        problems.append("name")
    if not card.get("version") or len(card["version"]) > 255 or re.search(r"[\^~<>*]|\.x$", card["version"]):
        problems.append("version")
    if not 1 <= len(card.get("description") or "") <= 100:
        problems.append("description")
    for remote in card.get("remotes") or []:
        if remote.get("type") not in ("streamable-http", "sse"):
            problems.append("remotes.type")
        if not re.match(r"^(https?://[^\s]+|\{[a-zA-Z_][a-zA-Z0-9_]*\}[^\s]*)$", remote.get("url") or ""):
            problems.append("remotes.url")
        # a public card never carries a credential: no pre-set header value, no key in the URL
        if any("value" in h for h in remote.get("headers") or []) or "key=" in (remote.get("url") or ""):
            problems.append("secret")
    return problems


# ---- connect wizard: per-client configuration ------------------------------------------------------------------
CLIENTS = ("claude_desktop", "claude_web", "chatgpt", "copilot", "vscode", "gemini_cli", "cursor", "generic")
PLACEHOLDER = "PASTE-YOUR-KEY-HERE"


def client_config(client, url, token=None, oauth=False):
    """(config text, language) for one client. ``url`` = the MCP endpoint; ``token`` = the raw key (or None for the
    placeholder); ``oauth`` = sign in in the browser, no secret in the config."""
    tok = token or PLACEHOLDER
    auth = {} if oauth else {"Authorization": "Bearer %s" % tok}
    key_url = url if oauth else "%s?key=%s" % (url, tok)
    if client == "claude_desktop":
        args = ["-y", "mcp-remote", url]
        if not oauth:
            args += ["--header", "Authorization: Bearer %s" % tok]
        return json.dumps({"mcpServers": {"odoo": {"command": "npx", "args": args}}}, indent=2), "json"
    if client in ("claude_web", "chatgpt", "copilot"):
        return key_url, "url"
    if client == "vscode":
        server = {"type": "http", "url": url}
        if auth:
            server["headers"] = auth
        return json.dumps({"servers": {"odoo": server}}, indent=2), "json"
    if client == "gemini_cli":
        server = {"httpUrl": url}
        if auth:
            server["headers"] = auth
        return json.dumps({"mcpServers": {"odoo": server}}, indent=2), "json"
    if client == "cursor":
        server = {"url": url}
        if auth:
            server["headers"] = auth
        return json.dumps({"mcpServers": {"odoo": server}}, indent=2), "json"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}})
    header = "" if oauth else " -H 'Authorization: Bearer %s'" % tok
    return ("curl -s %s -H 'Content-Type: application/json'%s -d '%s'" % (url, header, body)), "shell"
