"""MCP Apps (``io.modelcontextprotocol/ui``) payloads for Odoo views in chat (wedge 3).

Pure Python, stdlib only, no Odoo import.

How a view reaches the chat (ext-apps spec 2026-01-26, SEP-1865):

1. the tool *definition* carries ``_meta.ui.resourceUri`` = a static shell ``ui://mn_mcp/<kind>``
   (``tool_meta``); the host may preload it;
2. the host reads the shell with ``resources/read`` (``shell(kind)`` + ``ui_resource``);
3. after the call the host pushes the ``CallToolResult`` to the view with ``ui/notifications/tool-result``.
   Our result carries a server-rendered, fully escaped HTML *fragment* under ``_meta["mn_mcp/view"]``
   (``view_meta``); the shell drops it into its container. Scripts inside a fragment never run (innerHTML), so
   the escaping done here is the whole defence, and the bridge's delegated click handlers keep working.

The full-document functions (``list_view`` ...) are kept for previews and tests; ``body_only=True`` returns the
fragment. Every value is HTML-escaped; no inline event handler attributes; no external fetch.

Verified on 2026-12-06 against modelcontextprotocol.io/extensions/apps/overview and the ext-apps repo
(specification/2026-01-26/apps.mdx, src/spec.types.ts, src/constants.ts): extension id, MIME type, the client
capability path ``capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes``, ``_meta.ui.resourceUri`` (the
flat ``ui/resourceUri`` is deprecated, kept for older hosts), resource ``_meta.ui.csp.connectDomains /
resourceDomains`` and ``prefersBorder``, ``ui/initialize`` params ``appInfo / appCapabilities / protocolVersion``
(``2026-01-26``), ``ui/notifications/initialized``, ``tools/call``, ``ui/open-link`` (``{url}``),
``ui/notifications/tool-result`` (params = CallToolResult), ``ui/notifications/size-changed`` (``{width, height}``).
``mn_mcp/view`` is our own namespaced ``_meta`` key, not a spec key.
"""
import hashlib
import html
import json
import math

# ---- spec key names (isolated on purpose) ---------------------------------
EXTENSION_ID = "io.modelcontextprotocol/ui"
MIME_TYPE = "text/html;profile=mcp-app"
URI_SCHEME = "ui://"
SERVER_SLUG = "mn_mcp"
META_KEY = "_meta"
META_UI = "ui"
META_RESOURCE_URI = "resourceUri"
META_LEGACY_RESOURCE_URI = "ui/resourceUri"  # deprecated flat key, older hosts read it
META_CSP = "csp"
CSP_CONNECT = "connectDomains"
CSP_RESOURCE = "resourceDomains"
META_PREFERS_BORDER = "prefersBorder"
CAP_MIME_TYPES = "mimeTypes"
APPS_PROTOCOL_VERSION = "2026-01-26"
RPC_INITIALIZE = "ui/initialize"
RPC_INITIALIZED = "ui/notifications/initialized"
RPC_TOOLS_CALL = "tools/call"
RPC_OPEN_LINK = "ui/open-link"
RPC_TOOL_RESULT = "ui/notifications/tool-result"
RPC_SIZE_CHANGED = "ui/notifications/size-changed"
VIEW_META = "mn_mcp/view"  # ours (namespaced), carries the rendered fragment
APPROVAL_TOOL = "odoo_approval_decide"
KINDS = ("list", "pivot", "graph", "record", "approval")

# ---- "Relay Ember" palette -------------------------------------------------
INK = "#0a0a0a"
PAPER = "#f1ede6"
EMBER = "#ff6a2b"
GREEN = "#3fd08a"
MUTED = "#8a857d"
LINE = "#26241f"

MAX_ROWS = 500

_CSS = (
    ":root{color-scheme:dark}*{box-sizing:border-box}"
    "body{margin:0;background:%(ink)s;color:%(paper)s;font:13px/1.45 system-ui,-apple-system,'Segoe UI',"
    "Tahoma,sans-serif}"
    ".w{padding:12px 14px}h1{font-size:14px;margin:0 0 10px;font-weight:600;letter-spacing:.02em}"
    "h1 i{display:inline-block;width:8px;height:8px;background:%(ember)s;margin-inline-end:8px;font-style:normal}"
    "table{border-collapse:collapse;width:100%%}th,td{padding:5px 8px;border-bottom:1px solid %(line)s;"
    "text-align:start;white-space:nowrap}th{color:%(muted)s;font-weight:500;font-size:11px;"
    "text-transform:uppercase}"
    ".n{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;"
    "text-align:end}"
    "tr:hover td{background:#141311}a{color:%(ember)s;text-decoration:none}"
    ".b{background:transparent;color:%(paper)s;border:1px solid %(line)s;padding:6px 12px;border-radius:4px;"
    "cursor:pointer;font:inherit}.b.ok{border-color:%(green)s;color:%(green)s}"
    ".b.no{border-color:%(ember)s;color:%(ember)s}.b:disabled{opacity:.4}"
    ".k{color:%(muted)s}.del{color:%(ember)s;text-decoration:line-through}.add{color:%(green)s}"
    ".card dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0}"
    ".card dt{color:%(muted)s}.card dd{margin:0}.st{margin-top:10px;color:%(muted)s;min-height:1em}"
    ".act{display:flex;gap:8px;margin-top:12px}svg text{fill:%(muted)s;font:10px ui-monospace,monospace}"
) % {"ink": INK, "paper": PAPER, "ember": EMBER, "green": GREEN, "muted": MUTED, "line": LINE}

# Tiny bridge: initialise, render pushed tool results, open links, call the approval tool. All handlers are
# attached here (data-* attributes), never as inline on* attributes.
_JS = (
    "(function(){var id=0,P={};function rpc(m,p){var i=++id;window.parent.postMessage("
    "{jsonrpc:'2.0',id:i,method:m,params:p||{}},'*');return new Promise(function(r){P[i]=r})}"
    "function note(m,p){window.parent.postMessage({jsonrpc:'2.0',method:m,params:p||{}},'*')}"
    "function size(){note('%(size)s',{width:document.documentElement.scrollWidth,"
    "height:document.documentElement.scrollHeight})}"
    "function render(r){var w=document.querySelector('.w');if(!w||!r)return;var m=(r._meta||{})['%(view)s'];"
    "if(m&&typeof m.html==='string'){w.innerHTML=m.html;document.documentElement.dir=(m.dir==='rtl')?'rtl':'ltr'}"
    "else{var t='';(r.content||[]).forEach(function(c){if(c&&c.type==='text')t+=c.text});"
    "var pre=document.createElement('pre');pre.textContent=t;w.textContent='';w.appendChild(pre)}size()}"
    "window.addEventListener('message',function(e){var d=e.data;if(!d||d.jsonrpc!=='2.0')return;"
    "if(d.id&&P[d.id]){P[d.id](d.error?{error:d.error}:d.result);delete P[d.id];return}"
    "if(d.method==='%(result)s')render(d.params)});"
    "rpc('%(init)s',{appInfo:{name:'mn_mcp_server',version:'20.0'},appCapabilities:{},"
    "protocolVersion:'%(apv)s'}).then(function(){note('%(inited)s',{});size()});"
    "document.addEventListener('click',function(e){var t=e.target.closest('[data-open],[data-decide]');"
    "if(!t)return;e.preventDefault();if(t.dataset.open){rpc('%(open)s',{url:t.dataset.open});return}"
    "var s=document.getElementById('st');document.querySelectorAll('[data-decide]').forEach(function(b)"
    "{b.disabled=true});rpc('%(call)s',{name:'%(tool)s',arguments:{request_id:t.dataset.req,"
    "decision:t.dataset.decide,digest:t.dataset.digest}}).then(function(r){if(s)s.textContent="
    "(r&&!r.error&&!r.isError)?t.dataset.done:t.dataset.fail})})})();"
) % {"init": RPC_INITIALIZE, "inited": RPC_INITIALIZED, "open": RPC_OPEN_LINK, "size": RPC_SIZE_CHANGED,
     "call": RPC_TOOLS_CALL, "tool": APPROVAL_TOOL, "result": RPC_TOOL_RESULT, "view": VIEW_META,
     "apv": APPS_PROTOCOL_VERSION}


def esc(value):
    """HTML-escape any value (quotes included). None -> empty string."""
    if value is None or value is False:
        return ""
    return html.escape(str(value), quote=True)


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def rel_label(v):
    """A relational value as its label: ``(id, name)`` / ``[id, name]`` / ``{"id", "name"}`` -> name."""
    if isinstance(v, dict) and "name" in v and set(v) <= {"id", "name", "display_name"}:
        return v.get("name")
    if isinstance(v, (list, tuple)) and len(v) == 2 and _is_num(v[0]) and isinstance(v[1], str):
        return v[1]
    return v


def fmt_num(v, digits=None):
    if not _is_num(v):
        return esc(v)
    if isinstance(v, float) and not math.isfinite(v):
        return ""
    if digits is None:
        digits = 0 if float(v).is_integer() else 2
    return "{:,.{d}f}".format(v, d=digits)


def _dir(direction):
    return "rtl" if str(direction).lower() == "rtl" else "ltr"


def _safe_url(url):
    """Only http(s) and relative links survive; anything else (javascript:) is dropped."""
    if not url:
        return ""
    u = str(url).strip()
    low = u.lower()
    if low.startswith(("http://", "https://", "/")) and not low.startswith("//"):
        return u
    return ""


def document(body, title="", direction="ltr", lang=None):
    """Wrap ``body`` (already-escaped HTML) in the full page."""
    d = _dir(direction)
    lang = lang or ("ar" if d == "rtl" else "en")
    return (
        '<!DOCTYPE html><html lang="%s" dir="%s"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>%s</title><style>%s</style></head><body><div class=\"w\">%s</div>"
        "<script>%s</script></body></html>"
    ) % (esc(lang), d, esc(title), _CSS, body, _JS)


def _h1(title):
    return "<h1><i></i>%s</h1>" % esc(title) if title else ""


def _col(c):
    if isinstance(c, dict):
        return c.get("name"), c.get("label") or c.get("name")
    return c, c


def list_view(columns, rows, title="", open_url_template=None, direction="ltr", max_rows=MAX_ROWS,
              body_only=False):
    """Table of ``rows`` (dicts). ``columns``: names or ``{name, label}``.
    ``open_url_template`` e.g. ``"/odoo/action-x/{id}"`` adds an "open" link per row."""
    cols = [_col(c) for c in columns]
    head = "".join("<th>%s</th>" % esc(label) for _n, label in cols)
    if open_url_template:
        head += "<th></th>"
    body = []
    rows = list(rows or [])
    for row in rows[:max_rows]:
        cells = []
        for name, _l in cols:
            v = row.get(name)
            v = rel_label(v)  # many2one (id, name) / {id, name}
            cells.append('<td class="n">%s</td>' % fmt_num(v) if _is_num(v) else "<td>%s</td>" % esc(v))
        if open_url_template:
            try:
                url = _safe_url(open_url_template.format(**{k: v for k, v in row.items() if isinstance(k, str)}))
            except (KeyError, IndexError, ValueError):
                url = ""
            cells.append('<td><a href="#" data-open="%s">&#8599;</a></td>' % esc(url) if url else "<td></td>")
        body.append("<tr>%s</tr>" % "".join(cells))
    more = ""
    if len(rows) > max_rows:
        more = '<div class="st">+%d</div>' % (len(rows) - max_rows)
    html_body = "%s<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>%s" % (
        _h1(title), head, "".join(body), more)
    return html_body if body_only else document(html_body, title, direction)


def pivot_view(row_header, col_header, cells, title="", direction="ltr", totals=True, body_only=False):
    """``cells``: dict ``{(row, col): value}`` or list of ``(row, col, value)``.
    ``row_header`` / ``col_header``: ordered lists of keys, or a label string
    (keys then come from the cells in first-seen order)."""
    items = list(cells.items()) if isinstance(cells, dict) else [((r, c), v) for r, c, v in cells]
    grid = {}
    rkeys, ckeys = [], []
    for (r, c), v in items:
        grid[(r, c)] = v
        if r not in rkeys:
            rkeys.append(r)
        if c not in ckeys:
            ckeys.append(c)
    rlabel = clabel = ""
    if isinstance(row_header, (list, tuple)):
        rkeys = list(row_header)
    else:
        rlabel = row_header or ""
    if isinstance(col_header, (list, tuple)):
        ckeys = list(col_header)
    else:
        clabel = col_header or ""
    corner = esc(rlabel) + (" / " + esc(clabel) if clabel else "")
    head = "<th>%s</th>" % corner + "".join("<th class=\"n\">%s</th>" % esc(c) for c in ckeys)
    if totals:
        head += '<th class="n">&#931;</th>'
    out = []
    coltot = [0.0] * len(ckeys)
    for r in rkeys:
        tds, rt = [], 0.0
        for i, c in enumerate(ckeys):
            v = grid.get((r, c))
            if _is_num(v):
                rt += v
                coltot[i] += v
            tds.append('<td class="n">%s</td>' % fmt_num(v))
        if totals:
            tds.append('<td class="n">%s</td>' % fmt_num(rt))
        out.append("<tr><th>%s</th>%s</tr>" % (esc(r), "".join(tds)))
    if totals:
        out.append("<tr><th>&#931;</th>%s<td class=\"n\">%s</td></tr>" % (
            "".join('<td class="n">%s</td>' % fmt_num(t) for t in coltot), fmt_num(sum(coltot))))
    body = "%s<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (_h1(title), head, "".join(out))
    return body if body_only else document(body, title, direction)


def graph_view(series, title="", kind="bar", direction="ltr", width=640, height=260, body_only=False):
    """Inline SVG chart. ``series``: list of ``{name, points: [(label, value), ...]}``
    (or a single such dict). ``kind``: ``bar`` or ``line``. In RTL the x axis runs right to left."""
    if isinstance(series, dict):
        series = [series]
    series = [s for s in (series or []) if s.get("points")]
    colors = [EMBER, GREEN, PAPER, MUTED]
    labels = []
    for s in series:
        for lab, _v in s["points"]:
            if lab not in labels:
                labels.append(lab)
    vals = [v for s in series for _l, v in s["points"] if _is_num(v) and math.isfinite(v)]
    vmax = max([0.0] + vals)
    vmin = min([0.0] + vals)
    span = (vmax - vmin) or 1.0
    pad_l, pad_b, pad_t = 48, 22, 8
    pw, ph = width - pad_l - 8, height - pad_b - pad_t
    rtl = _dir(direction) == "rtl"
    n = max(len(labels), 1)
    slot = pw / n

    def x_of(i):
        x = pad_l + slot * i + slot / 2
        return (width - x + pad_l - 8) if rtl else x

    def y_of(v):
        return pad_t + ph - (v - vmin) / span * ph

    parts = ['<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s"/>' % (pad_l, y_of(0), width - 8, y_of(0), LINE)]
    for t in (vmin, (vmin + vmax) / 2, vmax):
        parts.append('<text x="%d" y="%.1f" text-anchor="end">%s</text>' % (pad_l - 4, y_of(t) + 3, fmt_num(t)))
    step = max(1, int(math.ceil(n / 12.0)))
    for i, lab in enumerate(labels):
        if i % step == 0:
            parts.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>' % (x_of(i), height - 6, esc(lab)))
    ns = max(len(series), 1)
    for si, s in enumerate(series):
        col = colors[si % len(colors)]
        pts = {lab: v for lab, v in s["points"] if _is_num(v) and math.isfinite(v)}
        if kind == "line":
            coords = ["%.1f,%.1f" % (x_of(i), y_of(pts[lab])) for i, lab in enumerate(labels) if lab in pts]
            parts.append('<polyline fill="none" stroke="%s" stroke-width="2" points="%s"/>' % (col, " ".join(coords)))
        else:
            bw = max(1.0, slot * 0.8 / ns)
            for i, lab in enumerate(labels):
                if lab not in pts:
                    continue
                v = pts[lab]
                cx = x_of(i) - slot * 0.4 + bw * (ns - 1 - si if rtl else si)
                y0, y1 = sorted((y_of(0), y_of(v)))
                parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s"><title>%s</title></rect>' % (
                    cx, y0, bw, max(y1 - y0, 0.5), col, esc("%s %s: %s" % (s.get("name", ""), lab, fmt_num(v)))))
    legend = "".join(
        '<span style="color:%s">&#9632;</span> %s &nbsp;' % (colors[i % len(colors)], esc(s.get("name", "")))
        for i, s in enumerate(series))
    svg = '<svg role="img" viewBox="0 0 %d %d" width="100%%" aria-label="%s">%s</svg>' % (
        width, height, esc(title), "".join(parts))
    body = '%s%s<div class="k">%s</div>' % (_h1(title), svg, legend)
    return body if body_only else document(body, title, direction)


def _dl(fields):
    if isinstance(fields, dict):
        fields = list(fields.items())
    rows = []
    for f in fields:
        label, value = (f.get("label") or f.get("name"), f.get("value")) if isinstance(f, dict) else f
        value = rel_label(value)
        cls = ' class="n" style="text-align:start"' if _is_num(value) else ""
        rows.append("<dt>%s</dt><dd%s>%s</dd>" % (esc(label), cls, fmt_num(value)))
    return "<dl>%s</dl>" % "".join(rows)


def record_card(fields, title="", open_url=None, direction="ltr", body_only=False, open_label="Open in Odoo"):
    """``fields``: dict ``{label: value}`` or list of ``(label, value)`` / ``{label, value}``."""
    url = _safe_url(open_url)
    link = '<div class="act"><a class="b" href="#" data-open="%s">%s &#8599;</a></div>' % (
        esc(url), esc(open_label)) if url else ""
    body = '<div class="card">%s%s%s</div>' % (_h1(title), _dl(fields), link)
    return body if body_only else document(body, title, direction)


def approval_card(request, direction="ltr", labels=None, body_only=False):
    """Approval card. ``request``: ``{id, digest, title, model, operation, requester,
    records: [{id, name}], diff: [{field, old, new}], amount, expires}``.
    The buttons call ``odoo_approval_decide`` with ``request_id``, ``decision``
    (approve|deny) and ``digest`` through the Apps bridge."""
    lab = {"approve": "Approve", "deny": "Deny", "done": "Decision recorded.",
           "fail": "Decision refused.", "records": "Records", "changes": "Changes",
           "field": "Field", "old": "Before", "new": "After", "model": "Model", "operation": "Operation",
           "requester": "Requested by", "amount": "Amount", "expires": "Expires", "state": "State",
           "title": "Approval"}
    lab.update(labels or {})
    meta = [(lab["model"], request.get("model")), (lab["operation"], request.get("operation")),
            (lab["requester"], request.get("requester"))]
    if request.get("state"):
        meta.append((lab["state"], request.get("state")))
    if request.get("amount") is not None:
        meta.append((lab["amount"], request.get("amount")))
    if request.get("expires"):
        meta.append((lab["expires"], request.get("expires")))
    recs = "".join("<tr><td class=\"n\">%s</td><td>%s</td></tr>" % (esc(r.get("id")), esc(r.get("name")))
                   for r in request.get("records") or [])
    diff = "".join(
        '<tr><td>%s</td><td class="del">%s</td><td class="add">%s</td></tr>' % (
            esc(d.get("field")), fmt_num(d.get("old")), fmt_num(d.get("new")))
        for d in request.get("diff") or [])
    rid, dig = esc(request.get("id")), esc(request.get("digest"))
    common = 'data-req="%s" data-digest="%s" data-done="%s" data-fail="%s"' % (
        rid, dig, esc(lab["done"]), esc(lab["fail"]))
    body = (
        '<div class="card">%s%s'
        '<h1 style="margin-top:12px">%s</h1><table><tbody>%s</tbody></table>'
        '<h1 style="margin-top:12px">%s</h1><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead>'
        "<tbody>%s</tbody></table>"
        '<div class="act"><button class="b ok" data-decide="approve" %s>%s</button>'
        '<button class="b no" data-decide="deny" %s>%s</button></div><div class="st" id="st"></div></div>'
    ) % (_h1(request.get("title") or lab["title"]), _dl(meta), esc(lab["records"]), recs, esc(lab["changes"]),
         esc(lab["field"]), esc(lab["old"]), esc(lab["new"]), diff, common, esc(lab["approve"]), common,
         esc(lab["deny"]))
    if request.get("decidable") is False:  # decided / expired, or the viewer may not decide: no buttons
        body = body.replace(body[body.index('<div class="act">'):body.index('<div class="st"')], "")
    return body if body_only else document(body, request.get("title") or lab["title"], direction)


# ---- plain text fallback ----------------------------------------------------
def text_fallback(kind, data, title="", max_rows=50):
    """Plain text for clients without MCP Apps. ``kind``: list|pivot|graph|record|approval.
    ``data`` is the same argument the HTML function takes (dict of kwargs for list/pivot)."""
    lines = [title] if title else []
    if kind == "list":
        cols = [_col(c) for c in data["columns"]]
        lines.append(" | ".join(str(l) for _n, l in cols))
        rows = list(data.get("rows") or [])
        for row in rows[:max_rows]:
            vals = []
            for n, _l in cols:
                v = row.get(n)
                v = rel_label(v)
                vals.append(fmt_num(v) if _is_num(v) else ("" if v in (None, False) else str(v)))
            lines.append(" | ".join(vals))
        if len(rows) > max_rows:
            lines.append("... +%d more" % (len(rows) - max_rows))
    elif kind == "pivot":
        cells = data["cells"]
        items = cells.items() if isinstance(cells, dict) else [((r, c), v) for r, c, v in cells]
        for (r, c), v in items:
            lines.append("%s / %s: %s" % (r, c, fmt_num(v) if _is_num(v) else v))
    elif kind == "graph":
        series = [data] if isinstance(data, dict) else data
        for s in series:
            lines.append("%s: %s" % (s.get("name", ""), ", ".join(
                "%s=%s" % (l, fmt_num(v) if _is_num(v) else v) for l, v in s.get("points") or [])))
    elif kind == "record":
        items = data.items() if isinstance(data, dict) else data
        for f in items:
            k, v = (f.get("label") or f.get("name"), f.get("value")) if isinstance(f, dict) else f
            v = rel_label(v)
            lines.append("%s: %s" % (k, fmt_num(v) if _is_num(v) else ("" if v in (None, False) else v)))
    elif kind == "approval":
        lines.append("Approval %s: %s %s by %s" % (data.get("id"), data.get("operation"), data.get("model"),
                                                   data.get("requester")))
        for r in data.get("records") or []:
            lines.append("  record %s %s" % (r.get("id"), r.get("name")))
        for d in data.get("diff") or []:
            lines.append("  %s: %s -> %s" % (d.get("field"), d.get("old"), d.get("new")))
        lines.append("Decide with %s(request_id=%s, decision=approve|deny, digest=%s)" % (
            APPROVAL_TOOL, data.get("id"), data.get("digest")))
    else:
        lines.append(json.dumps(data, default=str, ensure_ascii=False)[:4000])
    return "\n".join(lines)


# ---- MCP envelopes ----------------------------------------------------------
def resource_uri(kind, html_doc, server="odoo"):
    """Content-addressed ``ui://`` URI, stable for identical HTML."""
    digest = hashlib.sha256(html_doc.encode("utf-8")).hexdigest()[:16]
    return "%s%s/%s/%s" % (URI_SCHEME, server, kind, digest)


def ui_meta(uri, legacy=True):
    """``_meta`` value linking a ``ui://`` resource (tool definition or tool result)."""
    meta = {META_UI: {META_RESOURCE_URI: uri}}
    if legacy:
        meta[META_LEGACY_RESOURCE_URI] = uri
    return meta


def ui_resource(uri, html_doc, connect_domains=(), resource_domains=(), prefers_border=True):
    """Content entry for ``resources/read`` of a ``ui://`` resource."""
    return {
        "uri": uri,
        "mimeType": MIME_TYPE,
        "text": html_doc,
        META_KEY: {META_UI: {
            META_CSP: {CSP_CONNECT: list(connect_domains), CSP_RESOURCE: list(resource_domains)},
            META_PREFERS_BORDER: bool(prefers_border),
        }},
    }


def tool_result(html_doc, text, structured=None, kind="view", server="odoo", embed=False):
    """Standalone ``tools/call`` result (previews, MCP-UI style hosts): text fallback first, ``_meta`` linking a
    content-addressed ``ui://`` view, embedded as a resource block only when ``embed`` (off by default: embedded
    HTML would land in the model's context). Returns
    ``(result, resource)`` so the server can also serve the resource on read."""
    uri = resource_uri(kind, html_doc, server)
    res = ui_resource(uri, html_doc)
    content = [{"type": "text", "text": text}]
    if embed:
        content.append({"type": "resource", "resource": res})
    result = {"resultType": "complete", "content": content, "isError": False, META_KEY: ui_meta(uri)}
    if structured is not None:
        result["structuredContent"] = structured
    return result, res


# ---- static shells (the spec flow) -------------------------------------------
def shell_uri(kind):
    """``ui://mn_mcp/<kind>``: the static template a tool definition points at."""
    if kind not in KINDS:
        raise ValueError("unknown view kind %r" % (kind,))
    return "%s%s/%s" % (URI_SCHEME, SERVER_SLUG, kind)


def kind_of(uri):
    """``ui://mn_mcp/<kind>`` -> kind, else None."""
    prefix = "%s%s/" % (URI_SCHEME, SERVER_SLUG)
    if not isinstance(uri, str) or not uri.startswith(prefix):
        return None
    kind = uri[len(prefix):]
    return kind if kind in KINDS else None


def shell(kind, direction="ltr", title=""):
    """The static template: an empty container plus the bridge, which renders the pushed tool result."""
    shell_uri(kind)
    return document('<div class="k">&#8230;</div>', title or kind, direction)


def tool_meta(kind, legacy=True):
    """``_meta`` for a tool definition whose results render in the ``kind`` shell."""
    return ui_meta(shell_uri(kind), legacy=legacy)


def view_meta(body_html, kind, direction="ltr"):
    """``_meta`` entry a tool result carries: the escaped fragment the shell shows (our namespaced key)."""
    shell_uri(kind)
    return {VIEW_META: {"kind": kind, "html": body_html, "dir": _dir(direction)}}


def client_supports(client_capabilities):
    """True when a client's capabilities advertise MCP Apps with our MIME type
    (``capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes``)."""
    if not isinstance(client_capabilities, dict):
        return False
    ext = (client_capabilities.get("extensions") or {})
    if not isinstance(ext, dict):
        return False
    ui = ext.get(EXTENSION_ID)
    if not isinstance(ui, dict):
        return False
    mimes = ui.get(CAP_MIME_TYPES) or []
    return isinstance(mimes, (list, tuple)) and MIME_TYPE in mimes
