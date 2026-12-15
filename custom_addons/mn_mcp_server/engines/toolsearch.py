"""BM25-lite tool search for the ``odoo_find_tools`` meta-tool (wedge 8).

Pure Python, stdlib only, no Odoo import.

A tool is a dict ``{name, description, title, tags, model}``; every key but
``name`` is optional. ``tags`` may be a list or a comma/space separated string.
"""
import math
import re
import unicodedata

# Field weights: a hit in the name counts more than one in the description.
FIELD_WEIGHTS = {"name": 3.0, "title": 2.0, "model": 2.0, "tags": 1.5, "description": 1.0}
K1 = 1.2
B = 0.75

# Default synonyms: query token -> extra tokens (raw text, tokenised on use).
DEFAULT_SYNONYMS = {
    "invoice": "account.move bill",
    "invoices": "account.move bill",
    "bill": "account.move invoice",
    "customer": "partner res.partner contact",
    "client": "partner res.partner customer",
    "vendor": "partner res.partner supplier",
    "supplier": "partner res.partner vendor",
    "contact": "partner res.partner",
    "product": "product.product product.template item",
    "item": "product",
    "order": "sale.order purchase.order",
    "quote": "sale.order quotation",
    "quotation": "sale.order quote",
    "employee": "hr.employee staff",
    "staff": "hr.employee employee",
    "stock": "stock.quant inventory",
    "inventory": "stock.quant stock",
    "payment": "account.payment",
    "journal": "account.journal",
    "lead": "crm.lead opportunity",
    "opportunity": "crm.lead lead",
    "task": "project.task",
    "delete": "unlink remove",
    "remove": "unlink delete",
    "update": "write edit",
    "edit": "write update",
    "add": "create new",
    "new": "create",
    "find": "search read",
    "list": "search read",
    "count": "search_count",
    "overdue": "due late unpaid",
    "late": "overdue due",
    "unpaid": "overdue due residual",
    "reorder": "replenish stock minimum",
    "replenish": "reorder stock",
    # Arabic (normalised forms are produced by the tokeniser, so raw is fine)
    "فاتورة": "invoice account.move",
    "فواتير": "invoice account.move",
    "عميل": "customer partner",
    "عملاء": "customer partner",
    "مورد": "vendor partner",
    "منتج": "product",
    "منتجات": "product",
    "طلب": "order",
    "موظف": "employee hr.employee",
    "مخزون": "stock inventory",
    "دفعة": "payment",
    "حذف": "delete unlink",
    "تعديل": "update write",
    "انشاء": "create",
    "بحث": "search",
}

_CAMEL1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_SPLIT = re.compile(r"[^0-9a-z؀-ۿ]+")
_AR_DIACRITICS = re.compile(r"[ؐ-ًؚ-ٰٟۖ-ۭـ]")
_AR_ALEF = re.compile(r"[آأإٱ]")

STOPWORDS = frozenset(
    "a an the of to for in on and or by with from me my show get all any is are be please "
    "i want what which that this some".split()
)


def normalize_arabic(text):
    """Strip diacritics and tatweel, unify alef variants, ta marbuta -> ha, alef maqsura -> ya."""
    text = _AR_DIACRITICS.sub("", text)
    text = _AR_ALEF.sub("ا", text)
    text = text.replace("ة", "ه").replace("ى", "ي")
    return text


def stem(token):
    """Very light English stemmer (plural and common verb endings)."""
    if not token.isascii() or len(token) <= 3 or token.isdigit():
        return token
    for suf, rep in (("ies", "y"), ("sses", "ss"), ("ing", ""), ("ed", ""), ("es", ""), ("s", "")):
        if token.endswith(suf) and len(token) - len(suf) >= 3:
            if suf == "s" and token.endswith("ss"):
                return token
            if suf == "es" and not token.endswith(("ses", "xes", "zes", "ches", "shes")):
                continue
            return token[: len(token) - len(suf)] + rep
    return token


def tokenize(text):
    """snake_case / camelCase / dotted split, lowercase, Arabic normalisation, stemming."""
    if not text:
        return []
    if isinstance(text, (list, tuple)):
        text = " ".join(str(t) for t in text)
    text = unicodedata.normalize("NFKC", str(text))
    text = _CAMEL2.sub(r"\1 \2", _CAMEL1.sub(r"\1 \2", text))
    text = normalize_arabic(text.lower())
    out = []
    for tok in _SPLIT.split(text):
        if tok and tok not in STOPWORDS:
            out.append(stem(tok))
    return out


def _build_synonyms(synonyms):
    table = {}
    for key, val in (synonyms if synonyms is not None else DEFAULT_SYNONYMS).items():
        ktoks = tokenize(key)
        if len(ktoks) != 1:
            continue
        vals = tokenize(val if isinstance(val, str) else " ".join(val))
        table.setdefault(ktoks[0], [])
        for v in vals:
            if v != ktoks[0] and v not in table[ktoks[0]]:
                table[ktoks[0]].append(v)
    return table


def expand_query(query, synonyms=None):
    """Return [(token, weight)]: original tokens weight 1.0, synonym tokens 0.6 (one hop)."""
    table = _build_synonyms(synonyms)
    seen = {}
    for tok in tokenize(query):
        seen[tok] = max(seen.get(tok, 0.0), 1.0)
        for syn in table.get(tok, ()):
            seen[syn] = max(seen.get(syn, 0.0), 0.6)
    return sorted(seen.items())


def _doc_tokens(tool):
    """Weighted term frequency for one tool."""
    tf = {}
    length = 0.0
    for field, weight in FIELD_WEIGHTS.items():
        val = tool.get(field)
        if field == "tags" and isinstance(val, str):
            val = val.replace(",", " ")
        for tok in tokenize(val):
            tf[tok] = tf.get(tok, 0.0) + weight
            length += weight
    return tf, length


def bundle_filter(tools, bundle_spec):
    """Keep the tools a bundle allows.

    ``bundle_spec``: None (all), a list/set of tool names, or a dict with optional
    keys ``tools`` (names), ``models`` (model names), ``tags``, ``exclude`` (names).
    A tool passes if it matches any include key (or no include key is set) and is
    not excluded. Order of ``tools`` is preserved.
    """
    if bundle_spec is None:
        return list(tools)
    if isinstance(bundle_spec, (list, tuple, set, frozenset)):
        bundle_spec = {"tools": bundle_spec}
    names = set(bundle_spec.get("tools") or ())
    models = set(bundle_spec.get("models") or ())
    tags = {t.lower() for t in (bundle_spec.get("tags") or ())}
    exclude = set(bundle_spec.get("exclude") or ())
    has_include = bool(names or models or tags)
    out = []
    for tool in tools:
        name = tool.get("name")
        if name in exclude:
            continue
        if has_include:
            ttags = tool.get("tags") or ()
            if isinstance(ttags, str):
                ttags = ttags.replace(",", " ").split()
            ok = (
                name in names
                or (tool.get("model") and tool.get("model") in models)
                or bool(tags & {str(t).lower() for t in ttags})
            )
            if not ok:
                continue
        out.append(tool)
    return out


def search(tools, query, limit=8, bundle=None, synonyms=None):
    """Rank ``tools`` for ``query``. Returns ``[{name, score}]`` (score > 0 only),
    highest first, ties broken by name ascending. Deterministic."""
    pool = bundle_filter(tools, bundle)
    if not pool or not limit or limit < 1:
        return []
    qterms = expand_query(query, synonyms)
    if not qterms:
        return []
    docs = [(t.get("name") or "", *_doc_tokens(t)) for t in pool]
    n = len(docs)
    avgdl = (sum(d[2] for d in docs) / n) or 1.0
    df = {}
    for _name, tf, _len in docs:
        for tok in tf:
            df[tok] = df.get(tok, 0) + 1
    results = []
    for name, tf, dl in docs:
        score = 0.0
        for tok, qw in qterms:
            f = tf.get(tok)
            if not f:
                continue
            idf = math.log(1.0 + (n - df[tok] + 0.5) / (df[tok] + 0.5))
            score += qw * idf * (f * (K1 + 1)) / (f + K1 * (1 - B + B * dl / avgdl))
        if score > 0:
            results.append({"name": name, "score": round(score, 6)})
    results.sort(key=lambda r: (-r["score"], r["name"]))
    return results[: int(limit)]
