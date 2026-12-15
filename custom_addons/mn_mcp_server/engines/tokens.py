# -*- coding: utf-8 -*-
"""Token estimate for a response the AI reads (no Odoo import; no tokenizer dependency).

    estimate(value) -> int     ~ characters / 4, with JSON structure weighted: every brace, bracket, colon,
                               comma and quote costs about one token on its own in BPE tokenizers, so a dense JSON
                               payload costs more than prose of the same length.
    size_bytes(value) -> int   UTF-8 bytes of the serialised value

It is an estimate for usage dashboards and budgets, labelled "est." in the UI, never billed as exact.
"""
import json

_STRUCT = set('{}[]:,"')


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def estimate(value):
    text = _text(value)
    if not text:
        return 0
    struct = sum(1 for ch in text if ch in _STRUCT)
    plain = len(text) - struct
    # plain characters: ~4 per token; structural characters: ~1.5 per token (they rarely merge)
    return max(1, int(round(plain / 4.0 + struct / 1.5)))


def size_bytes(value):
    return len(_text(value).encode("utf-8"))
