# -*- coding: utf-8 -*-
"""Retention decisions (no Odoo import).

    cutoff(today, days)              -> date   rows dated before it are due (days <= 0 -> None: keep for ever)
    due(rows, today, days)           -> [row]  rows (dicts with "id" and "date") dated before the cutoff
    batches(ids, size=10000)         -> [[id, ...], ...]
"""
from datetime import date, datetime, timedelta


def _d(value):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, str):
        return date.fromisoformat(value[:10])
    return value


def cutoff(today, days):
    if days is None or days <= 0:
        return None
    return _d(today) - timedelta(days=int(days))


def due(rows, today, days):
    limit = cutoff(today, days)
    if limit is None:
        return []
    return [r for r in rows if r.get("date") and _d(r["date"]) < limit]


def batches(ids, size=10000):
    ids = list(ids)
    return [ids[i:i + size] for i in range(0, len(ids), size)]
