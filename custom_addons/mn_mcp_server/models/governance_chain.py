# -*- coding: utf-8 -*-
"""Hash chain for the append-only governance models (lane L1): approval requests and the change journal.

Same pattern as ``mn.mcp.audit`` (conventions §2): the chain is written in ``create`` while the head row of
(chain, company) is locked ``FOR UPDATE``; the payload covers the fields that never change after create
(``_mcp_chain_fields``) plus ``create_date``; ``_mcp_verify_own_chain()`` recomputes it with ``engines/hashchain``.
"""
from odoo import api, fields, models

from ..engines import hashchain


class McpChainHead(models.Model):
    _name = "mn.mcp.chain.head"
    _description = "MCP governance chain head"

    chain = fields.Char(required=True, index=True)
    company_key = fields.Integer(required=True)
    last_hash = fields.Char(default=hashchain.GENESIS)
    rows = fields.Integer()

    _chain_company_unique = models.Constraint("unique(chain, company_key)", "One head per chain and company.")


class McpChainedMixin(models.AbstractModel):
    _name = "mn.mcp.chained.mixin"
    _description = "MCP hash-chained record"

    #: chain name (one chain per company) and the immutable fields that go into the hash
    _mcp_chain_name = None
    _mcp_chain_fields = ()

    prev_hash = fields.Char(readonly=True, copy=False)
    row_hash = fields.Char(readonly=True, copy=False, index=True)

    def _mcp_chain_payload(self):
        self.ensure_one()
        out = {}
        for name in self._mcp_chain_fields:
            value = self[name]
            if isinstance(value, models.BaseModel):
                value = value.ids if self._fields[name].type in ("many2many", "one2many") else value.id
            out[name] = value if value not in (None, False) else None
        out["company_id"] = self.company_id.id or None
        out["at"] = fields.Datetime.to_string(self.create_date) if self.create_date else None
        return out

    def _mcp_chain_link(self):
        """Chain freshly created rows (oldest first per company). SQL on purpose: the rows are locked to the ORM."""
        if not self:
            return
        self.flush_recordset()
        cr = self.env.cr
        table = self._table
        for company_key in sorted({r.company_id.id or 0 for r in self}):
            group = self.filtered(lambda r, k=company_key: (r.company_id.id or 0) == k).sorted("id")
            cr.execute("""INSERT INTO mn_mcp_chain_head (chain, company_key, last_hash, rows, create_uid, write_uid,
                                                         create_date, write_date)
                          VALUES (%s, %s, %s, 0, %s, %s, now() at time zone 'UTC', now() at time zone 'UTC')
                          ON CONFLICT (chain, company_key) DO NOTHING""",
                       (self._mcp_chain_name, company_key, hashchain.GENESIS, self.env.uid, self.env.uid))
            cr.execute("SELECT id, last_hash FROM mn_mcp_chain_head WHERE chain = %s AND company_key = %s FOR UPDATE",
                       (self._mcp_chain_name, company_key))
            head_id, prev = cr.fetchone()
            for rec in group:
                row_hash = hashchain.link_hash(prev, rec._mcp_chain_payload())
                cr.execute("UPDATE " + table + " SET prev_hash = %s, row_hash = %s WHERE id = %s",  # noqa: S608
                           (prev, row_hash, rec.id))
                prev = row_hash
            cr.execute("""UPDATE mn_mcp_chain_head SET last_hash = %s, rows = rows + %s,
                                 write_date = now() at time zone 'UTC' WHERE id = %s""", (prev, len(group), head_id))
        self.invalidate_recordset(["prev_hash", "row_hash"])
        self.env["mn.mcp.chain.head"].invalidate_model()

    @api.model
    def _mcp_verify_own_chain(self, company_key=0):
        """``{ok, checked, first_broken_seq, reason}`` of one company's chain of this model."""
        self.flush_model()
        recs = self.with_context(active_test=False).search(
            [("company_id", "=", company_key or False)], order="id")
        rows = [{"seq": r.id, "payload": r._mcp_chain_payload(), "prev_hash": r.prev_hash, "hash": r.row_hash}
                for r in recs]
        return hashchain.verify(rows, anchored=True)
