# -*- coding: utf-8 -*-
"""Change journal + undo (lane L1, plan wedge 2 and §3).

Every AI write / create / unlink (``odoo_write``, ``odoo_create``, ``odoo_create_many``, ``odoo_copy``,
``odoo_find_or_create``, ``odoo_unlink``) leaves one row per record with the before / after value of each field it
changed (``engines/diff.capture``). Rows are append-only (also under sudo) and hash-chained per company; the only
writes are the INTERNAL bookkeeping of undo (``undo_state``, ``undone_*``) and the link to the audit row.

Undo per record or per session builds a plan with ``engines/diff.plan_undo``: a record a human edited since, a record
that is posted / locked, or a deleted record refuses the WHOLE plan, with the reasons. The plan runs as the user who
asks for the undo (their access rights apply); INTERNAL is used only for the journal's own bookkeeping.
Deletes are hard deletes in this version: undoing one is refused (the record is gone; its snapshot stays here).
"""
import json

from odoo import Command, _, api, fields, models
from odoo.exceptions import UserError
from markupsafe import Markup, escape

from ..engines import core_tools as T
from ..engines import diff

#: tools whose effect is journaled, and the operation they stand for
JOURNAL_TOOLS = {"odoo_write": "write", "odoo_create": "create", "odoo_create_many": "create",
                 "odoo_copy": "create", "odoo_find_or_create": "create", "odoo_unlink": "unlink"}
#: values of a ``state`` field that mean "posted / closed": undo is refused on them
LOCKED_STATES = frozenset({"posted", "done", "locked", "cancel", "paid"})
SKIP_TYPES = frozenset({"one2many", "binary", "properties", "properties_definition", "json"})


def jsonable(value):
    """A read() value as plain JSON (dates as strings, m2o pairs as [id, name]) then normalised."""
    if isinstance(value, tuple):
        value = list(value)
    try:
        value = json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        value = str(value)
    return diff.normalize(value)


def journal_fields(Model, names=None):
    """Stored fields the journal can capture and restore (no one2many / binary / magic / computed-only)."""
    out = []
    for name in (names if names is not None else Model._fields):
        field = Model._fields.get(name)
        if not field or name in diff.IGNORED_FIELDS or not field.store or field.type in SKIP_TYPES:
            continue
        if field.compute and not field.inverse and names is None:
            continue
        if hasattr(Model, "_has_field_access") and not Model._has_field_access(field, "read"):
            continue
        out.append(name)
    return out


class McpJournal(models.Model):
    _name = "mn.mcp.journal"
    _description = "MCP change journal"
    _inherit = ["mn.mcp.chained.mixin"]
    _order = "id desc"
    _mcp_chain_name = "journal"
    _mcp_chain_fields = ("api_key_id", "user_id", "session_id", "approval_id", "tool_name", "model_name", "res_id",
                         "op", "changes_json", "snapshot_json")

    api_key_id = fields.Many2one("mn.mcp.api_key", string="API key", required=True, ondelete="restrict", index=True)
    user_id = fields.Many2one("res.users", string="AI ran as", readonly=True, index=True)
    company_id = fields.Many2one("res.company", readonly=True, index=True)
    session_id = fields.Many2one("mn.mcp.session", string="Session", readonly=True, index=True, ondelete="set null")
    audit_id = fields.Many2one("mn.mcp.audit", string="Audit row", readonly=True, ondelete="set null")
    approval_id = fields.Many2one("mn.mcp.approval.request", string="Approval", readonly=True, ondelete="set null")
    tool_name = fields.Char(string="Tool", readonly=True)
    model_name = fields.Char(string="Model", readonly=True, index=True)
    res_id = fields.Integer(string="Record id", readonly=True, index=True)
    record_name = fields.Char(string="Record", readonly=True)
    op = fields.Selection([("create", "Created"), ("write", "Changed"), ("unlink", "Deleted")],
                          string="Operation", readonly=True, required=True)
    changes_json = fields.Text(string="Changes (JSON)", readonly=True,
                               help="{field: [before, after]} with normalised values.")
    snapshot_json = fields.Text(string="Snapshot (JSON)", readonly=True, help="Every field of a deleted record.")
    has_active = fields.Boolean(readonly=True)
    write_date_after = fields.Datetime(string="Record written at", readonly=True)
    field_summary = fields.Char(string="Fields", compute="_compute_field_summary")
    changes_html = fields.Html(string="Before / after", compute="_compute_changes_html", sanitize=False)
    undo_state = fields.Selection([("none", "Not undone"), ("undone", "Undone")], string="Undo",
                                  default="none", readonly=True, index=True)
    undone_at = fields.Datetime(readonly=True)
    undone_by_id = fields.Many2one("res.users", string="Undone by", readonly=True)

    # ------------------------------------------------------------------ lock
    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        records._mcp_chain_link()
        return records

    def write(self, vals):
        if not T.is_internal(self.env):
            raise UserError(_("The change journal is append-only: rows cannot be changed."))
        return super().write(vals)

    def unlink(self):
        if not T.is_internal(self.env):
            raise UserError(_("The change journal is append-only: rows cannot be deleted."))
        return super().unlink()

    # ------------------------------------------------------------------ display
    def _changes(self):
        try:
            return json.loads(self.changes_json or "{}")
        except ValueError:
            return {}

    @api.depends("op", "record_name", "model_name", "res_id")
    def _compute_display_name(self):
        ops = dict(self._fields["op"]._description_selection(self.env))
        for rec in self:
            rec.display_name = "%s · %s" % (ops.get(rec.op, rec.op or ""),
                                            rec.record_name or "%s,%s" % (rec.model_name or "", rec.res_id or ""))

    @api.depends("changes_json")
    def _compute_field_summary(self):
        for rec in self:
            rec.field_summary = ", ".join(sorted(rec._changes()))[:200]

    @api.depends("changes_json", "snapshot_json", "op")
    def _compute_changes_html(self):
        for rec in self:
            changes = rec._changes()
            if not changes and rec.snapshot_json:
                try:
                    snap = json.loads(rec.snapshot_json)
                except ValueError:
                    snap = {}
                changes = {k: [v, False] for k, v in snap.items()}
            rows = Markup("").join(
                Markup("<tr><td>%s</td><td>%s</td><td>%s</td></tr>") % (
                    name, json.dumps(pair[0], ensure_ascii=False), json.dumps(pair[1], ensure_ascii=False))
                for name, pair in sorted(changes.items()))
            rec.changes_html = Markup(
                '<table class="table table-sm o_mcp_diff"><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr>'
                "</thead><tbody>%s</tbody></table>") % (escape(_("Field")), escape(_("Before")),
                                                         escape(_("After")), rows)

    # ------------------------------------------------------------------ writer (called by the engine)
    @api.model
    def _mcp_capture_before(self, env, op, model, ids, values=None):
        """Snapshot what the call is about to change, read as the key's user (``env``). {res_id: {field: value}}."""
        if op not in ("write", "unlink") or not model or model not in env or not ids:
            return {}
        Model = env[model].with_context(active_test=False)
        names = journal_fields(Model, list(values or {}) if op == "write" else None)
        if not names:
            return {}
        try:
            with self.env.cr.savepoint():
                rows = Model.browse(ids).exists().read(names + ["display_name", "write_date"])
        except Exception:  # noqa: BLE001 - the call itself will fail with the real error; the journal stays quiet
            return {}
        out = {}
        for row in rows:
            out[row["id"]] = {"__name__": row.get("display_name") or "",
                              "__write_date__": fields.Datetime.to_string(row.get("write_date")),
                              **{n: jsonable(row.get(n)) for n in names}}
        return out

    @api.model
    def _mcp_record(self, key, env, name, arguments, result, before, session=None, approval=None):
        """Journal the effect of one completed call. Returns the new rows."""
        op = JOURNAL_TOOLS.get(name)
        model = (arguments or {}).get("model")
        if not op or not model or model not in env or not isinstance(result, dict):
            return self.browse()
        if result.get("isError") or result.get("resultType") == "input_required":
            return self.browse()
        out = result.get("structuredContent") or {}
        Model = env[model].with_context(active_test=False)
        base = {"api_key_id": key.id, "user_id": key.user_id.id, "company_id": key.company_id.id or False,
                "session_id": session.id if session else False, "approval_id": approval.id if approval else False,
                "tool_name": name, "model_name": model, "op": op}
        vals_list = []
        if op == "write":
            names = journal_fields(Model, list((arguments.get("values") or {})))
            for res_id, old in sorted((before or {}).items()):
                rec = Model.browse(res_id).exists()
                if not rec:
                    continue
                after = {n: jsonable(v) for n, v in rec.read(names)[0].items() if n in names}
                changes = diff.capture({n: old.get(n) for n in names}, after)
                if changes:
                    vals_list.append(dict(base, res_id=res_id, record_name=rec.display_name,
                                          changes_json=json.dumps(changes, ensure_ascii=False, sort_keys=True),
                                          has_active="active" in Model._fields, write_date_after=rec.write_date))
        elif op == "create":
            if name == "odoo_find_or_create" and not out.get("created"):
                return self.browse()
            ids = out.get("ids") or ([out["id"]] if out.get("id") else [])
            if name == "odoo_create_many":
                names = set()
                for rec_vals in arguments.get("records") or []:
                    names |= set(rec_vals or {})
            elif name == "odoo_copy":
                names = set(arguments.get("default") or {})
            else:
                names = set(arguments.get("values") or {})
            names = journal_fields(Model, sorted(names))
            for rec in Model.browse(ids).exists():
                after = {n: jsonable(v) for n, v in rec.read(names)[0].items() if n in names} if names else {}
                changes = diff.capture({n: False for n in names}, after)
                vals_list.append(dict(base, res_id=rec.id, record_name=rec.display_name,
                                      changes_json=json.dumps(changes, ensure_ascii=False, sort_keys=True),
                                      has_active="active" in Model._fields, write_date_after=rec.write_date))
        elif op == "unlink":
            for res_id, old in sorted((before or {}).items()):
                if Model.browse(res_id).exists():
                    continue
                snap = {k: v for k, v in old.items() if not k.startswith("__")}
                vals_list.append(dict(base, res_id=res_id, record_name=old.get("__name__") or "",
                                      snapshot_json=json.dumps(snap, ensure_ascii=False, sort_keys=True),
                                      has_active="active" in Model._fields,
                                      write_date_after=old.get("__write_date__") or False))
        return self.sudo().create(vals_list) if vals_list else self.browse()

    # ------------------------------------------------------------------ undo
    @api.model
    def _mcp_journal_locked(self, record):
        """True when the record is posted / closed (a ``state`` in LOCKED_STATES or a true ``locked`` flag)."""
        if "state" in record._fields and record.sudo().state in LOCKED_STATES:
            return True
        return bool("locked" in record._fields and record._fields["locked"].type == "boolean"
                    and record.sudo().locked)

    def _mcp_entry(self):
        self.ensure_one()
        snap = None
        if self.snapshot_json:
            try:
                snap = json.loads(self.snapshot_json)
            except ValueError:
                snap = None
        return {"seq": self.id, "model": self.model_name, "res_id": self.res_id, "op": self.op,
                "changes": self._changes(), "snapshot": snap, "has_active": self.has_active,
                "write_date_after": fields.Datetime.to_string(self.write_date_after)}

    def _mcp_current_state(self):
        """{(model, res_id): {exists, write_date, locked, last_writer_is_ai, edited_since}} of the rows' records."""
        state = {}
        by_key = {}
        for row in self.sorted("id"):
            by_key.setdefault((row.model_name, row.res_id), []).append(row)
        for (model, res_id), rows in by_key.items():
            if model not in self.env:
                state[(model, res_id)] = {"exists": False}
                continue
            rec = self.env[model].sudo().with_context(active_test=False).browse(res_id).exists()
            if not rec:
                state[(model, res_id)] = {"exists": False}
                continue
            latest = {}
            for row in rows:
                for fname, pair in row._changes().items():
                    latest[fname] = pair[1]
            names = [n for n in latest if n in rec._fields]
            current = rec.read(names)[0] if names else {}
            edited = any(not diff.same(jsonable(current.get(n)), latest[n]) for n in names)
            later_ai = self.sudo().search_count([("model_name", "=", model), ("res_id", "=", res_id),
                                                 ("id", ">", rows[-1].id), ("id", "not in", self.ids)])
            state[(model, res_id)] = {
                "exists": True, "write_date": fields.Datetime.to_string(rec.write_date),
                "locked": self._mcp_journal_locked(rec), "last_writer_is_ai": bool(later_ai),
                "edited_since": edited}
        return state

    @api.model
    def _mcp_reason_text(self, key):
        return {
            "edited_since": _("someone changed it after the AI did"),
            "locked": _("it is posted or locked"),
            "deleted_by_other": _("it no longer exists"),
            "restore_needs_active": _("a deleted record cannot be brought back"),
            "unknown_operation": _("the journal row has an unknown operation"),
        }.get(key, key)

    def _mcp_undo(self):
        """Undo these journal rows as the current user. ``{"ok": True, "steps": n}`` or ``{"ok": False,
        "refusals": [{model, res_id, reason_key, reason}]}`` (nothing applied)."""
        rows = self.sudo().filtered(lambda r: r.undo_state == "none")
        if not rows:
            return {"ok": True, "steps": 0}
        plan = diff.plan_undo([r._mcp_entry() for r in rows], rows._mcp_current_state())
        if not plan["ok"]:
            for ref in plan["refusals"]:
                ref["reason"] = self._mcp_reason_text(ref["reason_key"])
            return plan
        env = self.env(su=False)
        try:
            with self.env.cr.savepoint():
                for step in plan["steps"]:
                    Model = env[step["model"]].with_context(active_test=False)
                    rec = Model.browse(step["res_id"])
                    if step["op"] == "unlink":
                        rec.unlink()
                    else:
                        rec.write(self._mcp_write_values(Model, step["values"]))
        except Exception as exc:  # noqa: BLE001 - reported as a refusal, nothing applied
            return {"ok": False, "refusals": [{"model": "", "res_id": 0, "reason_key": "error",
                                               "reason": str(exc).splitlines()[0][:200]}]}
        rows.with_context(**T.internal_ctx()).write({
            "undo_state": "undone", "undone_at": fields.Datetime.now(), "undone_by_id": self.env.uid})
        return {"ok": True, "steps": len(plan["steps"])}

    @api.model
    def _mcp_write_values(self, Model, values):
        out = {}
        for name, value in values.items():
            field = Model._fields.get(name)
            if not field:
                continue
            if field.type == "many2many":
                out[name] = [Command.set(value or [])]
            elif field.type == "many2one":
                out[name] = value or False
            elif field.type in ("integer", "float", "monetary") and value is False:
                out[name] = 0
            else:
                out[name] = value
        return out

    def _mcp_undo_action(self):
        result = self._mcp_undo()
        if not result["ok"]:
            lines = ["%s #%s: %s" % (r["model"], r["res_id"], r["reason"]) if r["model"] else r["reason"]
                     for r in result["refusals"]]
            raise UserError(_("Undo refused, nothing was changed:\n%s") % "\n".join(lines))
        return {"type": "ir.actions.client", "tag": "display_notification",
                "params": {"type": "success", "message": _("%s change(s) undone.") % result["steps"],
                           "next": {"type": "ir.actions.act_window_close"}}}

    def action_undo_record(self):
        """Undo this record's AI changes from this row on (same session, not yet undone)."""
        self.ensure_one()
        rows = self.sudo().search([("model_name", "=", self.model_name), ("res_id", "=", self.res_id),
                                   ("session_id", "=", self.session_id.id), ("id", ">=", self.id),
                                   ("undo_state", "=", "none")])
        if not rows:
            raise UserError(_("Nothing to undo."))
        return rows.with_env(self.env)._mcp_undo_action()

    def action_undo_session(self):
        self.ensure_one()
        if not self.session_id:
            raise UserError(_("This change has no session."))
        return self.session_id.action_undo_session()
