# -*- coding: utf-8 -*-
"""Tasks (beta, plan D7; Settings > MCP > Beta): a long tool call runs later, in batches, as the requester.

Two ways in:

* the MCP Tasks extension (``io.modelcontextprotocol/tasks``, ext-tasks schema 2026-07-28): a client that lists the
  extension in ``_meta["io.modelcontextprotocol/clientCapabilities"].extensions`` and calls a bulk tool over the
  threshold gets a flat ``CreateTaskResult`` (``resultType: "task"``, ``taskId``, ``status: "working"``,
  ``createdAt``, ``lastUpdatedAt``, ``ttlMs``, ``pollIntervalMs``); it then polls ``tasks/get`` and may send
  ``tasks/cancel`` (``mn.mcp.engine._mcp_method``);
* the tools ``odoo_task_start`` / ``odoo_task_status`` / ``odoo_task_cancel`` for every other client.

The cron "MCP: run tasks" picks queued tasks (oldest first) and runs each through the FULL
``mn.mcp.engine.tools_call`` (policy, confirm guard, dispatch, journal, shield) as ``env(user=requester, su=False)``,
one chunk of ids / records at a time for ``odoo_write`` / ``odoo_unlink`` / ``odoo_create_many`` (progress after
each chunk, cancel checked before each one, a commit between chunks when run by the cron). Every chunk writes its own
audit row (method ``tasks/run``). The final result is stored as a JSON attachment.
"""
import json
import time
import uuid
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError

from ..engines import tokens as TK

CHUNK_ARGS = {"odoo_write": "ids", "odoo_unlink": "ids", "odoo_create_many": "records"}
STATUS = {"queued": "working", "running": "working", "done": "completed", "failed": "failed",
          "cancelled": "cancelled"}
POLL_MS = 2000


def _iso(dt):
    return fields.Datetime.to_string(dt).replace(" ", "T") + "Z" if dt else None


class McpTask(models.Model):
    _name = "mn.mcp.task"
    _description = "MCP task (beta)"
    _order = "id desc"

    name = fields.Char(compute="_compute_name", store=True)
    task_uid = fields.Char(string="Task id", required=True, readonly=True, copy=False, index=True,
                           default=lambda s: uuid.uuid4().hex)
    api_key_id = fields.Many2one("mn.mcp.api_key", string="Key", required=True, readonly=True, ondelete="cascade",
                                 index=True)
    user_id = fields.Many2one("res.users", string="Requester", required=True, readonly=True, index=True,
                              help="The key's user: the task runs as this user, never as a superuser.")
    company_id = fields.Many2one("res.company", readonly=True, index=True)
    tool_name = fields.Char(string="Tool", required=True, readonly=True)
    args_json = fields.Text(string="Arguments", readonly=True)
    via = fields.Selection([("extension", "Tasks extension"), ("tool", "Task tools")], readonly=True,
                           default="tool")
    state = fields.Selection([("queued", "Queued"), ("running", "Running"), ("done", "Done"), ("failed", "Failed"),
                              ("cancelled", "Cancelled")], required=True, default="queued", readonly=True,
                             index=True)
    cancel_requested = fields.Boolean(readonly=True)
    progress = fields.Float(readonly=True, help="Percent done.")
    done_items = fields.Integer(readonly=True)
    total_items = fields.Integer(readonly=True)
    status_message = fields.Char(readonly=True)
    error_msg = fields.Char(string="Error", readonly=True)
    result_attachment_id = fields.Many2one("ir.attachment", string="Result", readonly=True, ondelete="set null")
    started_at = fields.Datetime(readonly=True)
    finished_at = fields.Datetime(readonly=True)

    _task_uid_unique = models.Constraint("unique(task_uid)", "Task ids are unique.")

    @api.depends("tool_name", "task_uid")
    def _compute_name(self):
        for rec in self:
            rec.name = "%s · %s" % (rec.tool_name or "?", (rec.task_uid or "")[:8])

    # ------------------------------------------------------------------ settings
    @api.model
    def _mcp_chunk(self):
        return max(1, self.env["ir.config_parameter"].sudo().get_int("mn_mcp.task_chunk", 50) or 50)

    @api.model
    def _mcp_ttl_ms(self):
        hours = self.env["ir.config_parameter"].sudo().get_int("mn_mcp.task_ttl_hours", 24) or 24
        return hours * 3600 * 1000

    # ------------------------------------------------------------------ create / find
    @api.model
    def _mcp_create(self, key, name, arguments, via="tool"):
        args = dict(arguments or {})
        arg = CHUNK_ARGS.get(name)
        total = len(args.get(arg) or []) if arg else 1
        return self.sudo().create({
            "api_key_id": key.id, "user_id": key.user_id.id, "company_id": key.company_id.id,
            "tool_name": name, "args_json": json.dumps(args, default=str), "via": via,
            "total_items": total, "status_message": _("Queued"),
        })

    @api.model
    def _mcp_find(self, key, task_id):
        """The task ``task_id`` (uid) of ``key``'s user, or an empty recordset (other users' tasks do not exist)."""
        if not task_id or not isinstance(task_id, str):
            return self.browse()
        return self.sudo().search([("task_uid", "=", task_id), ("user_id", "=", key.user_id.id)], limit=1)

    # ------------------------------------------------------------------ wire shape
    def _mcp_task_dict(self, with_result=True):
        """The ext-tasks ``Task`` / ``DetailedTask`` object (flat)."""
        self.ensure_one()
        out = {
            "taskId": self.task_uid,
            "status": STATUS[self.state],
            "statusMessage": self.status_message or "",
            "createdAt": _iso(self.create_date),
            "lastUpdatedAt": _iso(self.write_date or self.create_date),
            "ttlMs": self._mcp_ttl_ms(),
            "pollIntervalMs": POLL_MS,
        }
        if with_result and self.state == "done":
            out["result"] = self._mcp_result() or {"content": []}
        if with_result and self.state == "failed":
            out["error"] = {"code": -32603, "message": self.error_msg or _("The task failed.")}
        return out

    def _mcp_result(self):
        self.ensure_one()
        att = self.sudo().result_attachment_id
        if not att or not att.raw:
            return None
        try:
            return json.loads(att.raw.content if hasattr(att.raw, "content") else att.raw)
        except (ValueError, TypeError):
            return None

    # ------------------------------------------------------------------ cancel
    def _mcp_cancel(self):
        """Queued: cancelled now. Running: flagged, the runner stops before the next chunk. Terminal: unchanged."""
        for task in self.sudo():
            if task.state == "queued":
                task.write({"state": "cancelled", "finished_at": fields.Datetime.now(),
                            "status_message": _("Cancelled before it started.")})
            elif task.state == "running":
                task.write({"cancel_requested": True, "status_message": _("Cancel requested.")})
        return True

    def action_mcp_cancel(self):
        self.check_access("read")
        manager = self.env.user.has_group("mn_mcp_server.group_mcp_manager")
        for task in self:
            if task.user_id != self.env.user and not manager:
                raise AccessError(_("Only the requester or an MCP manager can cancel a task."))
        return self._mcp_cancel()

    # ------------------------------------------------------------------ run
    @api.model
    def _cron_run(self, limit=5):
        if not self.env["ir.config_parameter"].sudo().get_bool("mn_mcp.beta", False):
            return 0
        # a run killed by the cron time limit leaves its task "running": after an hour it is reported failed
        stale = self.sudo().search([("state", "=", "running"),
                                    ("write_date", "<", fields.Datetime.now() - timedelta(hours=1))])
        stale.write({"state": "failed", "error_msg": _("The run stopped (worker time limit or restart)."),
                     "finished_at": fields.Datetime.now(), "status_message": _("Failed")})
        tasks = self.sudo().search([("state", "=", "queued")], order="id", limit=limit)
        for task in tasks:
            task._mcp_run()
        return len(tasks)

    def _mcp_commit(self):
        """Commit between chunks only inside a cron run (a test or an RPC keeps its own transaction)."""
        if self.env.context.get("ir_cron_progress_id"):
            self.env.cr.commit()

    def _mcp_run(self):
        self.ensure_one()
        task = self.sudo()
        key = task.api_key_id
        if task.state != "queued":
            return False
        if not key or key.state != "active" or key.user_id != task.user_id:
            task.write({"state": "failed", "error_msg": _("The key is no longer active."),
                        "finished_at": fields.Datetime.now(), "status_message": _("Failed")})
            return False
        task.write({"state": "running", "started_at": fields.Datetime.now(), "status_message": _("Running")})
        task._mcp_commit()
        args = json.loads(task.args_json or "{}")
        arg = CHUNK_ARGS.get(task.tool_name)
        items = list(args.get(arg) or []) if arg else None
        chunks = [items[i:i + self._mcp_chunk()] for i in range(0, len(items), self._mcp_chunk())] if arg else [None]
        if arg and not chunks:
            chunks = [[]]
        merged = {"ids": [], "ok": True}
        last = None
        done = 0
        for chunk in chunks:
            task.invalidate_recordset(["cancel_requested"])
            if task.cancel_requested:
                task.write({"state": "cancelled", "finished_at": fields.Datetime.now(),
                            "status_message": _("Cancelled after %(done)s of %(total)s.", done=done,
                                                total=task.total_items)})
                return False
            call_args = dict(args)
            if arg:
                call_args[arg] = chunk
            start, failure, result = time.time(), None, None
            try:
                with self.env.cr.savepoint():
                    result = task._mcp_call(key, call_args)
            except Exception as exc:  # noqa: BLE001 - the task reports the failure, the cron goes on
                failure = exc
            task._mcp_audit(key, call_args, result, failure, start)
            if failure is not None:
                task.write({"state": "failed", "error_msg": str(failure)[:255], "finished_at": fields.Datetime.now(),
                            "status_message": _("Failed after %(done)s of %(total)s.", done=done,
                                                total=task.total_items)})
                task._mcp_commit()
                return False
            if isinstance(result, dict) and (result.get("isError") or result.get("resultType") == "input_required"):
                text = ((result.get("content") or [{}])[0] or {}).get("text") or _("The call was refused.")
                task.write({"state": "failed", "error_msg": text[:255], "finished_at": fields.Datetime.now(),
                            "status_message": _("Failed after %(done)s of %(total)s.", done=done,
                                                total=task.total_items)})
                task._mcp_store(result)
                task._mcp_commit()
                return False
            last = result
            sc = (result or {}).get("structuredContent") or {}
            merged["ids"] += sc.get("ids") or []
            merged["ok"] = merged["ok"] and sc.get("ok", True) is not False
            done += len(chunk) if arg else 1
            total = task.total_items or 1
            task.write({"done_items": done, "progress": round(100.0 * done / total, 1),
                        "status_message": _("%(done)s of %(total)s done.", done=done, total=task.total_items)})
            task._mcp_commit()
        if arg and len(chunks) > 1:
            payload = {"ids": merged["ids"]} if task.tool_name == "odoo_create_many" else {"ok": merged["ok"]}
            last = self.env["mn.mcp.engine"]._content(payload)
        task._mcp_store(last)
        task.write({"state": "done", "progress": 100.0, "finished_at": fields.Datetime.now(),
                    "status_message": _("Done: %(total)s of %(total)s.", total=task.total_items)})
        task._mcp_commit()
        return True

    def _mcp_call(self, key, call_args):
        """One chunk through the full tools/call path, as the requester (never a superuser)."""
        self.ensure_one()
        params = {"name": self.tool_name, "arguments": call_args}
        user_env = self.env(user=self.user_id.id, su=False, context={"lang": self.user_id.lang,
                                                                     "tz": self.user_id.tz})
        return self.env["mn.mcp.engine"].with_context(mcp_task_run=True).tools_call(key, user_env, params)

    def _mcp_audit(self, key, call_args, result, failure, start):
        """The chunk's own audit row (outside the chunk's savepoint, so a failed chunk is still logged)."""
        self.ensure_one()
        status, error = "ok", None
        if failure is not None:
            status = "forbidden" if failure.__class__.__name__ == "McpForbidden" else "error"
            error = str(failure)[:255]
        payload = json.dumps(result, default=str) if result is not None else None
        self.env["mn.mcp.audit"].log(
            api_key_id=key.id, method="tasks/run", status=status, tool_name=self.tool_name,
            model_target=call_args.get("model"), args={"name": self.tool_name, "arguments": call_args},
            error_msg=error, latency_ms=int((time.time() - start) * 1000),
            client_name=False,  # run inside Odoo by the cron: counted under "Inside Odoo", not as an AI client
            bytes_out=TK.size_bytes(payload) if payload else 0, est_tokens=TK.estimate(payload) if payload else 0)

    def _mcp_store(self, result):
        self.ensure_one()
        if result is None:
            return
        att = self.env["ir.attachment"].sudo().create({
            "name": "mcp_task_%s.json" % self.task_uid, "res_model": self._name, "res_id": self.id,
            "mimetype": "application/json", "raw": json.dumps(result, default=str).encode(),
        })
        self.sudo().result_attachment_id = att

    # ------------------------------------------------------------------ retention
    @api.model
    def _cron_cleanup(self):
        """Finished tasks older than their TTL (and their result files) are removed."""
        limit = fields.Datetime.now() - timedelta(milliseconds=self._mcp_ttl_ms())
        old = self.sudo().search([("state", "in", ("done", "failed", "cancelled")), ("write_date", "<", limit)])
        old.mapped("result_attachment_id").unlink()
        old.unlink()
        # delivered events older than a week go too
        events = self.env["mn.mcp.event"].sudo().search([("delivered", "=", True),
                                                         ("delivered_at", "<", fields.Datetime.now() - timedelta(days=7))])
        events.unlink()
        return len(old)
