# -*- coding: utf-8 -*-
"""Lane L1 governance: approval rules through tools/call, approval requests (no self-approval, digest binding,
expiry, execute once), the deny path, sessions, the change journal and undo. No demo record is used."""
import json
from datetime import timedelta
from unittest.mock import patch

from odoo import fields
from odoo.exceptions import UserError
from odoo.tests import HttpCase, tagged

from ..engines import core_tools as T
from ..engines import policy
from ..models.mcp_engine import McpForbidden
from .common import McpCase


class GovCase(McpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # the policy matrix is the test's own: the shipped default rules are archived here
        cls.env["mn.mcp.approval.rule"].search([]).write({"active": False})
        cls.Rule = cls.env["mn.mcp.approval.rule"]
        cls.Req = cls.env["mn.mcp.approval.request"]
        cls.Journal = cls.env["mn.mcp.journal"]
        perms = {"perm_write": True, "perm_create": True, "perm_unlink": True}
        cls.key = cls.key_for(cls.users["user"], **perms)
        cls.akey = cls.key_for(cls.users["approver"], name="T approver key", **perms)
        cls.mkey = cls.key_for(cls.users["manager"], name="T manager key", **perms)
        cls.partners = cls.env["res.partner"].create([{"name": "Gov P%s" % i, "color": i} for i in range(6)])

    def call(self, key, name, arguments, **extra):
        user_env = self.env(user=key.user_id.id, su=False)
        params = dict({"name": name, "arguments": arguments}, **extra)
        return self.env["mn.mcp.engine"].sudo().tools_call(key, user_env, params)

    def rule(self, **vals):
        data = {"name": "T rule", "model_name": "res.partner", "outcome": "confirm", "sequence": 10}
        data.update(vals)
        return self.Rule.create(data)

    def write_call(self, key, partners, values):
        return self.call(key, "odoo_write", {"model": "res.partner", "ids": partners.ids, "values": values})

    @staticmethod
    def request_of(result):
        return result["_meta"]["mn_mcp/approval"]["request_id"]


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestApprovalPolicy(GovCase):

    def test_no_rule_allows(self):
        p = self.partners[0]
        out = self.write_call(self.key, p, {"name": "Free"})
        self.assertEqual(out["structuredContent"], {"ok": True})
        self.assertEqual(p.name, "Free")

    def test_matrix_allow_confirm_approver_deny(self):
        p = self.partners[1]
        r = self.rule(op_write=True, outcome="allow")
        self.write_call(self.key, p, {"name": "Allowed"})
        self.assertEqual(p.name, "Allowed")

        r.outcome = "confirm"
        out = self.write_call(self.key, p, {"name": "Confirmed"})
        self.assertEqual(out["resultType"], "input_required")
        self.assertEqual(p.name, "Allowed", "a confirm outcome stops the call until the user agrees")
        out = self.call(self.key, "odoo_write", {"model": "res.partner", "ids": p.ids, "values": {"name": "Confirmed"},
                                                 "confirm": True})
        self.assertEqual(out["structuredContent"], {"ok": True})
        self.assertEqual(p.name, "Confirmed")

        r.outcome = "approver"
        out = self.write_call(self.key, p, {"name": "Waits"})
        self.assertTrue(out["isError"])
        self.assertIn("odoo_approval_status", out["content"][0]["text"])
        req = self.Req.browse(self.request_of(out))
        self.assertEqual((req.state, req.user_id, req.rule_id), ("pending", self.users["user"], r))
        self.assertEqual(p.name, "Confirmed")

        r.outcome = "deny"
        with self.assertRaises(McpForbidden):
            self.write_call(self.key, p, {"name": "Never"})
        self.assertEqual(p.name, "Confirmed")

    def test_operation_and_model_scope(self):
        self.rule(op_unlink=True, outcome="deny")
        self.rule(model_name="res.users", op_write=True, outcome="deny")
        self.write_call(self.key, self.partners[0], {"name": "Write is fine"})
        with self.assertRaises(McpForbidden):
            self.call(self.key, "odoo_unlink", {"model": "res.partner", "ids": self.partners[0].ids, "confirm": True})
        self.assertTrue(self.partners[0].exists())

    def test_count_threshold(self):
        self.rule(op_write=True, min_count=3, outcome="approver")
        out = self.write_call(self.key, self.partners[:2], {"comment": "two"})
        self.assertEqual(out["structuredContent"], {"ok": True})
        out = self.write_call(self.key, self.partners[:3], {"comment": "three"})
        self.assertTrue(out["isError"])
        self.assertEqual(self.Req.browse(self.request_of(out)).record_count, 3)

    def test_amount_threshold_reads_records_and_create_values(self):
        self.rule(op_write=True, op_create=True, amount_field="color", min_amount=4, outcome="approver")
        out = self.write_call(self.key, self.partners[1:3], {"comment": "small"})  # colors 1, 2
        self.assertEqual(out["structuredContent"], {"ok": True})
        out = self.write_call(self.key, self.partners[4:6], {"comment": "big"})  # colors 4, 5
        self.assertTrue(out["isError"])
        out = self.call(self.key, "odoo_create", {"model": "res.partner", "values": {"name": "Hot", "color": 9}})
        self.assertTrue(out["isError"])
        out = self.call(self.key, "odoo_create", {"model": "res.partner", "values": {"name": "Cold", "color": 1}})
        self.assertTrue(out["structuredContent"]["id"])

    def test_sequence_then_strictest(self):
        self.rule(op_write=True, outcome="deny", sequence=20)
        self.rule(op_write=True, outcome="allow", sequence=5)
        self.write_call(self.key, self.partners[0], {"comment": "first rule wins"})
        self.rule(op_write=True, outcome="approver", sequence=5)
        out = self.write_call(self.key, self.partners[0], {"comment": "strictest at equal sequence"})
        self.assertTrue(out["isError"])

    def test_out_of_scope_call_opens_no_request(self):
        self.rule(op_write=True, outcome="approver")
        weak = self.key_for(self.users["user"], name="T read only key")
        with self.assertRaises(McpForbidden):
            self.write_call(weak, self.partners[0], {"name": "nope"})
        self.assertFalse(self.Req.search([("api_key_id", "=", weak.id)]))

    def test_same_call_twice_reuses_the_pending_request(self):
        self.rule(op_write=True, outcome="approver")
        a = self.request_of(self.write_call(self.key, self.partners[0], {"name": "X"}))
        b = self.request_of(self.write_call(self.key, self.partners[0], {"name": "X"}))
        c = self.request_of(self.write_call(self.key, self.partners[0], {"name": "Y"}))
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_governance_tools_are_listed(self):
        tools = {t["name"]: t for t in self.env["mn.mcp.engine"].tools_list({})["tools"]}
        self.assertTrue(tools["odoo_approval_status"]["annotations"]["readOnlyHint"])
        self.assertIn("args_digest", tools["odoo_approval_decide"]["inputSchema"]["required"])

    def test_default_rules_shipped(self):
        bulk = self.env.ref("mn_mcp_server.mcp_rule_approver_bulk_write")
        self.assertEqual((bulk.outcome, bulk.min_count), ("approver", 51))
        self.assertEqual(self.env.ref("mn_mcp_server.mcp_rule_confirm_unlink").outcome, "confirm")


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestApprovalRequest(GovCase):

    def _pending(self, key=None, partner=None, values=None):
        self.rule(op_write=True, outcome="approver",
                  approver_group_id=self.env.ref("mn_mcp_server.group_mcp_approver").id)
        partner = partner or self.partners[2]
        out = self.write_call(key or self.key, partner, values or {"name": "Approved name"})
        return self.Req.browse(self.request_of(out)), partner

    def test_preview_activity_and_chain(self):
        req, partner = self._pending()
        prev = json.loads(req.preview_json)
        self.assertEqual(prev["rows"][0]["id"], partner.id)
        self.assertEqual(prev["rows"][0]["changes"]["name"], ["Gov P2", "Approved name"])
        self.assertIn("Approved name", req.preview_html)
        self.assertIn(self.users["approver"], req.activity_ids.user_id)
        self.assertNotIn(self.users["user"], req.activity_ids.user_id)
        self.assertEqual(req.args_digest, policy.args_digest(
            "odoo_write", {"model": "res.partner", "ids": partner.ids, "values": {"name": "Approved name"}}))
        self.assertTrue(self.Req._mcp_verify_own_chain(req.company_id.id)["ok"])

    def test_no_self_approval_even_for_an_approver(self):
        req, partner = self._pending(key=self.akey)  # the requester is in the approver group
        res = req._mcp_decide("approve", self.users["approver"], req.args_digest)
        self.assertEqual((res["ok"], res["reason_key"]), (False, "self_approval_forbidden"))
        with self.assertRaises(McpForbidden):
            self.call(self.akey, "odoo_approval_decide", {"request_id": req.id, "decision": "approve",
                                                           "args_digest": req.args_digest})
        res = req._mcp_decide("approve", self.users["user"], req.args_digest)
        self.assertEqual(res["reason_key"], "not_an_approver")
        self.assertEqual(req.state, "pending")
        self.assertFalse(req.with_user(self.users["approver"]).can_decide)
        self.assertTrue(req.with_user(self.users["manager"]).can_decide)
        out = self.call(self.mkey, "odoo_approval_decide", {"request_id": req.id, "decision": "approve",
                                                             "args_digest": req.args_digest})
        self.assertEqual(out["structuredContent"]["state"], "executed")
        self.assertEqual(partner.name, "Approved name")

    def test_digest_of_other_arguments_is_refused(self):
        req, partner = self._pending()
        other = policy.args_digest("odoo_write", {"model": "res.partner", "ids": partner.ids,
                                                  "values": {"name": "Something else"}})
        res = req._mcp_decide("approve", self.users["approver"], other)
        self.assertEqual(res["reason_key"], "digest_mismatch")
        with self.assertRaises(McpForbidden):
            self.call(self.akey, "odoo_approval_decide", {"request_id": req.id, "decision": "approve",
                                                           "args_digest": other})
        self.assertEqual(req.state, "pending")
        # stored arguments swapped behind the digest's back: refused too
        req.with_context(**T.internal_ctx()).write({"args_json": json.dumps(
            {"model": "res.partner", "ids": partner.ids, "values": {"name": "Swapped"}})})
        res = req._mcp_decide("approve", self.users["approver"], req.args_digest)
        self.assertEqual(res["reason_key"], "tampered")
        self.assertEqual(partner.name, "Gov P2")

    def test_expiry_at_decision_time_and_by_cron(self):
        self.rule(op_write=True, outcome="approver", expiry_minutes=0)
        req = self.Req.browse(self.request_of(self.write_call(self.key, self.partners[3], {"name": "Late"})))
        res = req._mcp_decide("approve", self.users["approver"], req.args_digest)
        self.assertEqual((res["reason_key"], req.state), ("expired", "expired"))
        self.assertEqual(self.partners[3].name, "Gov P3")

        self.Rule.search([]).write({"active": False})
        req2, _p = self._pending(partner=self.partners[4])
        req2.with_context(**T.internal_ctx()).write({"expires_at": fields.Datetime.now() - timedelta(minutes=1)})
        self.Req._cron_expire()
        self.assertEqual(req2.state, "expired")
        self.assertFalse(req2.activity_ids)
        status = self.call(self.key, "odoo_approval_status", {"request_id": req2.id})["structuredContent"]
        self.assertEqual(status["state"], "expired")

    def test_executes_once_as_the_requester(self):
        req, partner = self._pending()
        res = req._mcp_decide("approve", self.users["approver"], req.args_digest, note="ok")
        self.assertTrue(res["ok"])
        self.assertEqual(req.state, "executed")
        self.assertEqual(partner.name, "Approved name")
        self.assertEqual(partner.write_uid, self.users["user"], "it ran as the requester")
        self.assertIn('"ok": true', req.result_summary)
        rows = self.Journal.search([("approval_id", "=", req.id)])
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows.audit_id)
        partner.name = "Reset by hand"
        self.assertFalse(req._mcp_execute())
        self.assertEqual(req._mcp_decide("approve", self.users["manager"], req.args_digest)["reason_key"],
                         "not_pending")
        self.assertEqual(partner.name, "Reset by hand", "an approved call never runs twice")
        status = self.call(self.key, "odoo_approval_status", {"request_id": req.id})["structuredContent"]
        self.assertEqual((status["state"], status["decided_by"]), ("executed", self.users["approver"].name))

    def test_failed_execution_keeps_the_decision(self):
        req, partner = self._pending(values={"no_such_field_x": 1})
        req._mcp_decide("approve", self.users["approver"], req.args_digest)
        self.assertEqual(req.state, "failed")
        self.assertEqual(req.decided_by_id, self.users["approver"])
        self.assertTrue(req.result_summary)

    def test_deny_path(self):
        req, partner = self._pending()
        res = req._mcp_decide("deny", self.users["approver"], req.args_digest, note="no")
        self.assertEqual((res["ok"], req.state), (True, "denied"))
        self.assertEqual(partner.name, "Gov P2")
        self.assertFalse(req._mcp_execute())

    def test_request_is_locked(self):
        req, _p = self._pending()
        with self.assertRaises(UserError):
            req.write({"state": "approved"})
        with self.assertRaises(UserError):
            req.unlink()
        with self.assertRaises(UserError):
            req.with_user(self.users["approver"]).write({"args_digest": "x"})
        req.message_post(body="a note is fine")

    def test_requester_reads_own_requests_only(self):
        req, _p = self._pending()
        from odoo.tests import new_test_user
        stranger = new_test_user(self.env, login="t.mcp.stranger", groups="base.group_user,"
                                 "base.group_partner_manager,mn_mcp_server.group_mcp_user")
        other_key = self.key_for(stranger, name="T stranger key", perm_write=True)
        with self.assertRaises(McpForbidden):
            self.call(other_key, "odoo_approval_status", {"request_id": req.id})
        self.assertIn(req, self.Req.with_user(self.users["user"]).search([]))
        self.assertIn(req, self.Req.with_user(self.users["approver"]).search([]))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestJournalUndo(GovCase):

    def test_journal_rows_for_every_write_tool(self):
        p = self.partners[0]
        self.write_call(self.key, p, {"name": "J1", "color": 7})
        created = self.call(self.key, "odoo_create", {"model": "res.partner", "values": {"name": "J new"}})
        many = self.call(self.key, "odoo_create_many", {"model": "res.partner",
                                                         "records": [{"name": "J a"}, {"name": "J b"}]})
        copied = self.call(self.key, "odoo_copy", {"model": "res.partner", "id": p.id, "default": {"name": "J copy"}})
        self.call(self.key, "odoo_find_or_create", {"model": "res.partner", "domain": [["name", "=", "J1"]],
                                                    "values": {"name": "J1"}})
        found = self.call(self.key, "odoo_find_or_create", {"model": "res.partner", "domain": [["name", "=", "J zz"]],
                                                            "values": {"name": "J zz"}})
        self.call(self.key, "odoo_unlink", {"model": "res.partner", "ids": [created["structuredContent"]["id"]],
                                            "confirm": True})
        rows = self.Journal.search([("api_key_id", "=", self.key.id)], order="id")
        self.assertEqual(rows.mapped("op"), ["write", "create", "create", "create", "create", "create", "unlink"])
        self.assertEqual(json.loads(rows[0].changes_json), {"color": [0, 7], "name": ["Gov P0", "J1"]})
        self.assertEqual(rows[2:4].mapped("res_id"), many["structuredContent"]["ids"])
        self.assertEqual(rows[4].res_id, copied["structuredContent"]["id"])
        self.assertEqual(rows[5].res_id, found["structuredContent"]["id"])
        self.assertEqual(json.loads(rows[6].snapshot_json)["name"], "J new")
        self.assertEqual(len(rows.session_id), 1, "one key, one client, one idle window: one session")
        self.assertEqual(rows.session_id.user_id, self.users["user"])
        self.assertTrue(self.Journal._mcp_verify_own_chain(self.key.company_id.id)["ok"])
        with self.assertRaises(UserError):
            rows[0].write({"res_id": 1})
        with self.assertRaises(UserError):
            rows[0].sudo().unlink()

    def test_session_name_is_searchable(self):
        self.write_call(self.key, self.partners[0], {"comment": "s"})
        self.assertTrue(self.env["mn.mcp.session"].name_search("T key"))
        self.assertTrue(self.Journal.search([("session_id", "ilike", "T key")]))

    def test_audit_rows_carry_the_session(self):
        audit = self.env["mn.mcp.audit"].log(api_key_id=self.key.id, method="tools/call", status="ok")
        self.write_call(self.key, self.partners[0], {"comment": "x"})
        row = self.Journal.search([("api_key_id", "=", self.key.id)], limit=1)
        self.assertTrue(audit.session_id)
        self.assertEqual(audit.session_id, row.session_id)
        self.assertGreaterEqual(audit.session_id.call_count, 1)

    def test_undo_session(self):
        p0, p1 = self.partners[0], self.partners[1]
        self.write_call(self.key, p0, {"name": "AI 1"})
        self.write_call(self.key, p0, {"name": "AI 2", "color": 3})
        self.write_call(self.key, p1, {"comment": "AI note"})
        new_id = self.call(self.key, "odoo_create", {"model": "res.partner",
                                                     "values": {"name": "AI made"}})["structuredContent"]["id"]
        session = self.Journal.search([("api_key_id", "=", self.key.id)], limit=1).session_id
        action = session.with_user(self.users["user"]).action_undo_session()
        self.assertEqual(action["params"]["type"], "success")
        self.assertEqual((p0.name, p0.color), ("Gov P0", 0))
        self.assertFalse(p1.comment)
        self.assertFalse(self.env["res.partner"].browse(new_id).exists())
        rows = self.Journal.search([("session_id", "=", session.id)])
        self.assertEqual(set(rows.mapped("undo_state")), {"undone"})
        self.assertEqual(rows.undone_by_id, self.users["user"])

    def test_undo_one_record(self):
        p0, p1 = self.partners[0], self.partners[1]
        self.write_call(self.key, p0, {"name": "AI 0"})
        self.write_call(self.key, p1, {"name": "AI 1"})
        row = self.Journal.search([("res_id", "=", p0.id), ("api_key_id", "=", self.key.id)])
        row.with_user(self.users["user"]).action_undo_record()
        self.assertEqual((p0.name, p1.name), ("Gov P0", "AI 1"))

    def test_undo_refused_after_a_human_edit(self):
        p0, p1 = self.partners[0], self.partners[1]
        self.write_call(self.key, p0, {"name": "AI wrote"})
        self.write_call(self.key, p1, {"name": "AI wrote too"})
        p1.with_user(self.users["manager"]).name = "Human wrote"
        session = self.Journal.search([("api_key_id", "=", self.key.id)], limit=1).session_id
        res = self.Journal.search([("session_id", "=", session.id)]).with_user(self.users["user"])._mcp_undo()
        self.assertFalse(res["ok"])
        self.assertEqual([(r["res_id"], r["reason_key"]) for r in res["refusals"]], [(p1.id, "edited_since")])
        self.assertEqual((p0.name, p1.name), ("AI wrote", "Human wrote"), "the whole plan refuses")
        with self.assertRaises(UserError):
            session.with_user(self.users["user"]).action_undo_session()

    def test_undo_refused_on_a_locked_record(self):
        p0 = self.partners[0]
        self.write_call(self.key, p0, {"name": "AI posted"})
        rows = self.Journal.search([("api_key_id", "=", self.key.id)])
        with patch.object(type(self.Journal), "_mcp_journal_locked", lambda self, record: True):
            res = rows.with_user(self.users["user"])._mcp_undo()
        self.assertEqual(res["refusals"][0]["reason_key"], "locked")
        self.assertEqual(p0.name, "AI posted")
        self.assertEqual(rows.undo_state, "none")

    def test_locked_helper_reads_state_and_locked_flags(self):
        class Rec:
            _fields = {"state": None}

            def sudo(self):
                return self
        rec = Rec()
        rec.state = "posted"
        self.assertTrue(self.Journal._mcp_journal_locked(rec))
        rec.state = "draft"
        self.assertFalse(self.Journal._mcp_journal_locked(rec))

    def test_undo_of_a_delete_is_refused(self):
        p = self.env["res.partner"].create({"name": "Doomed"})
        self.call(self.key, "odoo_unlink", {"model": "res.partner", "ids": p.ids, "confirm": True})
        rows = self.Journal.search([("api_key_id", "=", self.key.id), ("op", "=", "unlink")])
        res = rows.with_user(self.users["user"])._mcp_undo()
        self.assertEqual(res["refusals"][0]["reason_key"], "deleted_by_other")

    def test_confirmation_pending_writes_no_journal(self):
        self.rule(op_write=True, outcome="confirm")
        self.write_call(self.key, self.partners[0], {"name": "pending"})
        self.assertFalse(self.Journal.search([("api_key_id", "=", self.key.id)]))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestGovernanceHttp(HttpCase):
    """Over the wire: the approval result, the session header, the poll tool."""

    def test_approval_over_http(self):
        self.env["mn.mcp.approval.rule"].search([]).write({"active": False})
        self.env["mn.mcp.approval.rule"].create({"name": "T http", "model_name": "res.partner", "op_write": True,
                                                 "outcome": "approver"})
        key = self.env["mn.mcp.api_key"].create({
            "name": "T gov http", "user_id": self.env.ref("base.user_admin").id, "allowed_models": "res.partner",
            "perm_read": True, "perm_write": True})
        partner = self.env["res.partner"].create({"name": "Wire"})
        headers = {"Content-Type": "application/json", "Authorization": "Bearer %s" % key.token,
                   "Mcp-Session-Id": "t-session-1"}

        def rpc(name, arguments):
            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments,
                               "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}
            return self.url_open("/mn_mcp", data=json.dumps(body), headers=headers).json()["result"]

        out = rpc("odoo_write", {"model": "res.partner", "ids": partner.ids, "values": {"name": "Wire 2"}})
        self.assertTrue(out["isError"])
        rid = out["_meta"]["mn_mcp/approval"]["request_id"]
        status = rpc("odoo_approval_status", {"request_id": rid})
        self.assertEqual(status["structuredContent"]["state"], "pending")
        self.assertEqual(partner.name, "Wire")
        session = self.env["mn.mcp.session"].search([("external_ref", "=", "t-session-1")])
        self.assertEqual(len(session), 1)
        audits = self.env["mn.mcp.audit"].search([("api_key_id", "=", key.id)])
        self.assertTrue(audits)
        self.assertEqual(audits.session_id, session)
        self.assertEqual(self.env["mn.mcp.approval.request"].browse(rid).session_id, session)
