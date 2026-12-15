"""Shared fixtures of the mn_mcp_server 20.0 tests. Tests never rely on demo records: every fixture is created here.

``McpCase`` (TransactionCase): ``users[role]`` (one internal user per role: user, approver, auditor, manager),
``key_for(user, **vals)`` (an active key on res.partner). ``register_report_fixture(models, fn)``: ``fn(case)``
returns a record for a report test; never patch TestMeta.
"""
from odoo.tests import TransactionCase, new_test_user

from ..engines import core_tools as T

REPORT_FIXTURES = {}
ROLES = T.ROLES
G = "mn_mcp_server.group_mcp_%s"


def register_report_fixture(models, fn):
    for model in ([models] if isinstance(models, str) else models):
        REPORT_FIXTURES[model] = fn


class McpCase(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env = cls.env(context=dict(cls.env.context, tracking_disable=True, mail_notrack=True,
                                       mail_create_nolog=True, no_reset_password=True))
        cls.users = {}
        for role in ROLES:
            cls.users[role] = new_test_user(
                cls.env, login="t.mcp.%s" % role, name="T MCP %s" % role.title(),
                groups="base.group_user,base.group_partner_manager," + G % role)

    @classmethod
    def key_for(cls, user, **vals):
        data = {"name": "T key %s" % user.login, "user_id": user.id, "allowed_models": "res.partner",
                "perm_read": True}
        data.update(vals)
        return cls.env["mn.mcp.api_key"].sudo().create(data)
