"""Meta-tests that police the module: manifest, depends, Odoo 20 access rows, menus, views per role, engines,
markup rules, honesty wording, tool names, and the /mcp alias rule of plan D4."""
import ast
import os
import re
from unittest.mock import patch

from odoo.tests import tagged

from ..engines import core_tools as T
from .common import ROLES, McpCase

APP = "mn_mcp_server"
HERE = os.path.dirname(os.path.dirname(__file__))
DEPENDS = {"base", "web", "mail", "bus", "portal"}
#: model / controller files allowed to call .sudo() (server-side funnels: auth, audit, OAuth, portal, home).
SUDO_ALLOW = {"mcp_api_key.py", "mcp_audit.py", "mcp_connector.py", "mcp_webhook.py", "mcp_dashboard.py",
              "mcp_home.py", "mcp_demo.py", "res_config_settings.py", "mcp_oauth.py", "mcp_semantic.py",
              "mcp_engine.py", "mcp_tool.py", "mcp_playground.py", "ir_http.py", "mcp.py", "oauth.py",
              "confirm.py", "portal.py",
              # lane L3 identity
              "identity_oauth.py", "identity_idp.py",
              # lane L1 governance
              "governance_chain.py", "governance_session.py", "governance_journal.py", "governance_approval.py",
              "governance_engine.py",
              # lane L4 (agentux): bundle names past the caller's ACL, OAuth client lookup, engine funnels,
              # wizard config parameters, public server card
              "agentux_bundle.py", "agentux_key.py", "agentux_engine.py", "agentux_connect.py",
              "agentux_server_card.py",
              # lane L2 shield
              "shield_rule.py", "shield_engine.py", "shield_export.py", "shield_evidence.py",
              # lane L5 (usage): rollup under the advisory lock, budgets / tasks / events written by the engine
              "usage_day.py", "usage_budget.py", "usage_task.py", "usage_event.py", "usage_engine.py",
              # integrate (L6 glass): approval card facts, cockpit RPCs scoped by role, demo builder
              "glass_engine.py", "glass_cockpits.py", "glass_demo.py"}


def _files(sub, exts):
    for root, _dirs, files in os.walk(os.path.join(HERE, sub)):
        if "/lib" in root:
            continue
        for fn in files:
            if fn.endswith(exts):
                yield os.path.join(root, fn)


def _module_models(env):
    data = env["ir.model.data"].search([("module", "=", APP), ("model", "=", "ir.model")])
    return env["ir.model"].browse(data.mapped("res_id"))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestMeta(McpCase):

    # ------------------------------------------------------------------ manifest
    def test_manifest(self):
        with open(os.path.join(HERE, "__manifest__.py"), encoding="utf-8") as fh:
            man = ast.literal_eval(fh.read())
        self.assertEqual(man["version"], "20.0.5.0.0")
        self.assertEqual(man["license"], "LGPL-3")
        self.assertNotIn("price", man)
        self.assertNotIn("currency", man)
        self.assertEqual(set(man["depends"]), DEPENDS)
        self.assertEqual(man["author"], "Moaz Nabil")
        self.assertEqual(man["website"], "https://moaaznabil.com/en/apps/odoo-mcp-server")
        self.assertEqual(man["support"], "moaaznaabilali@gmail.com")
        self.assertTrue(man["application"])
        text = (man["name"] + man["summary"] + man["description"]).lower()
        for phrase in ("certified", "compliant", "the only", "nobody else", "paid alternatives"):
            self.assertNotIn(phrase, text)

    def test_installed_depends_exactly(self):
        mod = self.env["ir.module.module"].search([("name", "=", APP)])
        deps = set(mod.dependencies_id.mapped("name"))
        self.assertEqual(deps, DEPENDS)
        self.assertFalse([d for d in deps if d.startswith("mn_")])

    # ------------------------------------------------------------------ access
    def test_no_legacy_access_records(self):
        for model in ("ir.model.access", "ir.rule"):
            if model in self.env:
                self.assertFalse(self.env["ir.model.data"].search_count(
                    [("module", "=", APP), ("model", "=", model)]), model)

    def test_every_model_has_an_access_row(self):
        missing = []
        for model in _module_models(self.env):
            Model = self.env.get(model.model)
            if Model is None or Model._abstract or not Model._auto:
                continue
            if not self.env["ir.access"].search_count([("model_id", "=", model.id), ("group_id", "!=", False)]):
                missing.append(model.model)
        self.assertFalse(missing, missing)

    def test_manager_always_full(self):
        mg = self.env.ref("mn_mcp_server.group_mcp_manager")
        missing = []
        for model in _module_models(self.env):
            Model = self.env.get(model.model)
            if Model is None or Model._abstract or not Model._auto or not model.model.startswith("mn.mcp."):
                continue
            acl = self.env["ir.access"].search([("model_id", "=", model.id), ("group_id", "=", mg.id)])
            if not acl or not all(any(acl.mapped(f)) for f in ("for_read", "for_write", "for_create", "for_unlink")):
                missing.append(model.model)
        self.assertFalse(missing, missing)

    def test_every_company_model_has_a_company_restriction(self):
        missing = []
        for model in _module_models(self.env):
            Model = self.env.get(model.model)
            if Model is None or Model._abstract or Model._transient or not Model._auto:
                continue
            if "company_id" not in Model._fields or not model.model.startswith("mn.mcp."):
                continue
            rows = self.env["ir.access"].search([("model_id", "=", model.id), ("group_id", "=", False)])
            if not any("company_ids" in (r.domain or "") for r in rows):
                missing.append(model.model)
        self.assertFalse(missing, missing)

    def test_groups_and_admin(self):
        admin = self.env.ref("base.user_admin")
        self.assertTrue(admin.has_group("mn_mcp_server.group_mcp_manager"))
        for role in ROLES:
            self.assertTrue(self.env.ref("mn_mcp_server.group_mcp_%s" % role).privilege_id)
        self.assertTrue(self.users["approver"].has_group("mn_mcp_server.group_mcp_user"))
        self.assertTrue(self.users["manager"].has_group("mn_mcp_server.group_mcp_auditor"))
        self.assertFalse(self.users["auditor"].has_group("mn_mcp_server.group_mcp_manager"))

    def test_user_sees_only_own_keys(self):
        mine = self.key_for(self.users["user"])
        other = self.key_for(self.users["approver"])
        Key = self.env["mn.mcp.api_key"].with_user(self.users["user"])
        self.assertIn(mine, Key.search([]))
        self.assertNotIn(other, Key.search([]))
        self.assertIn(other, self.env["mn.mcp.api_key"].with_user(self.users["auditor"]).search([]))

    def test_auditor_cannot_read_tokens(self):
        key = self.key_for(self.users["user"])
        names = self.env["mn.mcp.api_key"].with_user(self.users["auditor"]).fields_get().keys()
        self.assertNotIn("token", names)
        self.assertIn("token", self.env["mn.mcp.api_key"].with_user(self.users["user"]).fields_get().keys())
        self.assertTrue(key.token)

    # ------------------------------------------------------------------ menus and views
    def test_every_menu_leaf_has_groups(self):
        data = self.env["ir.model.data"].search([("module", "=", APP), ("model", "=", "ir.ui.menu")])
        bad = [m.complete_name for m in self.env["ir.ui.menu"].browse(data.mapped("res_id"))
               if m.action and not m.group_ids]
        self.assertFalse(bad, bad)

    def test_every_role_sees_the_app(self):
        root = self.env.ref("mn_mcp_server.menu_root")
        self.env.transaction.invalidate_ormcache()
        for role in ROLES:
            self.assertIn(root.id, self.env["ir.ui.menu"].with_user(self.users[role])._visible_menu_ids(), role)

    def test_root_opens_home(self):
        root = self.env.ref("mn_mcp_server.menu_root")
        self.assertEqual(root.action.tag, "mn_mcp_home")

    def test_every_action_view_loads_for_each_role(self):
        data = self.env["ir.model.data"].search([("module", "=", APP), ("model", "=", "ir.ui.menu")])
        menus = self.env["ir.ui.menu"].browse(data.mapped("res_id")).filtered(
            lambda m: m.action and m.action._name == "ir.actions.act_window")
        problems = []
        self.env.transaction.invalidate_ormcache()
        for role in ROLES:
            user = self.users[role]
            visible = self.env["ir.ui.menu"].with_user(user)._visible_menu_ids()
            for menu in menus.filtered(lambda m: m.id in visible):
                action = menu.action
                Model = self.env[action.res_model].with_user(user)
                for mode in (action.view_mode or "list").split(","):
                    mode = mode.strip()
                    if mode not in ("list", "form", "kanban", "search"):
                        continue
                    try:
                        Model.get_views([(False, mode), (False, "search")])
                    except Exception as exc:  # noqa: BLE001 - collect every problem, report once
                        problems.append("%s %s %s: %s" % (role, action.res_model, mode, str(exc).splitlines()[0]))
                if action.res_model == "res.config.settings":
                    continue
                names = [n for n, f in Model._fields.items()
                         if action.res_model.startswith("mn.mcp.") and not f.inherited
                         and Model._has_field_access(f, "read")]
                try:
                    with self.env.cr.savepoint():
                        Model.search_read([], limit=5, fields=names or ["display_name"])
                except Exception as exc:  # noqa: BLE001
                    problems.append("%s %s: %s" % (role, action.res_model, str(exc).splitlines()[0]))
        self.assertFalse(sorted(set(problems)), "\n".join(sorted(set(problems))))

    def test_home_and_monitor_for_each_role(self):
        for role in ROLES:
            Home = self.env["mn.mcp.home"].with_user(self.users[role])
            home = Home.get_home()
            self.assertIn("{", home["headline"], role)
            self.assertEqual(len(home["series"]), 30)
            mon = Home.get_monitor()
            self.assertEqual(len(mon["series"]), 24)
            self.assertTrue(mon["readings"])

    # ------------------------------------------------------------------ code rules
    def test_engines_have_no_odoo_import(self):
        here = os.path.join(HERE, "engines")
        for fn in os.listdir(here):
            if fn.endswith(".py"):
                with open(os.path.join(here, fn), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertNotIn("from odoo", text, fn)
                self.assertNotIn("import odoo", text, fn)
        with open(os.path.join(here, "__init__.py"), encoding="utf-8") as fh:
            self.assertFalse(fh.read().strip(), "engines/__init__.py stays empty")

    def test_sudo_only_in_allowed_files(self):
        bad = []
        for path in list(_files("models", (".py",))) + list(_files("controllers", (".py",))):
            fn = os.path.basename(path)
            if fn not in SUDO_ALLOW and fn != "__init__.py":
                with open(path, encoding="utf-8") as fh:
                    if ".sudo(" in fh.read():
                        bad.append(fn)
        self.assertFalse(bad, bad)

    def test_markup_rules(self):
        """Owl 3 / QWeb: t-out only (no t-raw / t-esc), no Font Awesome class anywhere."""
        bad = []
        for path in list(_files("views", (".xml",))) + list(_files("static/src", (".xml", ".js"))) + list(
                _files("data", (".xml",))) + list(_files("demo", (".xml",))):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            for pat in (r"\bt-raw=", r"\bt-esc=", r"\bfa fa-", r"\bfa-[a-z]"):
                if re.search(pat, text):
                    bad.append("%s: %s" % (os.path.relpath(path, HERE), pat))
        self.assertFalse(bad, bad)

    def test_colours_only_in_tokens(self):
        bad = []
        for path in list(_files("static/src", (".scss", ".xml", ".js"))) + list(_files("views", (".xml",))):
            if path.endswith("_tokens.scss"):
                continue
            with open(path, encoding="utf-8") as fh:
                if re.search(r"(?<![&\w])#[0-9a-fA-F]{6}\b|(?<![&\w])#[0-9a-fA-F]{3}\b(?![0-9a-zA-Z])", fh.read()):
                    bad.append(os.path.relpath(path, HERE))
        self.assertFalse(bad, bad)

    def test_every_list_and_form_is_scoped(self):
        bad = []
        for path in _files("views", (".xml",)):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            for tag in re.findall(r"<(?:list|form)\b[^>]*>", text):
                if "o_mcp_list" not in tag and "o_mcp_form" not in tag and 'method="post"' not in tag \
                        and "method=\"post\"" not in tag:
                    bad.append("%s: %s" % (os.path.basename(path), tag[:60]))
        self.assertFalse(bad, bad)

    def test_honesty_wording(self):
        bad = []
        for path in list(_files("views", (".xml",))) + list(_files("data", (".xml",))) + list(
                _files("demo", (".xml",))) + list(_files("static/src", (".xml", ".js"))) + list(
                _files("i18n", (".po", ".pot"))) + list(_files("static/description", (".html",))) + [
                os.path.join(HERE, "__manifest__.py")]:
            with open(path, encoding="utf-8") as fh:
                text = fh.read().lower()
            for word in (r"\bcertified\b", r"\bcompliant\b", r"\bthe only\b", r"\bnobody else\b"):
                if re.search(word, text):
                    bad.append("%s: %s" % (os.path.relpath(path, HERE), word))
        self.assertFalse(bad, bad)

    def test_no_phone_numbers(self):
        bad = []
        for path in list(_files("data", (".xml",))) + list(_files("demo", (".xml",))) + list(
                _files("views", (".xml",))) + [os.path.join(HERE, "__manifest__.py")]:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if re.search(r"\+\d[\d\s\-]{7,}", text) or re.search(r'name="(phone|mobile)"', text):
                bad.append(os.path.relpath(path, HERE))
        self.assertFalse(bad, bad)

    def test_tool_names_match_the_spec_pattern(self):
        tools = self.env["mn.mcp.engine"].tools_list({}).get("tools")
        self.assertTrue(tools)
        bad = [t["name"] for t in tools if not T.TOOL_NAME_RE.match(t["name"])]
        self.assertFalse(bad, bad)
        for tool in tools:
            self.assertIn("inputSchema", tool)
            self.assertIn("annotations", tool)

    # ------------------------------------------------------------------ plan D4
    def _rule_urls(self):
        return {rule.rule for rule in self.env["ir.http"].routing_map().iter_rules()}

    def test_alias_routes_present_without_native(self):
        self.env.transaction.invalidate_ormcache("routing")
        urls = self._rule_urls()
        self.assertIn("/mn_mcp", urls)
        self.assertIn("/mcp", urls)
        self.assertIn("/.well-known/oauth-protected-resource/mn_mcp", urls)
        self.assertIn("/.well-known/oauth-protected-resource", urls)

    def test_no_mcp_root_route_when_native_present(self):
        IrHttp = type(self.env["ir.http"])
        try:
            with patch.object(IrHttp, "_mcp_native_present", lambda self, pairs=None: True):
                self.env.transaction.invalidate_ormcache("routing")
                urls = self._rule_urls()
                self.assertIn("/mn_mcp", urls)
                self.assertIn("/mn_mcp/oauth/token", urls)
                self.assertIn("/.well-known/oauth-authorization-server/mn_mcp", urls)
                for alias in T.ALIAS_URLS:
                    self.assertNotIn(alias, urls, alias)
        finally:
            self.env.transaction.invalidate_ormcache("routing")
        self.assertIn("/mcp", self._rule_urls())

    def test_native_module_detection_by_name(self):
        """A configured native module name that is installed counts as native present (no name is hard-coded)."""
        Http = self.env["ir.http"]
        self.assertFalse(Http._mcp_native_present(pairs=[]))
        self.env["ir.config_parameter"].sudo().set_str("mn_mcp.native_modules", "base")
        self.assertTrue(Http._mcp_native_present(pairs=[]))
        self.env["ir.config_parameter"].sudo().set_str("mn_mcp.native_modules", "no_such_module_x")
        self.assertFalse(Http._mcp_native_present(pairs=[]))
