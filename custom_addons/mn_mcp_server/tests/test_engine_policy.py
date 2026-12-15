"""Engine tests (pure, no Odoo record): engines/policy.py, hand-computed values (lane L1 governance)."""
from odoo.tests import BaseCase, tagged

from ..engines import policy


def rule(**kw):
    base = {"id": 1, "sequence": 10, "model": "*", "operations": set(), "min_count": None,
            "amount_field": None, "min_amount": None, "company_ids": [], "team_ids": [],
            "outcome": "allow", "approver_user_ids": [], "approver_group_ids": [],
            "expiry_minutes": None}
    base.update(kw)
    return base


def call(**kw):
    base = {"model": "account.move", "operation": "write", "count": 1, "company_id": 1,
            "user_id": 7, "user_team_ids": []}
    base.update(kw)
    return base


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestDecide(BaseCase):
    def test_default_when_no_rule(self):
        d = policy.decide([], call())
        self.assertEqual(d.outcome, "allow")
        self.assertIsNone(d.rule_id)
        self.assertEqual(d.reason["key"], "no_rule_default")
        d = policy.decide([], call(), default="confirm")
        self.assertEqual(d.outcome, "confirm")
        self.assertEqual(d.expiry_minutes, policy.DEFAULT_EXPIRY_MINUTES)

    def test_wildcard_model(self):
        rules = [rule(id=1, model="*", operations={"unlink"}, outcome="deny")]
        self.assertEqual(policy.decide(rules, call(model="res.partner", operation="unlink")).outcome, "deny")
        self.assertEqual(policy.decide(rules, call(model="res.partner", operation="write")).outcome, "allow")

    def test_specific_model_only(self):
        rules = [rule(model="sale.order", outcome="confirm")]
        self.assertEqual(policy.decide(rules, call(model="sale.order")).outcome, "confirm")
        self.assertEqual(policy.decide(rules, call(model="purchase.order")).outcome, "allow")

    def test_sequence_ordering_first_wins(self):
        rules = [rule(id=1, sequence=20, outcome="deny"), rule(id=2, sequence=5, outcome="allow")]
        d = policy.decide(rules, call())
        self.assertEqual((d.outcome, d.rule_id), ("allow", 2))

    def test_same_sequence_strictest_wins(self):
        rules = [rule(id=1, outcome="allow"), rule(id=2, outcome="confirm"),
                 rule(id=3, outcome="approver", approver_user_ids=[9]), rule(id=4, outcome="deny")]
        self.assertEqual(policy.decide(rules, call()).rule_id, 4)
        self.assertEqual(policy.decide(rules[:3], call()).outcome, "approver")
        self.assertEqual(policy.decide(rules[:2], call()).outcome, "confirm")

    def test_amount_threshold_max(self):
        rules = [rule(amount_field="amount_total", min_amount=10000, outcome="approver",
                      approver_user_ids=[9], expiry_minutes=30)]
        d = policy.decide(rules, call(amounts=[500.0, 12000.0]))
        self.assertEqual(d.outcome, "approver")
        self.assertEqual(d.expiry_minutes, 30)
        self.assertEqual(d.reason["params"]["amount"], 12000.0)
        self.assertEqual(policy.decide(rules, call(amounts=[500.0, 9999.99])).outcome, "allow")
        self.assertEqual(policy.decide(rules, call(amounts=[10000.0])).outcome, "approver")

    def test_amount_threshold_sum_mode(self):
        rules = [rule(amount_field="amount_total", min_amount=1000, amount_mode="sum", outcome="deny")]
        self.assertEqual(policy.decide(rules, call(amounts=[600, 600])).outcome, "deny")
        self.assertEqual(policy.decide(rules, call(amounts=[600, 300])).outcome, "allow")

    def test_amount_unknown_fails_closed_empty_does_not_match(self):
        rules = [rule(amount_field="amount_total", min_amount=100, outcome="deny")]
        d = policy.decide(rules, call())
        self.assertEqual(d.outcome, "deny")
        self.assertTrue(d.reason["params"]["amount_unknown"])
        self.assertEqual(policy.decide(rules, call(amounts=[])).outcome, "allow")

    def test_count_threshold(self):
        rules = [rule(min_count=50, operations={"write"}, outcome="confirm")]
        self.assertEqual(policy.decide(rules, call(count=49)).outcome, "allow")
        d = policy.decide(rules, call(count=50))
        self.assertEqual(d.outcome, "confirm")
        self.assertEqual(d.reason["params"]["min_count"], 50)

    def test_company_and_team_scope(self):
        rules = [rule(company_ids=[2], outcome="deny"), rule(id=2, team_ids=[5], outcome="confirm")]
        self.assertEqual(policy.decide(rules, call(company_id=2)).outcome, "deny")
        self.assertEqual(policy.decide(rules, call(company_id=1, user_team_ids=[5, 6])).outcome, "confirm")
        self.assertEqual(policy.decide(rules, call(company_id=1, user_team_ids=[6])).outcome, "allow")

    def test_approver_excludes_requester(self):
        rules = [rule(outcome="approver", approver_user_ids=[7, 9])]
        d = policy.decide(rules, call(user_id=7))
        self.assertEqual(d.approvers["user_ids"], [9])

    def test_only_self_approver_denies(self):
        rules = [rule(outcome="approver", approver_user_ids=[7])]
        d = policy.decide(rules, call(user_id=7))
        self.assertEqual(d.outcome, "deny")
        self.assertEqual(d.reason["key"], "approver_none_available")

    def test_allow_has_no_expiry_and_reason_key_stable(self):
        d = policy.decide([rule(id=3, outcome="allow")], call())
        self.assertIsNone(d.expiry_minutes)
        self.assertEqual(d.reason["key"], "rule_allow")
        self.assertEqual(d.as_dict()["rule_id"], 3)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestCanDecide(BaseCase):
    def test_no_self_approval_even_if_listed_or_in_group(self):
        self.assertEqual(policy.can_decide(7, 7, [7], True), (False, "self_approval_forbidden"))

    def test_listed_user_and_group_member(self):
        self.assertEqual(policy.can_decide(7, 9, [9], False), (True, "approver_ok"))
        self.assertEqual(policy.can_decide(7, 8, [9], True), (True, "approver_ok"))
        self.assertEqual(policy.can_decide(7, 8, [9], False), (False, "not_an_approver"))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestDigestAndExpiry(BaseCase):
    def test_digest_stable_across_key_order(self):
        a = policy.args_digest("odoo_write", {"model": "res.partner", "ids": [1, 2],
                                              "values": {"name": "A", "x": 1.5}})
        b = policy.args_digest("odoo_write", {"values": {"x": 1.5, "name": "A"},
                                              "ids": [1, 2], "model": "res.partner"})
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)

    def test_digest_differs_on_value_tool_and_list_order(self):
        base = policy.args_digest("t", {"ids": [1, 2]})
        self.assertNotEqual(base, policy.args_digest("t", {"ids": [2, 1]}))
        self.assertNotEqual(base, policy.args_digest("u", {"ids": [1, 2]}))
        self.assertNotEqual(base, policy.args_digest("t", {"ids": [1, 3]}))

    def test_digest_float_int_and_unicode(self):
        self.assertEqual(policy.args_digest("t", {"q": 1.0}), policy.args_digest("t", {"q": 1}))
        self.assertEqual(policy.canonical_json({"b": 0.1, "a": "عميل"}), '{"a":"عميل","b":0.1}')
        with self.assertRaises(ValueError):
            policy.args_digest("t", {"q": float("nan")})

    def test_is_expired(self):
        self.assertFalse(policy.is_expired(1000, 10, 1000 + 599))
        self.assertTrue(policy.is_expired(1000, 10, 1000 + 600))
        self.assertFalse(policy.is_expired(1000, None, 10 ** 9))
        self.assertTrue(policy.is_expired(1000, 0, 1000))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestFoundationSkeleton(BaseCase):
    def test_str_first_argument_keeps_the_foundation_contract(self):
        rules = [{"id": 1, "sequence": 10, "model": "res.partner", "ops": "w", "min_count": 50, "outcome": "deny"}]
        self.assertEqual(policy.decide("w", "res.partner", 60, rules)["outcome"], "deny")
        self.assertEqual(policy.decide("w", "res.partner", 3, rules, confirm=True)["reason"], "confirm_guard")
