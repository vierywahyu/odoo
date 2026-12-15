"""Pure engine engines/redact.py (lane L2 shield): unit tests with hand-computed values."""
import copy
import hashlib
import os

from odoo.tests import BaseCase, tagged

from ..engines import redact as R

def with_luhn(prefix):
    for d in "0123456789":
        if R.luhn_ok(prefix + d):
            return prefix + d


SA_ID = with_luhn("108765432")
IBAN_SA = "SA03 8000 0000 6080 1016 7519"
CARD = "4111 1111 1111 1111"


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestChecks(BaseCase):
    def test_luhn_and_iban(self):
        self.assertTrue(R.luhn_ok("4111111111111111"))
        self.assertFalse(R.luhn_ok("4111111111111112"))
        self.assertTrue(R.iban_ok(IBAN_SA))
        self.assertTrue(R.iban_ok("GB82 WEST 1234 5698 7654 32"))
        self.assertFalse(R.iban_ok("GB82 WEST 1234 5698 7654 33"))
        self.assertFalse(R.iban_ok("SA03 8000 0000 6080 1016 751"))  # wrong length for SA

    def test_national_ids(self):
        self.assertTrue(R.sa_id_ok(SA_ID))
        self.assertFalse(R.sa_id_ok("3" + SA_ID[1:]))
        self.assertTrue(R.eg_id_ok("29001011234567"))
        self.assertFalse(R.eg_id_ok("29013011234567"))  # month 13
        self.assertFalse(R.eg_id_ok("19001011234567"))  # century 1
        self.assertTrue(R.ae_id_ok("784199012345671"))


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestPatterns(BaseCase):
    def one(self, key, text, action="mask"):
        return R.redact_value(text, [{"pattern": key, "action": action}])

    def test_each_builtin(self):
        cases = {
            "iban": "Pay to %s today" % IBAN_SA,
            "card": "Card %s exp 12/28" % CARD,
            "email": "Write to sara.k@client-co.com.sa please",
            "phone": "Call +966 50 123 4567 or 00201012345678",
            "sa_national_id": "Iqama %s on file" % SA_ID,
            "ae_emirates_id": "EID 784-1990-1234567-1 scanned",
            "eg_national_id": "National ID 29001011234567 verified",
            "ip": "Login from 192.168.10.4 and 2001:db8::1",
        }
        for key, text in cases.items():
            new, hits = self.one(key, text)
            self.assertTrue(hits, key)
            self.assertIn(R.MASK, new, key)
            self.assertNotEqual(new, text, key)

    def test_mask_keeps_last_four(self):
        new, _ = self.one("card", "Card %s" % CARD)
        self.assertEqual(new, "Card •••• 1111")
        new, _ = self.one("iban", "IBAN %s." % IBAN_SA)
        self.assertEqual(new, "IBAN •••• 7519.")

    def test_invalid_checksums_survive(self):
        for key, text in (("card", "Card 4111 1111 1111 1112"), ("iban", "IBAN SA03 8000 0000 6080 1016 7518"),
                          ("sa_national_id", "id " + SA_ID[:-1] + str((int(SA_ID[-1]) + 1) % 10))):
            new, hits = self.one(key, text)
            self.assertEqual((new, hits), (text, []), key)

    def test_iban_greedy_trailing_word(self):
        new, hits = self.one("iban", "IBAN %s AND ref" % IBAN_SA)
        self.assertEqual(new, "IBAN •••• 7519 AND ref")
        self.assertEqual(len(hits), 1)

    def test_dates_refs_times_not_phones(self):
        text = "On 2026-12-06 at 12:30:45 invoice INV/2026/00012 qty 1500 total 12,450.00 PO 00012"
        new, hits = R.redact_value(text, R.default_rules())
        self.assertEqual((new, hits), (text, []))

    def test_arabic_indic_digits(self):
        new, hits = self.one("phone", "جوال ٠٥٠١٢٣٤٥٦٧")
        self.assertEqual(new, "جوال •••• 4567")
        self.assertEqual(hits[0]["sha256"], hashlib.sha256(b"0501234567").hexdigest())
        new, hits = self.one("sa_national_id", "هوية " + SA_ID.translate({ord(c): 0x0660 + int(c) for c in "0123456789"}))
        self.assertEqual(len(hits), 1)

    def test_overlap_masked_once(self):
        text = "IBAN %s card %s id 29001011234567 phone +971 50 123 4567" % (IBAN_SA, CARD)
        new, hits = R.redact_value(text, R.default_rules())
        self.assertEqual(sorted(h["pattern"] for h in hits),
                         ["card", "eg_national_id", "iban", "phone"])
        self.assertEqual(new.count(R.MASK), 4)


@tagged("post_install", "-at_install", "mn_mcp_server")
class TestWalkAndActions(BaseCase):
    DATA = {
        "partner": {"name": "Acme", "email": "ops@acme.com", "vat": 300123456700003, "bank": IBAN_SA},
        "lines": [{"note": "call +966 50 123 4567"}, "card " + CARD],
        "tuple": ("x", "ops@acme.com"),
        "active": True, "amount": 125.5, "nothing": None,
    }

    def test_nested_mask_and_no_mutation(self):
        before = copy.deepcopy(self.DATA)
        new, hits = R.redact_value(self.DATA, R.default_rules())
        self.assertEqual(self.DATA, before)
        self.assertEqual(new["partner"]["bank"], "•••• 7519")
        self.assertEqual(new["lines"][0]["note"], "call •••• 4567")
        self.assertEqual(new["lines"][1], "card •••• 1111")
        self.assertIsInstance(new["tuple"], tuple)
        self.assertEqual(new["partner"]["vat"], 300123456700003)  # numbers untouched by global rules
        self.assertEqual((new["active"], new["amount"], new["nothing"]), (True, 125.5, None))
        paths = {h["path"] for h in hits}
        self.assertIn("partner.bank", paths)
        self.assertIn("lines[0].note", paths)
        self.assertIn("tuple[1]", paths)

    def test_hits_never_carry_raw_value(self):
        _new, hits = R.redact_value(self.DATA, R.default_rules("flag"))
        blob = repr(hits)
        for raw in ("ops@acme.com", "4111", "6080", "123 4567"):
            self.assertNotIn(raw, blob)
        self.assertTrue(all(set(h) == {"rule", "pattern", "action", "path", "sha256"} for h in hits))
        self.assertIn(hashlib.sha256(b"ops@acme.com").hexdigest(), {h["sha256"] for h in hits})

    def test_flag_leaves_value(self):
        new, hits = R.redact_value(self.DATA, R.default_rules("flag"))
        self.assertEqual(new, self.DATA)
        self.assertTrue(hits)

    def test_drop_in_free_text(self):
        new, _ = R.redact_value({"note": "mail ops@acme.com now"}, [{"pattern": "email", "action": "drop"}])
        self.assertEqual(new, {"note": "mail [redacted] now"})

    def test_field_scoped_drop_removes_key(self):
        rules = [{"name": "no_vat", "fields": ["VAT", "email"], "action": "drop"}]
        new, hits = R.redact_value(self.DATA, rules)
        self.assertNotIn("vat", new["partner"])
        self.assertNotIn("email", new["partner"])
        self.assertEqual(new["partner"]["name"], "Acme")
        self.assertEqual(new["tuple"][1], "ops@acme.com")  # not under a scoped key
        self.assertEqual({h["path"] for h in hits}, {"partner.vat", "partner.email"})

    def test_field_scoped_mask_on_number(self):
        new, hits = R.redact_value(self.DATA, [{"fields": ["vat"], "action": "mask"}])
        self.assertEqual(new["partner"]["vat"], "•••• 0003")
        self.assertEqual(hits[0]["sha256"], hashlib.sha256(b"300123456700003").hexdigest())

    def test_field_scoped_pattern(self):
        rules = [{"pattern": "email", "fields": ["email"], "action": "mask"}]
        new, _ = R.redact_value({"email": "a.person@x.org", "note": "b.person@x.org"}, rules)
        self.assertEqual(new, {"email": "•••• xorg", "note": "b.person@x.org"})

    def test_custom_regex(self):
        rules = [{"name": "project_code", "regex": r"PRJ-\d{6}", "action": "mask"}]
        new, hits = R.redact_value(["see PRJ-123456 and PRJ-12"], rules)
        self.assertEqual(new, ["see •••• 3456 and PRJ-12"])
        self.assertEqual(hits[0]["rule"], "project_code")

    def test_field_drop_beats_global_patterns(self):
        rules = R.default_rules() + [{"name": "no_notes", "fields": ["note"], "action": "drop"}]
        new, hits = R.redact_value({"note": "IBAN %s and secret plans" % IBAN_SA, "ref": "x"}, rules)
        self.assertEqual(new, {"ref": "x"})
        self.assertEqual([h["rule"] for h in hits], ["no_notes"])

    def test_flag_never_shields_a_mask(self):
        rules = R.default_rules("flag") + [{"name": "mask_email", "pattern": "email", "action": "mask"}]
        new, hits = R.redact_value("mail ops@acme.com", rules)
        self.assertEqual(new, "mail \u2022\u2022\u2022\u2022 ecom")
        self.assertEqual(sorted(h["action"] for h in hits), ["flag", "mask"])

    def test_drop_beats_mask_on_overlap(self):
        rules = [{"pattern": "card", "action": "mask"}, {"name": "drop_digits", "regex": r"\d[\d ]{12,}\d",
                                                         "action": "drop"}]
        new, _ = R.redact_value("card %s" % CARD, rules)
        self.assertEqual(new, "card [redacted]")

    def test_bad_rules(self):
        for bad in ({"pattern": "ssn"}, {"pattern": "email", "action": "burn"}, {"action": "mask"},
                    {"pattern": "email", "regex": "x"}):
            with self.assertRaises(ValueError):
                R.redact_value("x", [bad])


