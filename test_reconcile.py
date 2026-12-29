import unittest
from pathlib import Path

from reconcile import parse_amount_to_cents, reconcile_csv

SAMPLES = Path(__file__).parent / "samples"


class TestIntegerCentParsing(unittest.TestCase):
    def test_us_uk_standard(self) -> None:
        self.assertEqual(parse_amount_to_cents("$1,234.56"), 123456)
        self.assertEqual(parse_amount_to_cents("-89.99"), -8999)
        self.assertEqual(parse_amount_to_cents("(45.00)"), -4500)

    def test_indian_lakh_and_dr_cr(self) -> None:
        self.assertEqual(parse_amount_to_cents("12,34,567.89"), 123456789)
        self.assertEqual(parse_amount_to_cents("1,25,000.00 CR"), 12500000)
        self.assertEqual(parse_amount_to_cents("1,25,000.00 DR"), -12500000)

    def test_european_decimal_comma(self) -> None:
        self.assertEqual(parse_amount_to_cents("1.234,56"), 123456)
        self.assertEqual(parse_amount_to_cents("-84,56"), -8456)
        self.assertEqual(parse_amount_to_cents("EUR 2.500,00"), 250000)


class TestReconciliationFixtures(unittest.TestCase):
    def test_us_checking_verified_passes(self) -> None:
        r = reconcile_csv(SAMPLES / "us_checking_verified.csv")
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.row_count, 6)
        self.assertEqual(r.statement_diff_cents, 0)
        self.assertEqual(r.running_balance_checked, 6)
        self.assertEqual(r.running_balance_mismatches, [])

    def test_penny_trap_caught_exact_one_cent(self) -> None:
        r = reconcile_csv(SAMPLES / "us_checking_penny_trap.csv")
        self.assertEqual(r.status, "MISMATCH")
        self.assertEqual(r.statement_diff_cents, -1)
        self.assertEqual(len(r.running_balance_mismatches), 1)
        self.assertEqual(r.running_balance_mismatches[0].row_number, 5)
        self.assertEqual(r.running_balance_mismatches[0].diff_cents, -1)

    def test_sign_flip_trap_caught(self) -> None:
        r = reconcile_csv(SAMPLES / "sign_flip_trap.csv")
        self.assertEqual(r.status, "MISMATCH")
        self.assertEqual(r.statement_diff_cents, -240000)
        self.assertEqual(len(r.running_balance_mismatches), 1)
        self.assertEqual(r.running_balance_mismatches[0].row_number, 4)
        self.assertEqual(r.running_balance_mismatches[0].diff_cents, -240000)

    def test_indian_lakh_passes(self) -> None:
        r = reconcile_csv(SAMPLES / "india_lakh_hdfc_style.csv")
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.opening_cents, 123456789)
        self.assertEqual(r.closing_cents, 130000000)
        self.assertEqual(r.statement_diff_cents, 0)
        self.assertEqual(r.running_balance_checked, 3)

    def test_european_decimal_comma_and_formula_injection(self) -> None:
        r = reconcile_csv(SAMPLES / "eu_decimal_comma.csv", check_csv_safety=True)
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.statement_diff_cents, 0)
        self.assertEqual(len(r.csv_formula_warnings), 2)
        self.assertEqual(r.csv_formula_warnings[0].row_number, 3)
        self.assertEqual(r.csv_formula_warnings[1].row_number, 4)


if __name__ == "__main__":
    unittest.main()
