import csv
import io
import unittest
from pathlib import Path

from ofx2csv import parse_ofx, parse_ofx_amount_cents, render_csv


SAMPLES = Path(__file__).parent / "samples"


class TestOfx2Csv(unittest.TestCase):
    def test_amount_parsing_edge_cases(self) -> None:
        self.assertEqual(parse_ofx_amount_cents("-00000000001500.0000"), -150000)
        self.assertEqual(parse_ofx_amount_cents("+00000000000115.8331"), 11583)
        self.assertEqual(parse_ofx_amount_cents("-200,50"), -20050)
        self.assertEqual(parse_ofx_amount_cents("1.800,25"), 180025)
        self.assertEqual(parse_ofx_amount_cents("111"), 11100)
        self.assertIsNone(parse_ofx_amount_cents(""))

    def test_sgml_qfx_cdata_prefix_dedup_and_formula_safety(self) -> None:
        raw = (SAMPLES / "sample_us_checking.qfx").read_text(encoding="utf-8")
        res = parse_ofx(raw)
        self.assertEqual(res.statement_type, "bank_account")
        self.assertEqual(res.currency, "USD")
        self.assertEqual(res.account_id, "44001234")
        self.assertEqual(res.closing_cents, 643851)
        self.assertEqual(len(res.transactions), 3)

        # Prefix dedup: NAME is a prefix of MEMO -> keep MEMO cleanly
        self.assertEqual(res.transactions[0].description, "ACME CORP PAYROLL DIRECT DEPOSIT JAN")
        self.assertEqual(res.transactions[0].amount_cents, 350000)

        # CDATA stripped + numeric XML entity decoded
        self.assertEqual(res.transactions[1].description, "JOE'S COFFEE ROASTERS — SAN FRANCISCO CA")
        self.assertNotIn("CDATA", res.transactions[1].description)
        self.assertEqual(res.transactions[1].amount_cents, -4250)

        # CSV export neutralizes '=' formula prefix while keeping numeric minus signs intact
        csv_text = render_csv(res, include_bom=True, sanitize_formulas=True)
        self.assertTrue(csv_text.startswith("\ufeffDate,Description,Debit,Credit,Amount,Type,FITID"))
        rows = list(csv.reader(io.StringIO(csv_text.lstrip("\ufeff"))))
        self.assertEqual(len(rows), 4)
        self.assertTrue(rows[3][1].startswith("'=HYPERLINK("))
        self.assertEqual(rows[3][4], "-18.99")

    def test_multi_account_four_decimal_and_eu_comma(self) -> None:
        raw = (SAMPLES / "sample_multi_account_eu_fidelity.ofx").read_text(encoding="utf-8")
        res = parse_ofx(raw)
        self.assertEqual(len(res.transactions), 3)
        self.assertEqual(res.transactions[0].account, "CASH-001")
        self.assertEqual(res.transactions[0].amount_cents, -150000)
        self.assertEqual(res.transactions[0].description, "CHECK #1042")
        self.assertEqual(res.transactions[1].amount_cents, 11583)
        self.assertEqual(res.transactions[2].account, "EUR-9901")
        self.assertEqual(res.transactions[2].currency, "EUR")
        self.assertEqual(res.transactions[2].amount_cents, -20050)
        self.assertEqual(res.account_balances["EUR-9901"], 180025)

        csv_text = render_csv(res, include_bom=False)
        rows = list(csv.reader(io.StringIO(csv_text)))
        self.assertIn("Account", rows[0])
        self.assertIn("Currency", rows[0])
        self.assertEqual(rows[3][-2:], ["EUR-9901", "EUR"])


if __name__ == "__main__":
    unittest.main()
