import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path

from ofx2csv import (
    build_csv_rows,
    decode_ofx_bytes,
    is_formula_injection_risk,
    main,
    neutralize_csv_formula,
    parse_ofx_amount,
    parse_ofx_bytes,
    parse_ofx_date,
    parse_ofx_file,
    parse_ofx_text,
    write_csv_from_ofx,
)

SAMPLES = Path(__file__).parent / "samples"


class TestOfxParsingPrimitives(unittest.TestCase):
    def test_date_parsing_and_validation(self) -> None:
        self.assertEqual(parse_ofx_date("20251229120000[-5:EST]"), ("2025-12-29", True))
        self.assertEqual(parse_ofx_date("20260103"), ("2026-01-03", True))
        self.assertEqual(parse_ofx_date("20240229000000.000[0:GMT]"), ("2024-02-29", True))
        # Non-leap Feb 29 must be rejected
        self.assertEqual(parse_ofx_date("20250229120000[-5:EST]"), ("20250229120000[-5:EST]", False))
        self.assertEqual(parse_ofx_date("20251301"), ("20251301", False))

    def test_amount_parsing_exact_decimal(self) -> None:
        self.assertEqual(parse_ofx_amount("-00000000001500.0000"), (Decimal("-1500"), -150000))
        self.assertEqual(parse_ofx_amount("-200,00"), (Decimal("-200"), -20000))
        self.assertEqual(parse_ofx_amount("1.234,56"), (Decimal("1234.56"), 123456))
        self.assertEqual(parse_ofx_amount("1,234.56"), (Decimal("1234.56"), 123456))
        # US thousands without decimals vs 4-decimal comma values
        self.assertEqual(parse_ofx_amount("1,234"), (Decimal("1234.00"), 123400))
        self.assertEqual(parse_ofx_amount("1,0000"), (Decimal("1.00"), 100))
        self.assertEqual(parse_ofx_amount("1,2345"), (Decimal("1.2345"), None))
        # Sub-cent precision preserved as Decimal with cents=None (never silently truncated)
        dec, cents = parse_ofx_amount("+00000000000115.8331")
        self.assertEqual(dec, Decimal("115.8331"))
        self.assertIsNone(cents)
        # Arbitrary precision independent of Decimal context (28+ digits)
        dec_tiny, cents_tiny = parse_ofx_amount("1.00000000000000000000000000001")
        self.assertEqual(dec_tiny, Decimal("1.00000000000000000000000000001"))
        self.assertIsNone(cents_tiny)
        dec_huge, cents_huge = parse_ofx_amount("123456789012345678901234567.89")
        self.assertEqual(dec_huge, Decimal("123456789012345678901234567.89"))
        self.assertEqual(cents_huge, 12345678901234567890123456789)

    def test_encoding_detection_cp1252_and_utf8(self) -> None:
        # CP1252 byte 0x80 = Euro sign, 0xE9 = é
        raw = (
            b"OFXHEADER:100\r\nDATA:OFXSGML\r\nVERSION:102\r\n"
            b"ENCODING:USASCII\r\nCHARSET:1252\r\n\r\n"
            b"<OFX><BANKMSGSRSV1><STMTRS><CURDEF>EUR<BANKTRANLIST>"
            b"<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260110<TRNAMT>-12.50"
            b"<FITID>1<NAME>Caf\xe9 \x8012</STMTTRN></BANKTRANLIST></STMTRS></BANKMSGSRSV1></OFX>"
        )
        text, enc = decode_ofx_bytes(raw)
        self.assertEqual(enc, "cp1252")
        self.assertIn("Café €12", text)
        doc = parse_ofx_bytes(raw)
        self.assertEqual(doc.transactions[0].name, "Café €12")


class TestOwaspFormulaInjection(unittest.TestCase):
    def test_formula_risk_detection_and_neutralization(self) -> None:
        dangerous = [
            "=CMD|' /C calc'!A0",
            "+SUM(A1:A9)",
            "-2+3+cmd|' /C calc'!A0",
            "@SUM(1+1)*cmd|' /C calc'!A0",
            "\t=1+1",
            "   =HYPERLINK(\"http://evil.test\")",
            "\u00a0+1+1",
            "\u200b=1+1",
            "\u200b =1+1",
            " \u200b\u00a0+1+1",
            "Safe prefix\n=CMD|' /C calc'!A0",
            "Safe prefix\r\n  +SUM(A1:A2)",
        ]
        for payload in dangerous:
            self.assertTrue(is_formula_injection_risk(payload), f"Missed risk: {payload!r}")
            safe = neutralize_csv_formula(payload)
            self.assertTrue(safe.startswith("'"), f"Not neutralized: {payload!r} -> {safe!r}")
            self.assertNotIn("\n", safe)
            self.assertNotIn("\r", safe)

    def test_safe_text_untouched(self) -> None:
        for ok in ["WHOLE FOODS MARKET #104", "ACME & CO", "RENT - OAKWOOD APTS", ""]:
            self.assertFalse(is_formula_injection_risk(ok))
            self.assertEqual(neutralize_csv_formula(ok), ok)


class TestOfxFixturesAndPresets(unittest.TestCase):
    def test_ofx_v1_sgml_checking(self) -> None:
        doc = parse_ofx_file(SAMPLES / "us_checking_ofx_v1.qfx")
        self.assertEqual(doc.ofx_version, "1.x (102)")
        self.assertEqual(len(doc.accounts), 1)
        acct = doc.accounts[0]
        self.assertEqual(acct.account_id, "000123456789")
        self.assertEqual(acct.currency, "USD")
        self.assertEqual(acct.ledger_balance_cents, 751180)
        self.assertEqual(len(acct.transactions), 4)
        self.assertEqual(acct.transactions[0].name, "ACME PAYROLL & CO")
        self.assertEqual(acct.transactions[0].date, "2026-01-02")
        self.assertEqual(acct.transactions[0].amount_cents, 325000)

    def test_ofx_v1_credit_card_and_presets(self) -> None:
        doc = parse_ofx_file(SAMPLES / "us_credit_card_ofx_v1.ofx")
        self.assertTrue(doc.accounts[0].is_credit_card)
        self.assertEqual(doc.accounts[0].ledger_balance_cents, -43419)

        # QuickBooks 3-col CSV preset (MM/DD/YYYY, signed numeric amounts)
        qbo_csv = write_csv_from_ofx(doc, preset="quickbooks")
        rows = list(csv.reader(io.StringIO(qbo_csv)))
        self.assertEqual(rows[0], ["Date", "Description", "Amount"])
        self.assertEqual(rows[1][0], "12/29/2025")
        self.assertEqual(rows[1][1], "BLUE BOTTLE & ROASTERS - SAN FRANCISCO CA")
        self.assertEqual(rows[1][2], "-84.20")
        self.assertEqual(rows[2][0], "01/03/2026")
        self.assertEqual(rows[2][2], "300.00")

        # Xero preset (*Date, *Amount, Description, Reference)
        xero_csv = write_csv_from_ofx(doc, preset="xero")
        xrows = list(csv.reader(io.StringIO(xero_csv)))
        self.assertEqual(xrows[0], ["*Date", "*Amount", "Description", "Reference"])
        self.assertEqual(xrows[1][0], "2025-12-29")
        self.assertEqual(xrows[1][1], "-84.20")
        self.assertEqual(xrows[1][3], "CC2025122901")

    def test_ofx_v2_xml_cdata_and_eu_comma(self) -> None:
        doc = parse_ofx_file(SAMPLES / "eu_checking_ofx_v2.ofx")
        self.assertEqual(doc.ofx_version, "2.x (211)")
        self.assertEqual(doc.accounts[0].currency, "EUR")
        self.assertEqual(doc.accounts[0].ledger_balance_cents, 365000)
        # CDATA preserves literal '<' and '&' without breaking tag scanner
        self.assertEqual(doc.transactions[0].name, "SEPA INVOICE <Q1 & Q2>")
        self.assertEqual(doc.transactions[0].amount_cents, 123456)
        self.assertEqual(doc.transactions[1].amount_cents, -8456)

    def test_duplicate_fitid_and_owasp_safe_vs_raw_unsafe(self) -> None:
        doc = parse_ofx_file(SAMPLES / "ofx_duplicate_fitid_formula.qbo")
        self.assertEqual(doc.accounts[0].duplicate_fitids, ["DUP-20260205-01"])

        safe_headers, safe_rows = build_csv_rows(doc, preset="standard", sanitize_formulas=True)
        self.assertEqual(safe_headers[:4], ["Date", "Type", "Description", "Amount"])
        # Text columns neutralized, numeric negative amounts NEVER prefixed with single quote
        self.assertTrue(safe_rows[0][2].startswith("'=CMD"))
        self.assertEqual(safe_rows[0][3], "-19.99")
        self.assertTrue(safe_rows[1][2].startswith("'+SUM"))
        self.assertEqual(safe_rows[1][3], "-19.99")
        self.assertTrue(safe_rows[2][2].startswith("'@HYPERLINK"))
        self.assertEqual(safe_rows[2][3], "100.00")

        _, raw_rows = build_csv_rows(doc, preset="standard", sanitize_formulas=False)
        self.assertTrue(raw_rows[0][2].startswith("=CMD"))

    def test_multi_account_nested_currency_and_empty_tags(self) -> None:
        sgml = """OFXHEADER:100
DATA:OFXSGML
VERSION:102
CHARSET:1252

<OFX>
<BANKMSGSRSV1>
  <STMTRS>
    <CURDEF>USD
    <BANKACCTFROM><BANKID>111<ACCTID>CHK-1<ACCTTYPE>CHECKING</BANKACCTFROM>
    <BANKTRANLIST>
      <STMTTRN>
        <TRNTYPE>DEBIT
        <DTPOSTED>20260501
        <TRNAMT>-10.00
        <FITID>A1
        <NAME></NAME>
        <MEMO>Coffee</MEMO>
        <CURRENCY><CURRATE>1.0<CURSYM>USD</CURRENCY>
        <BANKACCTTO><NAME>IGNORED TARGET NAME</NAME><ACCTID>999</ACCTID></BANKACCTTO>
      </STMTTRN>
    </BANKTRANLIST>
    <LEDGERBAL><BALAMT>90.00<DTASOF>20260501</LEDGERBAL>
  </STMTRS>
  <STMTRS>
    <CURDEF>USD
    <BANKACCTFROM><BANKID>111<ACCTID>SAV-2<ACCTTYPE>SAVINGS</BANKACCTFROM>
    <BANKTRANLIST>
      <STMTTRN>
        <TRNTYPE>CREDIT
        <DTPOSTED>20260502
        <TRNAMT>50.00
        <FITID>B1
        <NAME>Interest
      </STMTTRN>
    </BANKTRANLIST>
    <LEDGERBAL><BALAMT>550.00<DTASOF>20260502</LEDGERBAL>
  </STMTRS>
</BANKMSGSRSV1>
</OFX>"""
        doc = parse_ofx_text(sgml)
        self.assertEqual(len(doc.accounts), 2)
        self.assertEqual(doc.accounts[0].account_id, "CHK-1")
        self.assertEqual(doc.accounts[0].transactions[0].description, "Coffee")
        self.assertEqual(doc.accounts[1].account_id, "SAV-2")
        self.assertEqual(doc.accounts[1].transactions[0].amount_cents, 5000)

    def test_cli_output_reconcile_and_json_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_csv = Path(td) / "out.csv"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = main(
                    [
                        str(SAMPLES / "us_checking_ofx_v1.qfx"),
                        "-o",
                        str(out_csv),
                        "--preset",
                        "quickbooks",
                        "--reconcile",
                        "--opening",
                        "5000.00",
                        "--json-summary",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_csv.exists())
            summary = json.loads(buf_out.getvalue())
            self.assertEqual(summary["reconciliation"]["status"], "PASS")
            self.assertEqual(summary["transaction_count"], 4)

            # Wrong opening fails with exit code 1
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc_bad = main(
                    [
                        str(SAMPLES / "us_checking_ofx_v1.qfx"),
                        "-o",
                        str(out_csv),
                        "--reconcile",
                        "--opening",
                        "5000.01",
                    ]
                )
            self.assertEqual(rc_bad, 1)
            # Formatted currency output (never raw cents like 500000)
            self.assertIn("Opening: 5,000.01", buf_out.getvalue())
            self.assertIn("Diff: -0.01", buf_out.getvalue())

            # Unparseable --opening must fail BEFORE emitting CSV and return exit code 2
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc_err = main(
                    [
                        str(SAMPLES / "us_checking_ofx_v1.qfx"),
                        "--reconcile",
                        "--opening",
                        "not_a_number",
                    ]
                )
            self.assertEqual(rc_err, 2)
            self.assertEqual(buf_out.getvalue(), "")
            self.assertIn("Error:", buf_err.getvalue())

            # Refusing to clobber input file when -o points to input_file
            src_copy = Path(td) / "same.qfx"
            orig_bytes = (SAMPLES / "us_checking_ofx_v1.qfx").read_bytes()
            src_copy.write_bytes(orig_bytes)
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc_clobber = main([str(src_copy), "-o", str(src_copy)])
            self.assertEqual(rc_clobber, 2)
            self.assertEqual(src_copy.read_bytes(), orig_bytes)

            # Terminal control sequences (e.g. OSC 52) in untrusted OFX fields must be escaped in stderr
            evil_ofx = Path(td) / "osc52.ofx"
            evil_ofx.write_bytes(
                b"<OFX><STMTRS><BANKACCTFROM><ACCTID>\x1b]52;c;SE4=\x07</ACCTID></BANKACCTFROM>"
                b"<BANKTRANLIST><STMTTRN><DTPOSTED>20260101<TRNAMT>1.00<NAME>A</STMTTRN></BANKTRANLIST>"
                b"</STMTRS></OFX>"
            )
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc_osc = main([str(evil_ofx), "-o", str(out_csv)])
            self.assertEqual(rc_osc, 0)
            self.assertNotIn("\x1b", buf_err.getvalue())
            self.assertNotIn("\x07", buf_err.getvalue())
            self.assertIn("\\x1b", buf_err.getvalue())

            # Multi-account sample with empty <CURDEF> on EUR account must infer EUR (not USD)
            doc_multi = parse_ofx_file(SAMPLES / "sample_multi_account_eu_fidelity.ofx")
            self.assertEqual(doc_multi.accounts[0].currency, "USD")
            self.assertEqual(doc_multi.accounts[1].currency, "EUR")


if __name__ == "__main__":
    unittest.main()
