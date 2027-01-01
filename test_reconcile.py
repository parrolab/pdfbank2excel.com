import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path

from reconcile import (
    format_cents,
    main,
    parse_amount_to_cents,
    reconcile_csv,
    reconcile_file,
    reconcile_ofx,
)

SAMPLES = Path(__file__).parent / "samples"


class TestIntegerCentParsing(unittest.TestCase):
    def test_us_uk_standard(self) -> None:
        self.assertEqual(parse_amount_to_cents("$1,234.56"), 123456)
        self.assertEqual(parse_amount_to_cents("-89.99"), -8999)
        self.assertEqual(parse_amount_to_cents("(45.00)"), -4500)
        self.assertEqual(parse_amount_to_cents("($1,234.56)"), -123456)
        self.assertEqual(parse_amount_to_cents("$-45.00"), -4500)
        self.assertEqual(parse_amount_to_cents("+$45.00"), 4500)
        self.assertEqual(parse_amount_to_cents("£980.10"), 98010)

    def test_indian_lakh_and_dr_cr(self) -> None:
        self.assertEqual(parse_amount_to_cents("12,34,567.89"), 123456789)
        self.assertEqual(parse_amount_to_cents("1,25,000.00 CR"), 12500000)
        self.assertEqual(parse_amount_to_cents("1,25,000.00 DR"), -12500000)
        self.assertEqual(parse_amount_to_cents("1,25,000.00DR"), -12500000)
        self.assertEqual(parse_amount_to_cents("₹45,000.50"), 4500050)

    def test_european_and_space_thousands(self) -> None:
        self.assertEqual(parse_amount_to_cents("1.234,56"), 123456)
        self.assertEqual(parse_amount_to_cents("-84,56"), -8456)
        self.assertEqual(parse_amount_to_cents("EUR 2.500,00"), 250000)
        self.assertEqual(parse_amount_to_cents("1 234,56"), 123456)
        self.assertEqual(parse_amount_to_cents("-1 234,56 CZK"), -123456)
        self.assertEqual(parse_amount_to_cents("1\u00a0234,56 €"), 123456)
        self.assertEqual(parse_amount_to_cents("84,56-"), -8456)
        self.assertEqual(parse_amount_to_cents("123.45(-)"), -12345)

    def test_trailing_zero_and_numeric_edge_cases(self) -> None:
        from decimal import localcontext

        self.assertEqual(parse_amount_to_cents("-00000000001500.0000"), -150000)
        self.assertEqual(parse_amount_to_cents("$1,234"), 123400)
        self.assertEqual(parse_amount_to_cents("1,234", comma_mode="thousands"), 123400)
        self.assertEqual(parse_amount_to_cents("1,230", comma_mode="decimal"), 123)
        self.assertEqual(parse_amount_to_cents("1,0000"), 100)
        self.assertEqual(parse_amount_to_cents(Decimal("123.45")), 12345)
        self.assertEqual(parse_amount_to_cents(10), 1000)
        self.assertEqual(parse_amount_to_cents(-0.0), 0)
        self.assertIsNone(parse_amount_to_cents(None))
        self.assertIsNone(parse_amount_to_cents("N/A"))
        # Decimal precision must never depend on Decimal context prec
        with localcontext() as ctx:
            ctx.prec = 4
            self.assertEqual(parse_amount_to_cents(Decimal("123.45")), 12345)
        self.assertEqual(
            parse_amount_to_cents(Decimal("123456789012345678901234567.89")),
            12345678901234567890123456789,
        )
        for bad in (
            Decimal("1.00000000000000000000000000001"),
            "1,234",
            "1,2345",
            "12.345",
            "--1",
            "-+1",
            "+-1",
            "-10.00-",
            "(-10.00)",
            "1 2 3.00",
            "$10 EUR",
            float("nan"),
            float("inf"),
            True,
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                parse_amount_to_cents(bad)  # type: ignore[arg-type]

    def test_format_cents(self) -> None:
        self.assertEqual(format_cents(0), "0.00")
        self.assertEqual(format_cents(123456), "1,234.56")
        self.assertEqual(format_cents(-5), "-0.05")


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
        self.assertEqual(r.running_balance_mismatches[0].suspected_cause, "penny_trap")

    def test_sign_flip_trap_caught(self) -> None:
        r = reconcile_csv(SAMPLES / "sign_flip_trap.csv")
        self.assertEqual(r.status, "MISMATCH")
        self.assertEqual(r.statement_diff_cents, -240000)
        self.assertEqual(len(r.running_balance_mismatches), 1)
        self.assertEqual(r.running_balance_mismatches[0].row_number, 4)
        self.assertEqual(r.running_balance_mismatches[0].diff_cents, -240000)
        self.assertEqual(r.running_balance_mismatches[0].suspected_cause, "sign_flip")

    def test_indian_lakh_passes(self) -> None:
        r = reconcile_csv(SAMPLES / "india_lakh_hdfc_style.csv")
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.opening_cents, 123456789)
        self.assertEqual(r.closing_cents, 130000000)
        self.assertEqual(r.statement_diff_cents, 0)
        self.assertEqual(r.running_balance_checked, 3)
        self.assertEqual(r.date_anomalies, [])

    def test_european_decimal_comma_and_formula_injection(self) -> None:
        r = reconcile_csv(SAMPLES / "eu_decimal_comma.csv", check_csv_safety=True)
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.statement_diff_cents, 0)
        self.assertEqual(len(r.csv_formula_warnings), 2)
        self.assertEqual(r.csv_formula_warnings[0].row_number, 3)
        self.assertEqual(r.csv_formula_warnings[1].row_number, 4)

    def test_same_date_hamiltonian_reordering_passes_zero_tamper(self) -> None:
        r = reconcile_csv(SAMPLES / "same_date_out_of_order.csv")
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.statement_diff_cents, 0)
        self.assertEqual(r.running_balance_mismatches, [])
        self.assertEqual(len(r.same_date_reorders), 1)
        self.assertEqual(r.same_date_reorders[0].date, "2026-01-15")
        self.assertEqual(r.same_date_reorders[0].original_rows, [3, 4, 5])
        self.assertEqual(r.same_date_reorders[0].reordered_rows, [4, 5, 3])

    def test_same_date_penny_trap_still_caught_despite_hamiltonian(self) -> None:
        csv_text = "\n".join(
            [
                "Date,Description,Amount,Balance",
                "2026-01-01,Opening Balance,,1000.00",
                "2026-01-15,COFFEE SHOP #3,-5.01,1175.00",
                "2026-01-15,CLIENT DEPOSIT,200.00,1200.00",
                "2026-01-15,TRANSIT PASS,-20.00,1180.00",
                "2026-01-31,Closing Balance,,1175.00",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "same_date_penny.csv"
            p.write_text(csv_text, encoding="utf-8")
            r = reconcile_csv(p)
            self.assertEqual(r.status, "MISMATCH")
            self.assertEqual(r.statement_diff_cents, 1)

    def test_same_date_multiple_valid_permutations_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # Case 1: duplicate $0.00 rows at the same post-deposit balance ([6, 4, 5] and [6, 5, 4] both valid)
            p_zero_dups = td_path / "same_date_zero_dups.csv"
            p_zero_dups.write_text(
                "\n".join(
                    [
                        "Date,Description,Amount,Balance",
                        "2026-01-01,Opening Balance,,950.00",
                        "2026-01-10,PRIOR DEPOSIT,50.00,1000.00",
                        "2026-01-15,FEE WAIVED A,0.00,1100.00",
                        "2026-01-15,FEE WAIVED B,0.00,1100.00",
                        "2026-01-15,CLIENT DEPOSIT,100.00,1100.00",
                        "2026-01-31,Closing Balance,,1100.00",
                    ]
                ),
                encoding="utf-8",
            )
            r_dups = reconcile_csv(p_zero_dups)
            self.assertEqual(r_dups.status, "PASS")
            self.assertEqual(r_dups.order_detected, "asc")
            self.assertEqual(r_dups.statement_diff_cents, 0)
            self.assertEqual(r_dups.running_balance_mismatches, [])
            self.assertEqual(len(r_dups.same_date_reorders), 1)
            self.assertEqual(r_dups.same_date_reorders[0].original_rows, [4, 5, 6])
            self.assertEqual(r_dups.same_date_reorders[0].reordered_rows, [6, 4, 5])

            # Case 2: +$50 / -$50 zero-sum cycle with $0.00 row ([5, 4, 6] and [6, 5, 4] both valid)
            p_cycle = td_path / "same_date_zero_sum_cycle.csv"
            p_cycle.write_text(
                "\n".join(
                    [
                        "Date,Description,Amount,Balance",
                        "2026-01-01,Opening Balance,,950.00",
                        "2026-01-10,PRIOR DEPOSIT,50.00,1000.00",
                        "2026-01-15,HOLD REVERSAL,-50.00,1000.00",
                        "2026-01-15,TEMP CREDIT,50.00,1050.00",
                        "2026-01-15,ZERO DOLLAR CHECK,0.00,1000.00",
                        "2026-01-31,Closing Balance,,1000.00",
                    ]
                ),
                encoding="utf-8",
            )
            r_cycle = reconcile_csv(p_cycle)
            self.assertEqual(r_cycle.status, "PASS")
            self.assertEqual(r_cycle.order_detected, "asc")
            self.assertEqual(r_cycle.statement_diff_cents, 0)
            self.assertEqual(r_cycle.running_balance_mismatches, [])
            self.assertEqual(len(r_cycle.same_date_reorders), 1)
            self.assertEqual(r_cycle.same_date_reorders[0].original_rows, [4, 5, 6])
            self.assertEqual(r_cycle.same_date_reorders[0].reordered_rows, [5, 4, 6])

    def test_cross_year_rollback_and_invalid_leap_date_caught(self) -> None:
        r = reconcile_csv(SAMPLES / "cross_year_rollback_trap.csv")
        self.assertEqual(r.status, "MISMATCH")
        self.assertEqual(r.statement_diff_cents, 0)
        kinds = {a.kind for a in r.date_anomalies}
        self.assertIn("cross_year_rollback", kinds)
        self.assertIn("invalid_date", kinds)

    def test_summary_row_pollution_caught(self) -> None:
        r = reconcile_csv(SAMPLES / "summary_row_pollution_trap.csv")
        self.assertEqual(r.status, "MISMATCH")
        self.assertEqual(len(r.summary_row_warnings), 1)
        self.assertEqual(r.summary_row_warnings[0].row_number, 5)
        self.assertEqual(r.running_balance_mismatches[0].suspected_cause, "summary_row_pollution")

    def test_reverse_chronological_ledger_verified(self) -> None:
        csv_text = "\n".join(
            [
                "Date,Description,Amount,Balance",
                "2026-01-31,Closing Balance,,1100.00",
                "2026-01-20,UTILITY BILL,-75.00,1100.00",
                "2026-01-10,CLIENT DEPOSIT,200.00,1175.00",
                "2026-01-05,OFFICE SUPPLY,-25.00,975.00",
                "2026-01-01,Opening Balance,,1000.00",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "reverse.csv"
            p.write_text(csv_text, encoding="utf-8")
            r = reconcile_csv(p)
            self.assertEqual(r.status, "PASS")
            self.assertEqual(r.order_detected, "desc")
            self.assertEqual(r.date_anomalies, [])
            self.assertEqual(r.statement_diff_cents, 0)

    def test_trailing_unbalanced_row_without_closing_not_silent_pass(self) -> None:
        csv_text = "\n".join(
            [
                "Date,Description,Amount,Balance",
                "2026-01-01,Opening Balance,,1000.00",
                "2026-01-02,DEPOSIT,100.00,1100.00",
                "2026-01-03,UNBALANCED TRAILING,-50.00,",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "trailing.csv"
            p.write_text(csv_text, encoding="utf-8")
            r = reconcile_csv(p)
            self.assertEqual(r.status, "UNVERIFIABLE")

    def test_ofx_qfx_qbo_reconciliation(self) -> None:
        # Without --opening, OFX cannot prove full equation -> UNVERIFIABLE (never silent PASS)
        r_unv = reconcile_file(SAMPLES / "us_checking_ofx_v1.qfx")
        self.assertEqual(r_unv.status, "UNVERIFIABLE")
        self.assertEqual(r_unv.input_format, "ofx")
        self.assertEqual(r_unv.closing_cents, 751180)

        # With exact --opening -> PASS
        r_pass = reconcile_ofx(SAMPLES / "us_checking_ofx_v1.qfx", opening="5000.00")
        self.assertEqual(r_pass.status, "PASS")
        self.assertEqual(r_pass.statement_diff_cents, 0)

        # Off by $0.01 -> MISMATCH
        r_fail = reconcile_ofx(SAMPLES / "us_checking_ofx_v1.qfx", opening="5000.01")
        self.assertEqual(r_fail.status, "MISMATCH")
        self.assertEqual(r_fail.statement_diff_cents, -1)

        # Credit card OFX v1
        r_cc = reconcile_file(SAMPLES / "us_credit_card_ofx_v1.ofx", opening="-500.00")
        self.assertEqual(r_cc.status, "PASS")
        self.assertEqual(r_cc.closing_cents, -43419)

        # European OFX v2 XML
        r_eu = reconcile_file(SAMPLES / "eu_checking_ofx_v2.ofx", opening="2500,00")
        self.assertEqual(r_eu.status, "PASS")
        self.assertEqual(r_eu.closing_cents, 365000)

        # Duplicate FITID + formula warning in QBO
        r_qbo = reconcile_file(
            SAMPLES / "ofx_duplicate_fitid_formula.qbo",
            opening="1000.00",
            check_csv_safety=True,
        )
        self.assertEqual(r_qbo.status, "PASS")
        self.assertEqual(r_qbo.duplicate_fitids, ["DUP-20260205-01"])
        self.assertEqual(len(r_qbo.csv_formula_warnings), 3)

    def test_codex_redteam_regressions(self) -> None:
        from ofx2csv import parse_ofx_text
        from reconcile import reconcile_ofx_document

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. CSV row with blank amount must NEVER silently PASS
            p_blank = td_path / "blank_amt.csv"
            p_blank.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,,100.00\n"
                "2026-01-02,MERCHANT PURCHASE,,\n"
                "2026-01-31,Closing Balance,,100.00\n",
                encoding="utf-8",
            )
            r_blank = reconcile_csv(p_blank)
            self.assertEqual(r_blank.status, "MISMATCH")

            # 2. OFX <STMTTRN> with invalid TRNAMT must NEVER silently PASS
            bad_ofx = (
                "<OFX><BANKMSGSRSV1><STMTRS>"
                "<BANKACCTFROM><ACCTID>A</BANKACCTFROM>"
                "<BANKTRANLIST><STMTTRN>"
                "<DTPOSTED>20260101<TRNAMT>bad<FITID>1"
                "</STMTTRN></BANKTRANLIST>"
                "<LEDGERBAL><BALAMT>100.00<DTASOF>20260101</LEDGERBAL>"
                "</STMTRS></BANKMSGSRSV1></OFX>"
            )
            r_bad_ofx = reconcile_ofx_document(parse_ofx_text(bad_ofx), opening="100.00")
            self.assertEqual(r_bad_ofx.status, "MISMATCH")

            # 3. CSV balance chain without opening anchor must return UNVERIFIABLE (not silent PASS)
            p_unanchored = td_path / "unanchored.csv"
            p_unanchored.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,DEPOSIT,100.01,1100.00\n"
                "2026-01-02,WITHDRAWAL,-100.00,1000.00\n",
                encoding="utf-8",
            )
            r_unanchored = reconcile_csv(p_unanchored)
            self.assertEqual(r_unanchored.status, "UNVERIFIABLE")
            self.assertEqual(r_unanchored.running_balance_checked, 1)

            # 4. Multi-account OFX with mixed currencies must NEVER sum USD + EUR to PASS
            mixed_ofx = (
                "<OFX><BANKMSGSRSV1>"
                "<STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>A1</BANKACCTFROM>"
                "<LEDGERBAL><BALAMT>100.00<DTASOF>20260101</LEDGERBAL></STMTRS>"
                "<STMTRS><CURDEF>EUR<BANKACCTFROM><ACCTID>A2</BANKACCTFROM>"
                "<LEDGERBAL><BALAMT>100.00<DTASOF>20260101</LEDGERBAL></STMTRS>"
                "</BANKMSGSRSV1></OFX>"
            )
            r_mixed = reconcile_ofx_document(parse_ofx_text(mixed_ofx), opening="200.00")
            self.assertEqual(r_mixed.status, "UNVERIFIABLE")

            # 5. Ordinary backward date emits date_out_of_order anomaly
            p_ooo = td_path / "ooo_date.csv"
            p_ooo.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,,100.00\n"
                "2026-01-10,DEPOSIT,10.00,110.00\n"
                "2026-01-09,WITHDRAWAL,-10.00,100.00\n"
                "2026-01-31,Closing Balance,,100.00\n",
                encoding="utf-8",
            )
            r_ooo = reconcile_csv(p_ooo)
            self.assertEqual(r_ooo.status, "PASS")
            self.assertTrue(any(a.kind == "date_out_of_order" for a in r_ooo.date_anomalies))

            # 6. Two-digit year Y2K boundary (12/31/99 -> 01/01/00) must NOT false-rollback
            p_y2k = td_path / "y2k.csv"
            p_y2k.write_text(
                "Date,Description,Amount,Balance\n"
                "12/30/99,Opening Balance,,100.00\n"
                "12/31/99,DEPOSIT,10.00,110.00\n"
                "01/01/00,WITHDRAWAL,-10.00,100.00\n"
                "01/02/00,Closing Balance,,100.00\n",
                encoding="utf-8",
            )
            r_y2k = reconcile_csv(p_y2k)
            self.assertEqual(r_y2k.status, "PASS")
            self.assertEqual(r_y2k.date_anomalies, [])

            # 7. P0: Partial running-balance chain must accumulate balance-less rows (no silent false PASS or false MISMATCH)
            p_gap_bad = td_path / "gap_bad.csv"
            p_gap_bad.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,,100\n"
                "2026-01-02,A,-10,\n"
                "2026-01-03,B,-20,80\n"
                "2026-01-04,C,10,\n"
                "2026-01-05,Closing Balance,,80\n",
                encoding="utf-8",
            )
            r_gap_bad = reconcile_csv(p_gap_bad)
            self.assertEqual(r_gap_bad.status, "MISMATCH")
            self.assertEqual(len(r_gap_bad.running_balance_mismatches), 1)
            self.assertEqual(r_gap_bad.running_balance_mismatches[0].expected_balance_cents, 7000)

            p_gap_ok = td_path / "gap_ok.csv"
            p_gap_ok.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,,100\n"
                "2026-01-02,A,-10,\n"
                "2026-01-03,B,-20,70\n"
                "2026-01-05,Closing Balance,,70\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_gap_ok).status, "PASS")

            # 8. Invalid/sub-cent OFX <ACCTBAL> / <LEDGERBAL> and empty <STMTTRN> must fail (never silent PASS)
            for snippet in (
                "<OFX><STMTRS><BANKTRANLIST><STMTTRN><DTPOSTED>20260101<TRNAMT>0<FITID>1<ACCTBAL>99.9999</STMTTRN></BANKTRANLIST><LEDGERBAL><BALAMT>100</LEDGERBAL></STMTRS></OFX>",
                "<OFX><STMTRS><BANKTRANLIST><STMTTRN><DTPOSTED>20260101<TRNAMT>0<FITID>1<ACCTBAL>bad</STMTTRN></BANKTRANLIST><LEDGERBAL><BALAMT>100</LEDGERBAL></STMTRS></OFX>",
                "<OFX><STMTRS><BANKTRANLIST><STMTTRN><DTPOSTED>20260101<TRNAMT>0<FITID>1<ACCTBAL>100</STMTTRN></BANKTRANLIST><LEDGERBAL><BALAMT>99.9999</LEDGERBAL></STMTRS></OFX>",
                "<OFX><STMTRS><BANKTRANLIST><STMTTRN><TRNAMT></TRNAMT></STMTTRN></BANKTRANLIST><LEDGERBAL><BALAMT>100</LEDGERBAL></STMTRS></OFX>",
            ):
                rep_inv = reconcile_ofx_document(parse_ofx_text(snippet), opening="100")
                self.assertEqual(rep_inv.status, "MISMATCH", f"Unexpected PASS on: {snippet}")

            # 9. Duplicate CSV headers must be rejected (never silently overwrite first Amount)
            p_dup_hdr = td_path / "dup_hdr.csv"
            p_dup_hdr.write_text(
                "Date,Description,Amount,Amount,Balance\n"
                "2026-01-01,Opening Balance,,,100\n"
                "2026-01-02,A,-99,0,100\n"
                "2026-01-03,Closing Balance,,,100\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                reconcile_csv(p_dup_hdr)

            # 10. Opening/Closing label row carrying a transaction amount or conflicting balance must MISMATCH
            p_open_amt = td_path / "open_amt.csv"
            p_open_amt.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,,100\n"
                "2026-01-02,Opening Balance,-99,1\n"
                "2026-01-03,Closing Balance,,100\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_open_amt).status, "MISMATCH")

            # 11. Intra-account mixed transaction currency (<CURRENCY><CURSYM>EUR) must not sum USD + EUR to PASS
            intra_mixed = (
                "<OFX><STMTRS><CURDEF>USD<BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260101<TRNAMT>1<FITID>1</STMTTRN>"
                "<STMTTRN><DTPOSTED>20260101<TRNAMT>1<FITID>2<CURRENCY><CURSYM>EUR<CURRATE>2</CURRENCY></STMTTRN>"
                "</BANKTRANLIST><LEDGERBAL><BALAMT>2</LEDGERBAL></STMTRS></OFX>"
            )
            self.assertEqual(
                reconcile_ofx_document(parse_ofx_text(intra_mixed), opening="0").status,
                "UNVERIFIABLE",
            )

            # 12. Multi-account same-currency OFX checks per-account chains independently (no cross-account false MISMATCH)
            multi_same = (
                "<OFX><BANKMSGSRSV1>"
                "<STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>A</BANKACCTFROM>"
                "<BANKTRANLIST><STMTTRN><DTPOSTED>20260110<TRNAMT>10<FITID>1<ACCTBAL>110</STMTTRN></BANKTRANLIST>"
                "<LEDGERBAL><BALAMT>110</LEDGERBAL></STMTRS>"
                "<STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>B</BANKACCTFROM>"
                "<BANKTRANLIST><STMTTRN><DTPOSTED>20260105<TRNAMT>20<FITID>2<ACCTBAL>220</STMTTRN></BANKTRANLIST>"
                "<LEDGERBAL><BALAMT>220</LEDGERBAL></STMTRS>"
                "</BANKMSGSRSV1></OFX>"
            )
            r_multi_same = reconcile_ofx_document(parse_ofx_text(multi_same), opening="300")
            self.assertEqual(r_multi_same.status, "PASS")
            self.assertEqual(r_multi_same.date_anomalies, [])

            # 13. Trailing scrambled same-date block without explicit Closing Balance row must still resolve cleanly
            p_tail_block = td_path / "tail_block.csv"
            p_tail_block.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,,100\n"
                "2026-01-02,A,5,105\n"
                "2026-01-03,B,-10,115\n"
                "2026-01-03,C,20,125\n",
                encoding="utf-8",
            )
            r_tail = reconcile_csv(p_tail_block)
            self.assertEqual(r_tail.status, "PASS")
            self.assertEqual(r_tail.closing_cents, 11500)
            self.assertEqual(len(r_tail.same_date_reorders), 1)

            # 14. OFX --fail-on-formula must inspect FITID and other text fields, not only Description
            fitid_formula_ofx = (
                "<OFX><STMTRS><BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260101<TRNAMT>0<NAME>NORMAL<FITID>=1+1</STMTTRN>"
                "</BANKTRANLIST><LEDGERBAL><BALAMT>100</LEDGERBAL></STMTRS></OFX>"
            )
            r_fitid_f = reconcile_ofx_document(
                parse_ofx_text(fitid_formula_ofx), opening="100", check_csv_safety=True
            )
            self.assertTrue(any(w.column == "FITID" for w in r_fitid_f.csv_formula_warnings))

            # 15. Invalid ISO timestamp dates and invalid yearless numeric dates must be caught
            for bad_dt in ("02/30", "2026-02-30T00:00:00"):
                p_dt = td_path / f"bad_dt_{bad_dt.replace('/', '_').replace(':', '_')}.csv"
                p_dt.write_text(
                    f"Date,Description,Amount,Balance\n{bad_dt},A,0,100\n",
                    encoding="utf-8",
                )
                r_dt = reconcile_csv(p_dt, opening="100")
                self.assertEqual(r_dt.status, "MISMATCH", f"Missed invalid date: {bad_dt}")
                self.assertTrue(any(a.kind == "invalid_date" for a in r_dt.date_anomalies))

            # 16. Semicolon-delimited European CSV & CP1252 encoding work cleanly
            p_semi = td_path / "eu_semi.csv"
            p_semi.write_bytes(
                "Date;Description;Amount;Balance\n"
                "01.01.2026;Opening Balance;;1.000,00\n"
                "02.01.2026;Café €;-5,50;994,50\n".encode("cp1252")
            )
            r_semi = reconcile_csv(p_semi)
            self.assertEqual(r_semi.status, "PASS")
            self.assertEqual(r_semi.closing_cents, 99450)

    def test_second_pass_adversarial_regressions(self) -> None:
        from ofx2csv import parse_ofx_text
        from reconcile import reconcile_ofx_document

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. P0: Reverse-chronological CSV with unbalanced newest row must NEVER silent-PASS
            p_rev_trap = td_path / "rev_unbal_trap.csv"
            p_rev_trap.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-20,FAKE NEWEST,-200.00,\n"
                "2026-01-10,CLIENT DEPOSIT,200.00,1175.00\n"
                "2026-01-05,OFFICE SUPPLY,-25.00,975.00\n"
                "2026-01-01,Opening Balance,,1000.00\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_rev_trap).status, "UNVERIFIABLE")

            # 2. Reverse-chronological CSV with oldest row missing balance must PASS once normalized
            p_rev_old_unbal = td_path / "rev_old_unbal.csv"
            p_rev_old_unbal.write_text(
                "Date,Amount,Balance\n"
                "2026-01-03,3,6\n"
                "2026-01-02,2,3\n"
                "2026-01-01,1,\n",
                encoding="utf-8",
            )
            r_rev_old = reconcile_csv(p_rev_old_unbal, opening="0")
            self.assertEqual(r_rev_old.status, "PASS")
            self.assertEqual(r_rev_old.order_detected, "desc")

            # 3. Reverse-chronological zero-activity ledger must normalize without false rollback
            p_rev_zero = td_path / "rev_zero.csv"
            p_rev_zero.write_text(
                "Date,Amount,Balance\n2026-12-30,0,0\n2026-01-01,0,0\n",
                encoding="utf-8",
            )
            r_rev_zero = reconcile_csv(p_rev_zero, opening="0")
            self.assertEqual(r_rev_zero.status, "PASS")
            self.assertEqual(r_rev_zero.order_detected, "desc")

            # 4. Reverse-chronological statement with same-date scramble resolves cleanly
            p_rev_sd = td_path / "rev_sd.csv"
            p_rev_sd.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-31,Closing Balance,,1100.00\n"
                "2026-01-20,UTILITY,-75.00,1100.00\n"
                "2026-01-15,A,-5.00,1175.00\n"
                "2026-01-15,B,200.00,1200.00\n"
                "2026-01-15,C,-20.00,1180.00\n"
                "2026-01-01,Opening Balance,,1000.00\n",
                encoding="utf-8",
            )
            r_rev_sd = reconcile_csv(p_rev_sd)
            self.assertEqual(r_rev_sd.status, "PASS")
            self.assertEqual(r_rev_sd.order_detected, "desc")

            # 5. Multi-account OFX must connect final <ACCTBAL> to each account's <LEDGERBAL>
            bad_multi = (
                "<OFX>"
                "<STMTRS><CURDEF>USD<STMTTRN><DTPOSTED>20260101<TRNAMT>10<ACCTBAL>999</STMTTRN>"
                "<LEDGERBAL><BALAMT>110</LEDGERBAL></STMTRS>"
                "<STMTRS><CURDEF>USD<STMTTRN><DTPOSTED>20260101<TRNAMT>20<ACCTBAL>888</STMTTRN>"
                "<LEDGERBAL><BALAMT>220</LEDGERBAL></STMTRS>"
                "</OFX>"
            )
            r_bm = reconcile_ofx_document(parse_ofx_text(bad_multi), opening="300")
            self.assertEqual(r_bm.status, "MISMATCH")
            self.assertEqual(r_bm.running_balance_checked, 2)

            # 6. CSV with mixed Currency column or mixed currency symbols must return UNVERIFIABLE
            p_cur_col = td_path / "cur_col.csv"
            p_cur_col.write_text(
                "Date,Amount,Balance,Currency\n"
                "2026-01-01,1,1,USD\n"
                "2026-01-02,1,2,EUR\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_cur_col, opening="0").status, "UNVERIFIABLE")

            p_cur_sym = td_path / "cur_sym.csv"
            p_cur_sym.write_text(
                "Date,Amount,Balance\n"
                "2026-01-01,$1,$1\n"
                "2026-01-02,€1,€2\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_cur_sym, opening="0").status, "UNVERIFIABLE")

            # 7. Adjacent scrambled same-date blocks resolve cleanly
            p_adj = td_path / "adj_blocks.csv"
            p_adj.write_text(
                "Date,Amount,Balance\n"
                "2026-01-01,2,3\n"
                "2026-01-01,1,1\n"
                "2026-01-02,4,10\n"
                "2026-01-02,3,6\n",
                encoding="utf-8",
            )
            r_adj = reconcile_csv(p_adj, opening="0", closing="10")
            self.assertEqual(r_adj.status, "PASS")
            self.assertEqual(len(r_adj.same_date_reorders), 2)

            # 8. Zero-valued Opening/Closing anchor rows are allowed
            p_zero_anchor = td_path / "zero_anchor.csv"
            p_zero_anchor.write_text(
                "Date,Description,Amount,Balance\n"
                "2026-01-01,Opening Balance,0,100\n"
                "2026-01-02,Purchase,-10,90\n"
                "2026-01-31,Closing Balance,0,90\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_zero_anchor).status, "PASS")

            # 9. Self-closing <ACCTBAL/> and duplicate <TRNAMT> fail reconciliation
            for snippet in (
                "<OFX><STMTRS><STMTTRN><DTPOSTED>20260101<TRNAMT>1<ACCTBAL/></STMTTRN><LEDGERBAL><BALAMT>1</LEDGERBAL></STMTRS></OFX>",
                "<OFX><STMTRS><STMTTRN><DTPOSTED>20260101<TRNAMT>1<TRNAMT>999</STMTTRN><LEDGERBAL><BALAMT>1</LEDGERBAL></STMTRS></OFX>",
                "<OFX><STMTRS><CURDEF>EUR<STMTTRN><DTPOSTED>20260101<TRNAMT>1,234</STMTTRN><LEDGERBAL><BALAMT>1,234</LEDGERBAL></STMTRS></OFX>",
            ):
                self.assertEqual(reconcile_ofx_document(parse_ofx_text(snippet), opening="0").status, "MISMATCH")

            # 10. Invalid anchor dates, 2025-02-29Z, and invalid ISO timestamps fail
            for csv_body in (
                "Date,Description,Amount,Balance\n2025-02-29,Opening Balance,,0\n2026-01-01,A,1,1\n",
                "Date,Description,Amount,Balance\n2025-02-29Z,A,1,1\n",
                "Date,Description,Amount,Balance\n2026-01-01T99:99,A,1,1\n",
            ):
                p_bad_dt = td_path / "bad_dt_case.csv"
                p_bad_dt.write_text(csv_body, encoding="utf-8")
                self.assertEqual(reconcile_csv(p_bad_dt, opening="0").status, "MISMATCH")

            # 11. Yearless UK/EU DMY dates (15/01, 20/01) pass cleanly
            p_uk_yl = td_path / "uk_yl.csv"
            p_uk_yl.write_text(
                "Date,Description,Amount,Balance\n"
                "01/01,Opening Balance,,100.00\n"
                "15/01,COFFEE,-5.00,95.00\n"
                "20/01,LUNCH,-10.00,85.00\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_uk_yl).status, "PASS")

            # 12. Contradictory Amount vs Debit fails; blank/dash Amount falls back to Debit cleanly
            p_conflict = td_path / "conflict_cols.csv"
            p_conflict.write_text(
                "Date,Amount,Debit,Credit,Balance\n2026-01-01,10,10,,110\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_conflict, opening="100").status, "MISMATCH")

            p_dash_fallback = td_path / "dash_fallback.csv"
            p_dash_fallback.write_text(
                "Date,Description,Amount,Debit,Credit,Balance\n"
                "2026-01-01,Opening Balance,,,,100.00\n"
                "2026-01-02,Cafe,-,50.00,,50.00\n",
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_dash_fallback).status, "PASS")

            # 13. Quoted comma in semicolon CSV header + leading blank lines + physical line number
            p_quoted_semi = td_path / "quoted_semi.csv"
            p_quoted_semi.write_text(
                '\n\nDate;"Description, memo";Amount;Balance\n2026-01-01;x;1;1\n',
                encoding="utf-8",
            )
            self.assertEqual(reconcile_csv(p_quoted_semi, opening="0").status, "PASS")

            p_multiline = td_path / "multiline.csv"
            p_multiline.write_text(
                'Date,Description,Amount,Balance\n'
                '2026-01-01,"a\nb",1,1\n'
                '2026-01-02,c,1,3\n',
                encoding="utf-8",
            )
            r_ml = reconcile_csv(p_multiline, opening="0")
            self.assertEqual(r_ml.status, "MISMATCH")
            self.assertEqual(r_ml.running_balance_mismatches[0].row_number, 4)

            # 14. Strict --opening / --closing rejects empty or N/A placeholder
            with self.assertRaises(ValueError):
                reconcile_csv(p_quoted_semi, opening="N/A")
            with self.assertRaises(ValueError):
                reconcile_csv(p_quoted_semi, closing="")

            # 15. OFX <ORIGCURRENCY> on USD credit card passes cleanly
            orig_cur = (
                "<OFX><CCSTMTRS><CURDEF>USD<BANKTRANLIST>"
                "<STMTTRN><DTPOSTED>20260101<TRNAMT>-50.00<FITID>1<NAME>PARIS HOTEL"
                "<ORIGCURRENCY><CURRATE>1.08<CURSYM>EUR</ORIGCURRENCY></STMTTRN>"
                "</BANKTRANLIST><LEDGERBAL><BALAMT>-50.00</LEDGERBAL></CCSTMTRS></OFX>"
            )
            self.assertEqual(reconcile_ofx_document(parse_ofx_text(orig_cur), opening="0").status, "PASS")


class TestCliExitCodesAndJson(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_exit_codes_0_1_2(self) -> None:
        rc, out, _ = self._run_cli([str(SAMPLES / "us_checking_verified.csv"), "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "PASS")

        rc, _, _ = self._run_cli([str(SAMPLES / "us_checking_penny_trap.csv")])
        self.assertEqual(rc, 1)

        rc, _, _ = self._run_cli([str(SAMPLES / "us_checking_ofx_v1.qfx")])
        self.assertEqual(rc, 2)

        rc, out, _ = self._run_cli([str(SAMPLES / "nonexistent_file.csv"), "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["status"], "INPUT_ERROR")

    def test_fail_on_formula_flag(self) -> None:
        rc_warn, _, _ = self._run_cli([str(SAMPLES / "eu_decimal_comma.csv"), "--check-csv-safety"])
        self.assertEqual(rc_warn, 0)

        rc_fail, _, _ = self._run_cli([str(SAMPLES / "eu_decimal_comma.csv"), "--fail-on-formula"])
        self.assertEqual(rc_fail, 1)

    def test_short_row_and_oversized_csv_no_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_short = Path(td) / "short.csv"
            p_short.write_text("Date,Amount,Description\n2026-01-01,1\n", encoding="utf-8")
            rc, out, _ = self._run_cli([str(p_short), "--json", "--opening", "0", "--closing", "1"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["status"], "PASS")

            p_huge = Path(td) / "huge.csv"
            p_huge.write_text("Date,Description,Amount\n2026-01-01," + "A" * 140000 + ",1\n", encoding="utf-8")
            rc_h, out_h, _ = self._run_cli([str(p_huge), "--json"])
            self.assertEqual(rc_h, 2)
            self.assertEqual(json.loads(out_h)["status"], "INPUT_ERROR")


if __name__ == "__main__":
    unittest.main()
