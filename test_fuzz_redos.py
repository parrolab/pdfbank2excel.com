import csv
import datetime
import io
import random
import tempfile
import time
import unittest
from pathlib import Path

from ofx2csv import (
    is_formula_injection_risk,
    neutralize_csv_formula,
    parse_ofx_text,
    write_csv_from_ofx,
)
from reconcile import (
    _SUMMARY_ROW_RE,
    _parse_date_string,
    format_cents,
    parse_amount_to_cents,
    reconcile_csv,
)


def _fmt_regional(cents: int, style: str) -> str:
    sign = "-" if cents < 0 else ""
    ac = abs(cents)
    whole, frac = ac // 100, ac % 100
    if style == "us":
        return f"{sign}{whole:,}.{frac:02d}"
    if style == "eu":
        s = f"{whole:,}".replace(",", ".")
        return f"{sign}{s},{frac:02d}"
    if style == "space_eu":
        s = f"{whole:,}".replace(",", " ")
        return f"{sign}{s},{frac:02d}"
    if style == "paren" and cents < 0:
        return f"({whole:,}.{frac:02d})"
    if style == "drcr":
        suffix = "DR" if cents < 0 else "CR"
        return f"{whole:,}.{frac:02d} {suffix}"
    return f"{sign}{whole}.{frac:02d}"


def _generate_clean_ledger(
    rng: random.Random,
    n_rows: int,
    same_date_shuffle: bool = False,
    reverse_order: bool = False,
) -> tuple[int, int, list[tuple[str, str, int, int]]]:
    opening = rng.randint(10000, 5000000)
    bal = opening
    base_date = datetime.date(2026, 1, 2)
    rows: list[tuple[str, str, int, int]] = []
    cur_date = base_date

    for i in range(n_rows):
        if i > 0 and not (same_date_shuffle and 1 <= i <= 3):
            cur_date += datetime.timedelta(days=rng.randint(0, 2))
        amt = rng.randint(1, 150000)
        if rng.random() < 0.55:
            amt = -amt
        bal += amt
        rows.append((cur_date.isoformat(), f"MERCHANT {i + 1}", amt, bal))

    closing = bal
    if same_date_shuffle and len(rows) >= 4:
        # Force rows[1..3] onto the same date and shuffle their print order
        # Rebuild exact balances along a valid order first, then shuffle print positions
        block_date = rows[1][0]
        rebuilt = []
        b = rows[0][3]
        for idx in range(1, 4):
            amt = rows[idx][2]
            b += amt
            rebuilt.append((block_date, rows[idx][1], amt, b))
        rng.shuffle(rebuilt)
        rows[1:4] = rebuilt
        # Recompute tail balances from b
        for idx in range(4, len(rows)):
            b += rows[idx][2]
            rows[idx] = (rows[idx][0], rows[idx][1], rows[idx][2], b)
        closing = b

    if reverse_order:
        rows = list(reversed(rows))

    return opening, closing, rows


def _write_csv_rows(
    path: Path,
    opening: int,
    closing: int,
    rows: list[tuple[str, str, int, int]],
    style: str,
) -> None:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Date", "Description", "Amount", "Balance"])
    w.writerow(["2026-01-01", "Opening Balance", "", _fmt_regional(opening, style)])
    for dt, desc, amt, bal in rows:
        w.writerow([dt, desc, _fmt_regional(amt, style), _fmt_regional(bal, style)])
    w.writerow(["2026-01-31", "Closing Balance", "", _fmt_regional(closing, style)])
    path.write_text(buf.getvalue(), encoding="utf-8")


class TestAdversarialFuzzing1000(unittest.TestCase):
    def test_1000_seeded_adversarial_mutations(self) -> None:
        rng = random.Random(20261230)
        styles = ("us", "eu", "space_eu", "paren", "drcr")
        crashes = 0
        silent_false_pass = 0
        clean_pass = 0
        traps_caught = 0
        traps_total = 0
        formula_caught = 0
        formula_total = 0

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for case_id in range(1000):
                # Decouple regional style from mutation mode so every style crosses every mode
                style = styles[(case_id // 10) % len(styles)]
                n_rows = rng.randint(5, 16)
                p = td_path / f"case_{case_id}.csv"
                mode = case_id % 10

                try:
                    if mode in (0, 1, 2):
                        # Clean ledger (incl. same-date shuffle & reverse order)
                        opening, closing, rows = _generate_clean_ledger(
                            rng,
                            n_rows,
                            same_date_shuffle=(mode == 1),
                            reverse_order=(mode == 2),
                        )
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            clean_pass += 1
                        else:
                            self.fail(f"Clean case {case_id} (mode={mode}, style={style}) failed: {rep}")

                    elif mode == 3:
                        # 1-cent penny trap on random row amount
                        traps_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        idx = rng.randrange(len(rows))
                        dt, desc, amt, bal = rows[idx]
                        delta = rng.choice((-1, 1))
                        rows[idx] = (dt, desc, amt + delta, bal)
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            silent_false_pass += 1
                        elif rep.status == "MISMATCH":
                            traps_caught += 1
                        else:
                            self.fail(f"Trap case {case_id} (mode={mode}) returned unexpected {rep.status}: {rep}")

                    elif mode == 4:
                        # 1-cent closing balance fudge
                        traps_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        closing += rng.choice((-1, 1))
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            silent_false_pass += 1
                        elif rep.status == "MISMATCH":
                            traps_caught += 1
                        else:
                            self.fail(f"Trap case {case_id} (mode={mode}) returned unexpected {rep.status}: {rep}")

                    elif mode == 5:
                        # Dropped random non-zero row
                        traps_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        idx = rng.randrange(len(rows))
                        del rows[idx]
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            silent_false_pass += 1
                        elif rep.status == "MISMATCH":
                            traps_caught += 1
                        else:
                            self.fail(f"Trap case {case_id} (mode={mode}) returned unexpected {rep.status}: {rep}")

                    elif mode == 6:
                        # Sign flip on random row
                        traps_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        idx = rng.randrange(len(rows))
                        dt, desc, amt, bal = rows[idx]
                        rows[idx] = (dt, desc, -amt, bal)
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            silent_false_pass += 1
                        elif rep.status == "MISMATCH":
                            traps_caught += 1
                        else:
                            self.fail(f"Trap case {case_id} (mode={mode}) returned unexpected {rep.status}: {rep}")

                    elif mode == 7:
                        # Summary row pollution injected
                        traps_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        total_debits = sum(-r[2] for r in rows if r[2] < 0) or 100
                        rows.append(("2026-01-31", "Total Debits", -total_debits, closing))
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            silent_false_pass += 1
                        elif rep.status == "MISMATCH":
                            traps_caught += 1
                        else:
                            self.fail(f"Trap case {case_id} (mode={mode}) returned unexpected {rep.status}: {rep}")

                    elif mode == 8:
                        # Cross-year rollback or invalid Feb 29 date trap
                        traps_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        if case_id % 20 == 8:
                            # Dec 29 2025 -> Jan 03 2025 rollback
                            rows[0] = ("2025-12-29", rows[0][1], rows[0][2], rows[0][3])
                            rows[1] = ("2025-01-03", rows[1][1], rows[1][2], rows[1][3])
                        else:
                            rows[1] = ("2025-02-29", rows[1][1], rows[1][2], rows[1][3])
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p)
                        if rep.status == "PASS":
                            silent_false_pass += 1
                        elif rep.status == "MISMATCH":
                            traps_caught += 1
                        else:
                            self.fail(f"Trap case {case_id} (mode={mode}) returned unexpected {rep.status}: {rep}")

                    else:
                        # Formula injection payload test (both CSV check and OFX neutralization)
                        formula_total += 1
                        opening, closing, rows = _generate_clean_ledger(rng, n_rows)
                        payload = rng.choice(
                            [
                                "=CMD|' /C calc'!A0",
                                "+SUM(A1:A5)",
                                "  =HYPERLINK(\"https://example.test\")",
                                "@SUM(1,2)",
                                "\t-1+1",
                                "Merchant\n=1+1",
                            ]
                        )
                        dt, _, amt, bal = rows[0]
                        rows[0] = (dt, payload, amt, bal)
                        _write_csv_rows(p, opening, closing, rows, style)
                        rep = reconcile_csv(p, check_csv_safety=True)
                        safe = neutralize_csv_formula(payload)
                        if len(rep.csv_formula_warnings) >= 1 and safe.startswith("'"):
                            formula_caught += 1
                except Exception as exc:  # pragma: no cover
                    crashes += 1
                    self.fail(f"Crash on fuzz case {case_id} (mode={mode}): {exc!r}")

        self.assertEqual(crashes, 0)
        self.assertEqual(silent_false_pass, 0)
        self.assertEqual(clean_pass, 300)
        self.assertEqual(traps_caught, traps_total)
        self.assertEqual(traps_total, 600)
        self.assertEqual(formula_caught, formula_total)
        self.assertEqual(formula_total, 100)


class TestReDoSAndDoSImmunity(unittest.TestCase):
    def test_20000_char_redos_payloads_under_200ms(self) -> None:
        payloads = [
            "$" + " " * 20000 + "1.00",
            "1" * 20000 + "DR",
            "(" * 10000 + "123.45" + ")" * 10000,
            "1," * 10000 + "00",
            "1." * 10000 + "00",
            " " * 19995 + "=CMD",
            "A\n" * 10000 + "=1+1",
            "Total " + " " * 19990 + "Debits",
            "2026/" + "1" * 19995,
            "Jan " + " " * 19995 + "12",
            "<OFX><STMTRS><BANKTRANLIST><STMTTRN><NAME>" + "A" * 20000 + "<TRNAMT>-1.00</STMTTRN></BANKTRANLIST></STMTRS></OFX>",
            "<OFX><STMTRS><BANKTRANLIST>" + "<NAME>" * 3000 + "</BANKTRANLIST></STMTRS></OFX>",
            "<OFX><STMTRS><BANKTRANLIST><STMTTRN><NAME><![CDATA[" + "<" * 20000 + "]]></NAME><TRNAMT>-1.00</STMTTRN></BANKTRANLIST></STMTRS></OFX>",
            "<OFX>" + "<TAG attr='" + "x" * 20000 + "'>",
            "<OFX>" + "<![CDATA[" * 4000,
            "<OFX>" + "<!--" * 4000,
            "<OFX>" + "<?" * 4000,
            "<OFX><TAG" + " " * 20000 + ">",
            "<OFX>" + "<" * 64000 + ">",
            "<?xml " + "A" * 16000 + "?><OFX/>",
            "<OFX>" + "<LEDGERBAL><BALAMT>0</BALAMT></LEDGERBAL></STMTRS>" * 4000 + "</OFX>",
        ]

        for idx, payload in enumerate(payloads):
            t0 = time.perf_counter()
            try:
                parse_amount_to_cents(payload)
            except ValueError:
                pass
            _parse_date_string(payload, "mdy")
            _SUMMARY_ROW_RE.match(payload)
            is_formula_injection_risk(payload)
            neutralize_csv_formula(payload)
            if "<OFX" in payload:
                doc = parse_ofx_text(payload)
                write_csv_from_ofx(doc)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(
                elapsed_ms,
                200.0,
                f"ReDoS threshold exceeded on payload #{idx}: {elapsed_ms:.1f}ms",
            )

    def test_hamiltonian_combinatorial_dos_immunity(self) -> None:
        # 1. Size guard: 12 identical-date rows (12! = 479M) rejected in O(1)
        lines = ["Date,Description,Amount,Balance", "2026-01-01,Opening Balance,,100.00"]
        for i in range(12):
            lines.append(f"2026-01-15,ZERO FEE {i},0.00,99.99")
        lines.append("2026-01-31,Closing Balance,,100.00")

        # 2. Step-budget guard: 8-row eligible block where 7 zero-amount rows all chain at 100.00
        #    and the 8th fails at 99.99 (7! = 5,040 > MAX_HAMILTONIAN_STEPS=5,000)
        step_lines = ["Date,Description,Amount,Balance", "2026-01-01,Opening Balance,,100.00"]
        for i in range(7):
            step_lines.append(f"2026-01-15,ZERO FEE {i},0.00,100.00")
        step_lines.append("2026-01-15,BAD FINAL,0.00,99.99")
        step_lines.append("2026-01-31,Closing Balance,,100.00")

        with tempfile.TemporaryDirectory() as td:
            for name, payload_lines in (("dos_12.csv", lines), ("dos_8_steps.csv", step_lines)):
                p = Path(td) / name
                p.write_text("\n".join(payload_lines), encoding="utf-8")
                t0 = time.perf_counter()
                rep = reconcile_csv(p)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(rep.status, "MISMATCH")
                self.assertLess(elapsed_ms, 50.0, f"Hamiltonian cap failed on {name}: {elapsed_ms:.1f}ms")


if __name__ == "__main__":
    unittest.main()
