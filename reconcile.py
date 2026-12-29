#!/usr/bin/env python3
"""
Deterministic integer-cent double-entry verifier for converted bank statements.

Catches silent OCR/LLM extraction errors before importing CSV/Excel into QuickBooks,
Xero, Wave, or tax workbooks:
  - Invariant A: opening_cents + sum(signed_amount_cents) == closing_cents
  - Invariant B: prev_balance_cents + row_amount_cents == row_balance_cents (every row)
  - Optional OWASP CSV formula-injection check on text columns (=, +, -, @ prefixes)

Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

CURRENCY_PREFIX_RE = re.compile(r"^(?:USD|EUR|GBP|CAD|AUD|INR|ZAR|SGD|[$€£₹¥])\s*", re.I)
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def parse_amount_to_cents(raw: str | int | float | None) -> Optional[int]:
    """Parse US/UK, Indian Lakh/Crore, European decimal-comma, (neg), or DR/CR amounts to integer cents."""
    if raw is None:
        return None
    if isinstance(raw, int):
        return raw * 100
    s = str(raw).strip()
    if not s or s in {"-", "--", "N/A", "null", "None"}:
        return None

    negative = False

    # Trailing DR/CR indicators (common in UK, Indian, and corporate bank statements)
    dr_cr = re.search(r"\b(DR|CR)\b\.?$", s, re.I)
    if dr_cr:
        if dr_cr.group(1).upper() == "DR":
            negative = True
        s = s[: dr_cr.start()].strip()

    # Accounting parentheses e.g. (125.50)
    if s.startswith("(") and s.endswith(")"):
        negative = True
        s = s[1:-1].strip()

    # Leading sign
    if s.startswith("-"):
        negative = True
        s = s[1:].strip()
    elif s.startswith("+"):
        s = s[1:].strip()

    # Strip currency symbols/codes and non-breaking spaces
    s = s.replace("\u00a0", " ").strip()
    s = CURRENCY_PREFIX_RE.sub("", s).strip()
    if s.startswith("-"):
        negative = True
        s = s[1:].strip()

    # Remove spaces used as thousands separators (e.g. "1 234,56")
    s = s.replace(" ", "")

    # Determine decimal separator:
    # - Both '.' and ',' present -> whichever appears last is the decimal separator
    # - Only ',' present -> decimal if followed by exactly 1-2 digits at end; else thousands (e.g. 1,25,000)
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            # European format: 1.234,56
            s = s.replace(".", "").replace(",", ".")
        else:
            # US/UK/Indian Lakh format: 12,34,567.89 or 1,234.56
            s = s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            s = f"{parts[0]}.{parts[1]}"
        else:
            s = s.replace(",", "")

    m = re.fullmatch(r"(\d+)(?:\.(\d+))?", s)
    if not m:
        raise ValueError(f"Unparseable monetary amount: {raw!r}")

    whole = int(m.group(1))
    frac = m.group(2) or ""
    if len(frac) > 2:
        raise ValueError(f"Sub-cent precision not supported in integer-cent mode: {raw!r}")
    cents = whole * 100 + int(frac.ljust(2, "0"))
    return -cents if negative else cents


def format_cents(cents: int) -> str:
    sign = "-" if cents < 0 else ""
    abs_c = abs(cents)
    return f"{sign}{abs_c // 100:,}.{abs_c % 100:02d}"


@dataclass
class RowMismatch:
    row_number: int
    date: str
    description: str
    expected_balance_cents: int
    printed_balance_cents: int
    diff_cents: int


@dataclass
class FormulaWarning:
    row_number: int
    column: str
    value: str


@dataclass
class ReconciliationReport:
    file: str
    status: str  # "PASS" | "MISMATCH" | "UNVERIFIABLE"
    row_count: int
    opening_cents: Optional[int]
    closing_cents: Optional[int]
    total_credits_cents: int
    total_debits_cents: int
    computed_closing_cents: Optional[int]
    statement_diff_cents: Optional[int]
    running_balance_checked: int
    running_balance_mismatches: list[RowMismatch]
    csv_formula_warnings: list[FormulaWarning]


def _pick_column(headers: list[str], candidates: tuple[str, ...]) -> Optional[str]:
    lowered = {h.strip().lower(): h for h in headers}
    for cand in candidates:
        if cand in lowered:
            return lowered[cand]
    return None


def reconcile_csv(
    path: Path,
    opening: Optional[str] = None,
    closing: Optional[str] = None,
    check_csv_safety: bool = False,
) -> ReconciliationReport:
    text = path.read_text(encoding="utf-8-sig")
    reader = csv.DictReader(text.splitlines())
    if not reader.fieldnames:
        raise ValueError(f"Empty CSV or missing header row: {path}")

    headers = list(reader.fieldnames)
    date_col = _pick_column(headers, ("date", "transaction date", "posted date", "txn date"))
    desc_col = _pick_column(headers, ("description", "memo", "payee", "narration", "details"))
    amount_col = _pick_column(headers, ("amount", "signed amount", "signed_amount"))
    debit_col = _pick_column(headers, ("debit", "withdrawal", "withdrawals", "outflow"))
    credit_col = _pick_column(headers, ("credit", "deposit", "deposits", "inflow"))
    bal_col = _pick_column(headers, ("balance", "running balance", "running_balance"))

    if not amount_col and not (debit_col or credit_col):
        raise ValueError("CSV must include an 'Amount' column or 'Debit'/'Credit' columns.")

    rows = list(reader)
    opening_cents = parse_amount_to_cents(opening) if opening is not None else None
    closing_cents = parse_amount_to_cents(closing) if closing is not None else None

    total_credits = 0
    total_debits = 0
    prev_bal: Optional[int] = opening_cents
    rb_checked = 0
    mismatches: list[RowMismatch] = []
    formula_warnings: list[FormulaWarning] = []
    txn_rows = 0

    for idx, row in enumerate(rows, start=2):  # 1-based CSV line number (header = 1)
        desc = (row.get(desc_col, "") if desc_col else "").strip()
        date_val = (row.get(date_col, "") if date_col else "").strip()

        if check_csv_safety:
            for col_name in (date_col, desc_col):
                if col_name:
                    val = row.get(col_name, "") or ""
                    if val.startswith(FORMULA_PREFIXES):
                        formula_warnings.append(
                            FormulaWarning(row_number=idx, column=col_name, value=val)
                        )

        # Detect explicit opening/closing balance summary rows inside CSV if present
        low_desc = desc.lower()
        row_bal = parse_amount_to_cents(row.get(bal_col)) if bal_col else None
        if low_desc in {"opening balance", "beginning balance", "balance brought forward"}:
            if opening_cents is None and row_bal is not None:
                opening_cents = row_bal
                prev_bal = row_bal
            continue
        if low_desc in {"closing balance", "ending balance", "balance carried forward"}:
            if closing_cents is None and row_bal is not None:
                closing_cents = row_bal
            continue

        # Compute signed amount in exact integer cents
        signed_cents: Optional[int] = None
        if amount_col and (row.get(amount_col) or "").strip():
            signed_cents = parse_amount_to_cents(row.get(amount_col))
        else:
            d_val = parse_amount_to_cents(row.get(debit_col)) if debit_col else None
            c_val = parse_amount_to_cents(row.get(credit_col)) if credit_col else None
            if d_val is not None or c_val is not None:
                signed_cents = (abs(c_val) if c_val is not None else 0) - (
                    abs(d_val) if d_val is not None else 0
                )

        if signed_cents is None:
            continue

        txn_rows += 1
        if signed_cents >= 0:
            total_credits += signed_cents
        else:
            total_debits += -signed_cents

        if row_bal is not None:
            if prev_bal is not None:
                expected = prev_bal + signed_cents
                rb_checked += 1
                if expected != row_bal:
                    mismatches.append(
                        RowMismatch(
                            row_number=idx,
                            date=date_val,
                            description=desc,
                            expected_balance_cents=expected,
                            printed_balance_cents=row_bal,
                            diff_cents=row_bal - expected,
                        )
                    )
            prev_bal = row_bal

    if closing_cents is None and prev_bal is not None and txn_rows > 0:
        closing_cents = prev_bal

    computed_closing: Optional[int] = None
    statement_diff: Optional[int] = None
    if opening_cents is not None:
        computed_closing = opening_cents + total_credits - total_debits
        if closing_cents is not None:
            statement_diff = closing_cents - computed_closing

    if statement_diff is None and rb_checked == 0:
        status = "UNVERIFIABLE"
    elif (statement_diff is not None and statement_diff != 0) or len(mismatches) > 0:
        status = "MISMATCH"
    else:
        status = "PASS"

    return ReconciliationReport(
        file=str(path),
        status=status,
        row_count=txn_rows,
        opening_cents=opening_cents,
        closing_cents=closing_cents,
        total_credits_cents=total_credits,
        total_debits_cents=total_debits,
        computed_closing_cents=computed_closing,
        statement_diff_cents=statement_diff,
        running_balance_checked=rb_checked,
        running_balance_mismatches=mismatches,
        csv_formula_warnings=formula_warnings,
    )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify bank statement CSV exports with exact integer-cent double-entry reconciliation."
    )
    parser.add_argument("csv_file", type=Path, help="Path to converted bank statement CSV file")
    parser.add_argument("--opening", help="Statement opening balance (overrides CSV opening row)")
    parser.add_argument("--closing", help="Statement closing balance (overrides CSV closing/last balance)")
    parser.add_argument(
        "--check-csv-safety",
        action="store_true",
        help="Flag OWASP CSV formula-injection prefixes (=, +, -, @) in text columns",
    )
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    args = parser.parse_args(argv)

    report = reconcile_csv(
        args.csv_file,
        opening=args.opening,
        closing=args.closing,
        check_csv_safety=args.check_csv_safety,
    )

    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        badge = {"PASS": "PASS ($0.00 discrepancy)", "MISMATCH": "MISMATCH", "UNVERIFIABLE": "UNVERIFIABLE"}[
            report.status
        ]
        print(f"File: {report.file}")
        print(f"Status: {badge}")
        print(f"Transactions: {report.row_count} | Running-balance transitions checked: {report.running_balance_checked}")
        if report.opening_cents is not None:
            print(
                f"Opening: {format_cents(report.opening_cents)} | "
                f"Credits: +{format_cents(report.total_credits_cents)} | "
                f"Debits: -{format_cents(report.total_debits_cents)}"
            )
        if report.computed_closing_cents is not None and report.closing_cents is not None:
            print(
                f"Computed Closing: {format_cents(report.computed_closing_cents)} | "
                f"Printed Closing: {format_cents(report.closing_cents)} | "
                f"Diff: {format_cents(report.statement_diff_cents or 0)}"
            )
        if report.running_balance_mismatches:
            print("\nFlagged Running-Balance Mismatches:")
            for m in report.running_balance_mismatches:
                print(
                    f"  Line {m.row_number} ({m.date} | {m.description}): "
                    f"expected {format_cents(m.expected_balance_cents)}, "
                    f"printed {format_cents(m.printed_balance_cents)} "
                    f"(diff {format_cents(m.diff_cents)})"
                )
        if report.csv_formula_warnings:
            print("\nOWASP CSV Formula-Injection Warnings:")
            for w in report.csv_formula_warnings:
                print(f"  Line {w.row_number} [{w.column}]: {w.value!r}")

    return 0 if report.status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
