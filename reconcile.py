#!/usr/bin/env python3
"""
Deterministic integer-cent balance verifier for converted bank statements.

Catches 5 classes of silent OCR / LLM / converter errors before data enters QuickBooks,
Xero, Wave, or tax workbooks:
  1. $0.01 balance fudging & statement equation breaks:
       opening_cents + sum(signed_amount_cents) == closing_cents
  2. Row-by-row running balance chain breaks (dropped rows & cross-page gaps):
       prev_balance_cents + sum(row_amount_cents) == next_printed_balance_cents
  3. Same-date multi-transaction out-of-order print sequences:
       Zero-tamper integer-cent bounded permutation verification (max 8 rows / 5,000 steps)
  4. Cross-year date rollbacks (e.g. 2025-12-29 -> 2025-01-03) & invalid calendar dates (2025-02-29)
  5. Debit/credit sign flips & suspected summary-row pollution

Supports CSV, QFX, OFX (v1 SGML & v2 XML), and QBO inputs with zero external dependencies
(Python 3.9+ stdlib only).

Exit codes:
  0 = PASS (verified $0.00 discrepancy)
  1 = MISMATCH / FAIL (arithmetic mismatch, penny trap, sign flip, invalid date, cross-year rollback)
  2 = UNVERIFIABLE / INPUT_ERROR (missing anchors, unreadable file, invalid input)
"""

from __future__ import annotations

import argparse
import csv
import datetime
import io
import json
import math
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional

from ofx2csv import (
    OfxDocument,
    _is_valid_thousands_grouping,
    is_formula_injection_risk,
    normalize_monetary_string,
    parse_ofx_file,
    sanitize_terminal_text,
)

__all__ = [
    "DateAnomaly",
    "FormulaWarning",
    "ReconciliationReport",
    "RowMismatch",
    "SameDateReorder",
    "SummaryRowWarning",
    "format_cents",
    "parse_amount_to_cents",
    "reconcile_csv",
    "reconcile_file",
    "reconcile_ofx",
    "reconcile_ofx_document",
    "main",
]

MAX_AMOUNT_LEN = 128
MAX_DATE_LEN = 64
MAX_HAMILTONIAN_BLOCK = 8
MAX_HAMILTONIAN_STEPS = 5000

_CURRENCY_CODES = (
    r"USD|EUR|GBP|CAD|AUD|INR|ZAR|SGD|CHF|NZD|CZK|PLN|PHP|MXN|BRL|JPY|KRW|HKD|SEK|NOK|DKK|RON|KZT|NGN"
)
_CURRENCY_SYMBOLS = r"[$€£₹¥₱]|R\$|Kč|Kc|zł"
CURRENCY_PREFIX_RE = re.compile(rf"^({_CURRENCY_CODES}|{_CURRENCY_SYMBOLS})\s*", re.I)
CURRENCY_SUFFIX_RE = re.compile(rf"\s*({_CURRENCY_CODES}|{_CURRENCY_SYMBOLS})$", re.I)
DR_CR_SUFFIX_RE = re.compile(r"(?:^|\s|\d)(DR|CR)\.?$", re.I)
GLUED_SIGN_SUFFIX_RE = re.compile(r"\(([+-])\)$")

_SYMBOL_TO_CURRENCY = {
    "€": "EUR",
    "£": "GBP",
    "₹": "INR",
    "₱": "PHP",
    "r$": "BRL",
    "kč": "CZK",
    "kc": "CZK",
    "zł": "PLN",
    "$": "$",
    "¥": "¥",
}
_DOLLAR_ISO_CURRENCIES = frozenset({"USD", "CAD", "AUD", "NZD", "SGD", "HKD", "MXN"})
_YEN_ISO_CURRENCIES = frozenset({"JPY", "CNY"})
_DOT_DECIMAL_CURRENCIES = frozenset(
    {"USD", "GBP", "INR", "CAD", "AUD", "NZD", "SGD", "HKD", "MXN", "JPY", "$", "£", "₹", "¥"}
)

# Exact opening/closing balance row labels inside CSV exports
_OPENING_ROW_LABELS = frozenset(
    {
        "opening balance",
        "beginning balance",
        "previous balance",
        "prior balance",
        "balance brought forward",
        "balance b/f",
        "brought forward",
        "alter saldo",
        "ancien solde",
        "saldo anterior",
        "saldo awal",
    }
)
_CLOSING_ROW_LABELS = frozenset(
    {
        "closing balance",
        "ending balance",
        "new balance",
        "balance carried forward",
        "balance c/f",
        "carried forward",
        "neuer saldo",
        "nouveau solde",
        "saldo atual",
        "saldo akhir",
    }
)

# Precise summary/subtotal row pollution phrases (intentionally avoids bare merchant words like "total").
_SUMMARY_ROW_RE = re.compile(
    r"^(?:"
    r"totals?"
    r"|sub[\s-]?totals?"
    r"|grand\s+total"
    r"|page\s+(?:sub)?total"
    r"|statement\s+total"
    r"|total\s+(?:debits?|credits?|withdrawals?|deposits?|payments?|purchases?|charges?|fees?|interest|activity|additions?|subtractions?|checks?|cheques?|amount|transactions?)"
    r"|ending\s+total"
    r"|summary\s+total"
    r"|net\s+(?:change|activity|total)"
    r")(?:\b|[\s:.-]|$)",
    re.I,
)

# Date parsing patterns (strictly linear, bounded quantifiers, no ReDoS)
_ISO_DATE_RE = re.compile(
    r"^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})"
    r"(?:(?:[T\s](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?)?(Z|([+-])(\d{2}):?(\d{2}))?)?$"
)
_SEP_DATE_RE = re.compile(r"^(\d{1,2})([/.-])(\d{1,2})\2(\d{2,4})$")
_YEARLESS_NUM_DATE_RE = re.compile(r"^(\d{1,2})([/.-])(\d{1,2})$")
_MONTH_MAP = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}
_MDY_TEXT_RE = re.compile(r"^([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:,?\s+(\d{4}))?$")
_DMY_TEXT_RE = re.compile(r"^(\d{1,2})\s+([A-Za-z]{3,9})\.?(?:,?\s+(\d{4}))?$")


def _normalize_currency_token(raw_tok: str) -> str:
    low = raw_tok.strip().lower()
    if low in _SYMBOL_TO_CURRENCY:
        return _SYMBOL_TO_CURRENCY[low]
    return raw_tok.strip().upper()


def _currencies_are_compatible(currencies: set[str]) -> bool:
    """Return True if all declared/embedded currency markers can represent one single currency."""
    if len(currencies) <= 1:
        return True
    concrete = {c for c in currencies if c not in {"$", "¥"}}
    if len(concrete) > 1:
        return False
    if "$" in currencies and "¥" in currencies:
        return False
    if "$" in currencies and concrete and not (concrete <= _DOLLAR_ISO_CURRENCIES):
        return False
    if "¥" in currencies and concrete and not (concrete <= _YEN_ISO_CURRENCIES):
        return False
    return True


def _parse_amount_with_currency(
    raw: str | int | float | Decimal | None,
    comma_mode: str = "auto",
) -> tuple[Optional[int], Optional[str]]:
    """
    Parse monetary value into (exact_integer_cents_or_None, normalized_currency_or_None).

    Never uses IEEE-754 float multiplication. Rejects NaN/Inf, conflicting/double signs,
    malformed internal spacing, ambiguous single-comma 3-digit values without an established
    convention, and non-zero sub-cent digits.
    """
    if raw is None:
        return None, None
    if isinstance(raw, bool):
        raise ValueError(f"Boolean is not a valid monetary amount: {raw!r}")
    if isinstance(raw, int):
        return raw * 100, None
    if isinstance(raw, float):
        if not math.isfinite(raw):
            raise ValueError(f"Non-finite monetary amount: {raw!r}")
        raw = Decimal(str(raw))
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            raise ValueError(f"Non-finite monetary amount: {raw!r}")
        # Use exact as_tuple() digit arithmetic (never truncated by decimal.getcontext().prec)
        sign_bit, digits, exp = raw.as_tuple()
        if not isinstance(exp, int):
            raise ValueError(f"Non-finite monetary amount: {raw!r}")
        if not digits:
            return 0, None
        shift = exp + 2
        if shift >= 0:
            int_val = int("".join(str(d) for d in digits)) * (10**shift)
        else:
            cut = -shift
            if cut >= len(digits):
                if any(d != 0 for d in digits):
                    raise ValueError(f"Sub-cent precision not supported in integer-cent mode: {raw!r}")
                return 0, None
            if any(d != 0 for d in digits[-cut:]):
                raise ValueError(f"Sub-cent precision not supported in integer-cent mode: {raw!r}")
            int_val = int("".join(str(d) for d in digits[:-cut]))
        if int_val == 0:
            return 0, None
        return (-int_val if sign_bit else int_val), None

    s = str(raw).strip()
    if not s or s in {"-", "--", "—", "N/A", "n/a", "null", "None"}:
        return None, None
    if len(s) > MAX_AMOUNT_LEN:
        raise ValueError(f"Monetary amount exceeds maximum length ({MAX_AMOUNT_LEN} chars)")

    negative = False
    sign_count = 0
    currency: Optional[str] = None

    # Strip non-breaking / narrow no-break spaces to normal spaces first
    s = s.replace("\u00a0", " ").replace("\u202f", " ").strip()

    # Glued trailing (+) / (-) e.g. "123.45(-)"
    m_glued = GLUED_SIGN_SUFFIX_RE.search(s)
    if m_glued:
        sign_count += 1
        if m_glued.group(1) == "-":
            negative = True
        s = s[: m_glued.start()].strip()

    # Trailing DR/CR indicators (supports "100.00 DR", "100.00DR", "100.00 Cr.")
    dr_cr = DR_CR_SUFFIX_RE.search(s)
    if dr_cr:
        sign_count += 1
        if dr_cr.group(1).upper() == "DR":
            negative = True
        s = s[: dr_cr.start(1)].strip()

    # Accounting parentheses e.g. (125.50) or ($1,234.56)
    if s.startswith("(") and s.endswith(")"):
        sign_count += 1
        negative = True
        s = s[1:-1].strip()

    # Leading sign (before currency)
    if s.startswith("-"):
        sign_count += 1
        negative = True
        s = s[1:].strip()
    elif s.startswith("+"):
        sign_count += 1
        s = s[1:].strip()

    # Extract & strip leading/trailing currency symbols or ISO codes
    m_cur_pre = CURRENCY_PREFIX_RE.match(s)
    if m_cur_pre:
        currency = _normalize_currency_token(m_cur_pre.group(1))
        s = s[m_cur_pre.end() :].strip()
    m_cur_suf = CURRENCY_SUFFIX_RE.search(s)
    if m_cur_suf:
        suf_cur = _normalize_currency_token(m_cur_suf.group(1))
        if currency is not None and not _currencies_are_compatible({currency, suf_cur}):
            raise ValueError(f"Conflicting currencies in monetary amount: {raw!r}")
        if currency is None or currency in {"$", "¥"}:
            currency = suf_cur
        s = s[: m_cur_suf.start()].strip()

    # Sign after currency symbol (e.g. "$-45.00" or "EUR -84,56")
    if s.startswith("-"):
        sign_count += 1
        negative = True
        s = s[1:].strip()
    elif s.startswith("+"):
        sign_count += 1
        s = s[1:].strip()

    # Trailing sign (e.g. "84,56-")
    if s.endswith("-") and len(s) > 1:
        sign_count += 1
        negative = True
        s = s[:-1].strip()
    elif s.endswith("+") and len(s) > 1:
        sign_count += 1
        s = s[:-1].strip()

    if sign_count > 1:
        raise ValueError(f"Malformed or conflicting signs in monetary amount: {raw!r}")

    # Validate space-thousands grouping before removing internal spaces (rejects "1 2 3.00")
    if " " in s:
        sep_idx = max(s.rfind("."), s.rfind(","))
        int_part = s[:sep_idx] if sep_idx != -1 else s
        frac_part = s[sep_idx:] if sep_idx != -1 else ""
        if " " in frac_part:
            raise ValueError(f"Unparseable monetary amount: {raw!r}")
        space_parts = int_part.split(" ")
        if not _is_valid_thousands_grouping(space_parts, allow_indian=False):
            raise ValueError(f"Malformed space-thousands grouping in monetary amount: {raw!r}")
        s = "".join(space_parts) + frac_part

    eff_comma_mode = comma_mode
    if eff_comma_mode == "auto":
        if currency in _DOT_DECIMAL_CURRENCIES:
            eff_comma_mode = "thousands"
        else:
            eff_comma_mode = "strict"

    norm = normalize_monetary_string(s, comma_mode=eff_comma_mode)
    if norm is None:
        raise ValueError(f"Unparseable monetary amount: {raw!r}")

    whole_str, frac = norm
    if len(frac) > 2:
        # Allow exact trailing zeros (e.g. OFX -00000000001500.0000) without losing precision
        if set(frac[2:]) <= {"0"}:
            frac = frac[:2]
        else:
            raise ValueError(f"Sub-cent precision not supported in integer-cent mode: {raw!r}")

    cents = int(whole_str) * 100 + int(frac.ljust(2, "0"))
    if cents == 0:
        return 0, currency
    return (-cents if negative else cents), currency


def parse_amount_to_cents(
    raw: str | int | float | Decimal | None,
    comma_mode: str = "auto",
) -> Optional[int]:
    """
    Parse US/UK, Indian Lakh/Crore, European decimal-comma, space-thousands,
    parenthesized negatives, glued (-)/(+), or DR/CR amounts to exact integer cents.

    Never uses IEEE-754 float multiplication. Rejects NaN/Inf and non-zero sub-cent digits.
    """
    cents, _ = _parse_amount_with_currency(raw, comma_mode=comma_mode)
    return cents


def _parse_explicit_anchor_arg(flag_name: str, raw: Optional[str], comma_mode: str = "auto") -> Optional[int]:
    if raw is None:
        return None
    cents = parse_amount_to_cents(raw, comma_mode=comma_mode)
    if cents is None:
        raise ValueError(f"Invalid {flag_name} balance value: {raw!r}")
    return cents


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
    suspected_cause: str = ""  # e.g. "sign_flip", "penny_trap", "summary_row_pollution"


@dataclass
class FormulaWarning:
    row_number: int
    column: str
    value: str


@dataclass
class DateAnomaly:
    row_number: int
    date: str
    kind: str  # "invalid_date" | "cross_year_rollback" | "date_out_of_order"
    detail: str


@dataclass
class SameDateReorder:
    date: str
    original_rows: list[int]
    reordered_rows: list[int]


@dataclass
class SummaryRowWarning:
    row_number: int
    date: str
    description: str
    amount_cents: int
    detail: str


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
    input_format: str = "csv"
    order_detected: str = "asc"  # "asc" | "desc"
    date_anomalies: list[DateAnomaly] = field(default_factory=list)
    same_date_reorders: list[SameDateReorder] = field(default_factory=list)
    summary_row_warnings: list[SummaryRowWarning] = field(default_factory=list)
    duplicate_fitids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class _TxnRow:
    row_number: int
    date_raw: str
    description: str
    signed_cents: int
    balance_cents: Optional[int]
    parsed_date: Optional[datetime.date] = None
    date_valid: bool = True
    is_suspected_summary: bool = False


def _pick_column(headers: list[str], candidates: tuple[str, ...]) -> Optional[str]:
    lowered = {h.strip().lower(): h for h in headers}
    for cand in candidates:
        if cand in lowered:
            return lowered[cand]
    return None


def _infer_slash_date_order(raw_dates: list[str]) -> str:
    """Infer 'dmy' vs 'mdy' across all dated and yearless numeric slash/dash dates in a file."""
    dmy_votes = 0
    mdy_votes = 0
    for s in raw_dates:
        s = s.strip()
        if not s or len(s) > MAX_DATE_LEN:
            continue
        m = _SEP_DATE_RE.match(s) or _YEARLESS_NUM_DATE_RE.match(s)
        if not m:
            continue
        a, sep, b = int(m.group(1)), m.group(2), int(m.group(3))
        if sep == ".":
            dmy_votes += 1
        elif a > 12 and 1 <= b <= 12:
            dmy_votes += 10
        elif b > 12 and 1 <= a <= 12:
            mdy_votes += 10
    return "dmy" if dmy_votes > mdy_votes else "mdy"


def _parse_date_string(raw: str, sep_order: str) -> tuple[Optional[datetime.date], bool]:
    """
    Parse a date cell.
    Returns (date_obj, is_valid):
      - (date, True) for valid dated rows
      - (None, True) for empty or yearless/unparseable-format non-date text
      - (None, False) when text clearly looks like a calendar date/timestamp but is illegal
    """
    s = (raw or "").strip()
    if not s:
        return None, True
    if len(s) > MAX_DATE_LEN:
        return None, False

    m_iso = _ISO_DATE_RE.match(s)
    if m_iso:
        y, mo, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        try:
            dt = datetime.date(y, mo, d)
        except ValueError:
            return None, False
        if m_iso.group(4) is not None:
            hh, mm = int(m_iso.group(4)), int(m_iso.group(5))
            ss = int(m_iso.group(6)) if m_iso.group(6) is not None else 0
            if not (0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59):
                return None, False
        if m_iso.group(9) is not None:
            tz_h, tz_m = int(m_iso.group(9)), int(m_iso.group(10))
            if not (0 <= tz_h <= 23 and 0 <= tz_m <= 59):
                return None, False
        return dt, True

    m_sep = _SEP_DATE_RE.match(s)
    if m_sep:
        a, sep, b, y_raw = int(m_sep.group(1)), m_sep.group(2), int(m_sep.group(3)), int(m_sep.group(4))
        # POSIX/strptime 2-digit year pivot: 69-99 -> 1969-1999, 00-68 -> 2000-2068
        if len(m_sep.group(4)) == 2:
            y = (1900 + y_raw) if y_raw >= 69 else (2000 + y_raw)
        else:
            y = y_raw
        order = "dmy" if sep == "." else sep_order
        mo, d = (b, a) if order == "dmy" else (a, b)
        try:
            return datetime.date(y, mo, d), True
        except ValueError:
            return None, False

    m_mdy = _MDY_TEXT_RE.match(s)
    if m_mdy and m_mdy.group(1).lower() in _MONTH_MAP:
        mo = _MONTH_MAP[m_mdy.group(1).lower()]
        d = int(m_mdy.group(2))
        y = int(m_mdy.group(3)) if m_mdy.group(3) else None
        if y is None:
            # Validate day within leap-safe month bounds (month 2 allows up to 29 when year unknown)
            try:
                datetime.date(2024, mo, d)
                return None, True
            except ValueError:
                return None, False
        try:
            return datetime.date(y, mo, d), True
        except ValueError:
            return None, False

    m_dmy = _DMY_TEXT_RE.match(s)
    if m_dmy and m_dmy.group(2).lower() in _MONTH_MAP:
        d = int(m_dmy.group(1))
        mo = _MONTH_MAP[m_dmy.group(2).lower()]
        y = int(m_dmy.group(3)) if m_dmy.group(3) else None
        if y is None:
            try:
                datetime.date(2024, mo, d)
                return None, True
            except ValueError:
                return None, False
        try:
            return datetime.date(y, mo, d), True
        except ValueError:
            return None, False

    # Validate yearless numeric dates (e.g. 02/30 -> invalid, 01/15 -> valid yearless)
    m_yl = _YEARLESS_NUM_DATE_RE.match(s)
    if m_yl:
        a, sep, b = int(m_yl.group(1)), m_yl.group(2), int(m_yl.group(3))
        order = "dmy" if sep == "." else sep_order
        mo, d = (b, a) if order == "dmy" else (a, b)
        try:
            datetime.date(2024, mo, d)
            return None, True
        except ValueError:
            return None, False

    return None, True


def _analyze_dates(txns: list[_TxnRow]) -> list[DateAnomaly]:
    """Detect invalid calendar dates (e.g. non-leap Feb 29), cross-year rollbacks, and backward dates."""
    anomalies: list[DateAnomaly] = []

    for t in txns:
        if not t.date_valid:
            anomalies.append(
                DateAnomaly(
                    row_number=t.row_number,
                    date=t.date_raw,
                    kind="invalid_date",
                    detail=f"Invalid calendar date {t.date_raw!r}",
                )
            )

    dated = [t for t in txns if t.parsed_date is not None]
    if len(dated) < 2:
        return anomalies

    prev = dated[0]
    for cur in dated[1:]:
        assert prev.parsed_date is not None and cur.parsed_date is not None
        delta_days = (cur.parsed_date - prev.parsed_date).days
        if delta_days < 0:
            # Classic cross-year OCR/export rollback: Nov/Dec -> Jan/Feb stamped with the same year
            # (or jumping backward ~10-12 months).
            if (
                prev.parsed_date.month >= 11
                and cur.parsed_date.month <= 2
                and prev.parsed_date.year == cur.parsed_date.year
                and delta_days <= -270
            ):
                anomalies.append(
                    DateAnomaly(
                        row_number=cur.row_number,
                        date=cur.date_raw,
                        kind="cross_year_rollback",
                        detail=(
                            f"Date jumped backward {abs(delta_days)} days from "
                            f"{prev.parsed_date.isoformat()} to {cur.parsed_date.isoformat()} "
                            f"(likely missing Dec->Jan year rollover)"
                        ),
                    )
                )
            elif delta_days <= -270:
                anomalies.append(
                    DateAnomaly(
                        row_number=cur.row_number,
                        date=cur.date_raw,
                        kind="cross_year_rollback",
                        detail=(
                            f"Date jumped backward {abs(delta_days)} days from "
                            f"{prev.parsed_date.isoformat()} to {cur.parsed_date.isoformat()}"
                        ),
                    )
                )
            else:
                anomalies.append(
                    DateAnomaly(
                        row_number=cur.row_number,
                        date=cur.date_raw,
                        kind="date_out_of_order",
                        detail=(
                            f"Date moved backward {abs(delta_days)} day(s) from "
                            f"{prev.parsed_date.isoformat()} to {cur.parsed_date.isoformat()}"
                        ),
                    )
                )
        prev = cur

    return anomalies


def _check_chain(
    txns: list[_TxnRow],
    opening_cents: Optional[int],
) -> tuple[int, list[RowMismatch]]:
    """
    Verify running-balance checkpoints across ALL rows without modifying any numbers.
    Rows without a printed running balance still accumulate into the next checkpoint
    so missing intermediate balances never cause silent false PASS or false MISMATCH.
    """
    running_expected = opening_cents
    last_anchor = opening_cents
    unbalanced_since_anchor = 0
    rb_checked = 0
    mismatches: list[RowMismatch] = []

    for t in txns:
        if running_expected is not None:
            running_expected += t.signed_cents

        if t.balance_cents is not None:
            if running_expected is not None:
                expected = running_expected
                rb_checked += 1
                if expected != t.balance_cents:
                    diff = t.balance_cents - expected
                    cause = ""
                    if t.is_suspected_summary:
                        cause = "summary_row_pollution"
                    elif (
                        unbalanced_since_anchor == 0
                        and last_anchor is not None
                        and t.signed_cents != 0
                        and last_anchor - t.signed_cents == t.balance_cents
                    ):
                        cause = "sign_flip"
                    elif abs(diff) == 1:
                        cause = "penny_trap"
                    mismatches.append(
                        RowMismatch(
                            row_number=t.row_number,
                            date=t.date_raw,
                            description=t.description,
                            expected_balance_cents=expected,
                            printed_balance_cents=t.balance_cents,
                            diff_cents=diff,
                            suspected_cause=cause,
                        )
                    )
            running_expected = t.balance_cents
            last_anchor = t.balance_cents
            unbalanced_since_anchor = 0
        else:
            unbalanced_since_anchor += 1

    return rb_checked, mismatches


def _find_hamiltonian_block_order(
    block: list[_TxnRow],
    start_bal: int,
    expected_end_bal: Optional[int],
) -> Optional[list[_TxnRow]]:
    """
    Search for an exact integer-cent permutation of a same-date block (2 <= k <= 8)
    where EVERY row satisfies cur_bal + row.signed_cents == row.balance_cents,
    without tampering with any printed amount or balance.

    Bounded by MAX_HAMILTONIAN_BLOCK and MAX_HAMILTONIAN_STEPS to guarantee O(1) DoS immunity.
    """
    k = len(block)
    if k < 2 or k > MAX_HAMILTONIAN_BLOCK:
        return None
    if any(r.balance_cents is None for r in block):
        return None

    # Quick invariant pre-check: sum of amounts in the block must match end balance if anchored
    if expected_end_bal is not None:
        if start_bal + sum(r.signed_cents for r in block) != expected_end_bal:
            return None

    used = [False] * k
    path: list[_TxnRow] = []
    steps = 0

    def dfs(cur_bal: int, depth: int) -> bool:
        nonlocal steps
        if depth == k:
            return expected_end_bal is None or cur_bal == expected_end_bal
        if steps >= MAX_HAMILTONIAN_STEPS:
            return False
        for i in range(k):
            if used[i]:
                continue
            steps += 1
            if steps > MAX_HAMILTONIAN_STEPS:
                return False
            cand = block[i]
            if cur_bal + cand.signed_cents == cand.balance_cents:
                used[i] = True
                path.append(cand)
                if dfs(cand.balance_cents, depth + 1):
                    return True
                path.pop()
                used[i] = False
        return False

    if dfs(start_bal, 0):
        return path
    return None


def _try_same_date_hamiltonian_resolution(
    txns: list[_TxnRow],
    opening_cents: Optional[int],
    closing_cents: Optional[int],
) -> tuple[list[_TxnRow], list[SameDateReorder]]:
    """
    Attempt zero-tamper same-date Hamiltonian reordering ONLY on contiguous blocks sharing
    an identical non-empty date when mismatches exist inside that block.
    """
    reorders: list[SameDateReorder] = []
    result: list[_TxnRow] = []
    n = len(txns)
    i = 0
    cur_bal = opening_cents

    while i < n:
        date_key = (
            txns[i].parsed_date.isoformat()
            if txns[i].parsed_date is not None
            else txns[i].date_raw.strip()
        )
        j = i + 1
        while j < n and date_key:
            nxt_key = (
                txns[j].parsed_date.isoformat()
                if txns[j].parsed_date is not None
                else txns[j].date_raw.strip()
            )
            if nxt_key != date_key:
                break
            j += 1

        block = txns[i:j]
        # Check if this block already chains cleanly as-is (accumulating balance-less rows too)
        block_ok = True
        sim_bal = cur_bal
        for r in block:
            if sim_bal is not None:
                sim_bal += r.signed_cents
            if r.balance_cents is not None:
                if sim_bal is not None and sim_bal != r.balance_cents:
                    block_ok = False
                sim_bal = r.balance_cents

        if not block_ok and cur_bal is not None and 2 <= len(block) <= MAX_HAMILTONIAN_BLOCK:
            # Determine expected exit balance safely without locking onto a potentially
            # scrambled adjacent same-date block.
            expected_end: Optional[int] = None
            next_is_singleton = False
            if j < n and txns[j].balance_cents is not None:
                if j + 1 == n:
                    next_is_singleton = True
                else:
                    k1 = (
                        txns[j].parsed_date.isoformat()
                        if txns[j].parsed_date is not None
                        else txns[j].date_raw.strip()
                    )
                    k2 = (
                        txns[j + 1].parsed_date.isoformat()
                        if txns[j + 1].parsed_date is not None
                        else txns[j + 1].date_raw.strip()
                    )
                    next_is_singleton = not k1 or k1 != k2
            if next_is_singleton:
                assert txns[j].balance_cents is not None
                expected_end = txns[j].balance_cents - txns[j].signed_cents
            elif j == n and closing_cents is not None:
                expected_end = closing_cents
            else:
                expected_end = cur_bal + sum(r.signed_cents for r in block)

            reordered = _find_hamiltonian_block_order(block, cur_bal, expected_end)
            if reordered is not None:
                result.extend(reordered)
                reorders.append(
                    SameDateReorder(
                        date=date_key,
                        original_rows=[r.row_number for r in block],
                        reordered_rows=[r.row_number for r in reordered],
                    )
                )
                cur_bal = reordered[-1].balance_cents
                i = j
                continue

        result.extend(block)
        for r in block:
            if cur_bal is not None:
                cur_bal += r.signed_cents
            if r.balance_cents is not None:
                cur_bal = r.balance_cents
        i = j

    return result, reorders


def _compute_closing_and_trailing(
    rows: list[_TxnRow],
    explicit_closing: Optional[int],
    closing_is_explicit: bool,
) -> tuple[Optional[int], bool]:
    """Compute (effective_closing_cents, trailing_unbalanced) for a given row orientation."""
    if not rows:
        return explicit_closing, False
    balanced_indices = [idx for idx, t in enumerate(rows) if t.balance_cents is not None]
    trailing_unbalanced = bool(balanced_indices and balanced_indices[-1] < len(rows) - 1)
    if closing_is_explicit:
        return explicit_closing, trailing_unbalanced
    if balanced_indices and not trailing_unbalanced:
        return rows[-1].balance_cents, False
    return None, trailing_unbalanced


def _dates_strictly_descending(rows: list[_TxnRow]) -> bool:
    dated = [t.parsed_date for t in rows if t.parsed_date is not None]
    if len(dated) < 2:
        return False
    return dated[0] > dated[-1] and all(dated[i] >= dated[i + 1] for i in range(len(dated) - 1))


def _reconcile_transactions(
    source: str,
    input_format: str,
    txns: list[_TxnRow],
    opening_cents: Optional[int],
    closing_cents: Optional[int],
    closing_is_explicit: bool,
    formula_warnings: list[FormulaWarning],
    duplicate_fitids: list[str],
    extra_notes: list[str],
    hard_integrity_errors: Optional[list[str]] = None,
    force_unverifiable: bool = False,
    anchor_date_anomalies: Optional[list[DateAnomaly]] = None,
) -> ReconciliationReport:
    notes = list(extra_notes)
    integrity_errors = list(hard_integrity_errors or [])
    notes.extend(integrity_errors)
    summary_warnings: list[SummaryRowWarning] = []
    for t in txns:
        if t.is_suspected_summary:
            summary_warnings.append(
                SummaryRowWarning(
                    row_number=t.row_number,
                    date=t.date_raw,
                    description=t.description,
                    amount_cents=t.signed_cents,
                    detail="Transaction description matches a summary/subtotal row pattern",
                )
            )

    total_credits = sum(t.signed_cents for t in txns if t.signed_cents >= 0)
    total_debits = sum(-t.signed_cents for t in txns if t.signed_cents < 0)

    # Infer closing balance ONLY when all trailing rows are balanced (never skip trailing unverified rows)
    inferred_closing, trailing_unbalanced = _compute_closing_and_trailing(
        txns, closing_cents, closing_is_explicit
    )

    order_detected = "asc"
    same_date_reorders: list[SameDateReorder] = []
    rb_checked, mismatches = _check_chain(txns, opening_cents)

    # Check if statement is reverse-chronological (newest-first)
    if len(txns) >= 2 and (mismatches or _dates_strictly_descending(txns)):
        rev_txns = list(reversed(txns))
        rev_closing, rev_trailing_unbal = _compute_closing_and_trailing(
            rev_txns, closing_cents, closing_is_explicit
        )
        rev_checked, rev_mismatches = _check_chain(rev_txns, opening_cents)
        rev_reorders: list[SameDateReorder] = []
        if rev_mismatches and _dates_strictly_descending(txns):
            # Support reverse-chronological statements that also contain same-date scrambles
            target_rev_closing = rev_closing if closing_is_explicit else None
            cand_rev, cand_rev_reorders = _try_same_date_hamiltonian_resolution(
                rev_txns, opening_cents, target_rev_closing
            )
            if cand_rev_reorders:
                c_chk, c_mm = _check_chain(cand_rev, opening_cents)
                if len(c_mm) == 0:
                    rev_txns = cand_rev
                    rev_reorders = cand_rev_reorders
                    rev_checked, rev_mismatches = c_chk, c_mm
                    rev_closing, rev_trailing_unbal = _compute_closing_and_trailing(
                        rev_txns, closing_cents, closing_is_explicit
                    )

        eq_ok = (
            opening_cents is None
            or rev_closing is None
            or (opening_cents + total_credits - total_debits == rev_closing)
        )
        accept_reverse = False
        if mismatches:
            accept_reverse = rev_checked > 0 and len(rev_mismatches) == 0 and eq_ok
        else:
            # No chain mismatches in ascending order, but dates are strictly descending
            # (e.g. balance-less or zero-activity newest-first export)
            accept_reverse = len(rev_mismatches) == 0 and eq_ok

        if accept_reverse:
            txns = rev_txns
            inferred_closing = rev_closing
            trailing_unbalanced = rev_trailing_unbal
            order_detected = "desc"
            rb_checked, mismatches = rev_checked, rev_mismatches
            same_date_reorders = rev_reorders
            notes.append("Reverse-chronological (newest-first) ledger order verified cleanly.")
            if rev_reorders:
                notes.append(
                    f"Verified {len(rev_reorders)} same-date out-of-order block(s) via "
                    f"exact integer-cent bounded permutation search without altering any printed numbers."
                )

    # Compute statement equation before trying same-date Hamiltonian reordering
    computed_closing: Optional[int] = None
    statement_diff: Optional[int] = None
    if opening_cents is not None:
        computed_closing = opening_cents + total_credits - total_debits
        if inferred_closing is not None:
            statement_diff = inferred_closing - computed_closing

    # Attempt zero-tamper same-date permutation when statement equation is exact,
    # unanchored, OR when closing was only inferred from the last printed row (which may
    # itself sit inside a scrambled trailing same-date block).
    if mismatches and (statement_diff is None or statement_diff == 0 or not closing_is_explicit):
        target_closing = inferred_closing if closing_is_explicit else None
        cand_txns, cand_reorders = _try_same_date_hamiltonian_resolution(
            txns, opening_cents, target_closing
        )
        if cand_reorders:
            cand_checked, cand_mismatches = _check_chain(cand_txns, opening_cents)
            cand_closing, cand_trailing_unbal = _compute_closing_and_trailing(
                cand_txns, closing_cents, closing_is_explicit
            )
            cand_diff = (
                (cand_closing - computed_closing)
                if (computed_closing is not None and cand_closing is not None)
                else None
            )
            improved_chain = len(cand_mismatches) < len(mismatches)
            eq_clean = cand_diff is None or cand_diff == 0
            if improved_chain and (statement_diff is None or statement_diff == 0 or eq_clean):
                txns = cand_txns
                same_date_reorders = cand_reorders
                rb_checked, mismatches = cand_checked, cand_mismatches
                inferred_closing = cand_closing
                trailing_unbalanced = cand_trailing_unbal
                statement_diff = cand_diff
                notes.append(
                    f"Verified {len(cand_reorders)} same-date out-of-order block(s) via "
                    f"exact integer-cent bounded permutation search without altering any printed numbers."
                )

    # Check dates (txns is already normalized to chronological ascending order)
    date_anomalies = list(anchor_date_anomalies or []) + _analyze_dates(txns)
    hard_date_errors = [
        a for a in date_anomalies if a.kind in ("invalid_date", "cross_year_rollback")
    ]

    if trailing_unbalanced and not closing_is_explicit:
        notes.append(
            "Trailing transaction row(s) after the last running balance have no closing balance anchor."
        )

    if opening_cents is None and rb_checked > 0:
        notes.append(
            "No opening balance anchor; row 1 cannot be verified without --opening "
            "(subsequent running-balance transitions were checked)."
        )

    # Final verdict determination (zero silent false PASS)
    if (
        len(integrity_errors) > 0
        or (statement_diff is not None and statement_diff != 0)
        or len(mismatches) > 0
        or len(hard_date_errors) > 0
    ):
        status = "MISMATCH"
    elif force_unverifiable:
        status = "UNVERIFIABLE"
    elif len(txns) == 0 and opening_cents is not None and inferred_closing is not None:
        statement_diff = inferred_closing - opening_cents
        status = "PASS" if statement_diff == 0 else "MISMATCH"
    elif opening_cents is None:
        # Without an opening anchor, row 1 is unverified — never claim PASS.
        status = "UNVERIFIABLE"
    elif trailing_unbalanced and not closing_is_explicit:
        status = "UNVERIFIABLE"
    elif statement_diff is None and rb_checked == 0:
        status = "UNVERIFIABLE"
    else:
        status = "PASS"

    return ReconciliationReport(
        file=source,
        status=status,
        row_count=len(txns),
        opening_cents=opening_cents,
        closing_cents=inferred_closing,
        total_credits_cents=total_credits,
        total_debits_cents=total_debits,
        computed_closing_cents=computed_closing,
        statement_diff_cents=statement_diff,
        running_balance_checked=rb_checked,
        running_balance_mismatches=mismatches,
        csv_formula_warnings=formula_warnings,
        input_format=input_format,
        order_detected=order_detected,
        date_anomalies=date_anomalies,
        same_date_reorders=same_date_reorders,
        summary_row_warnings=summary_warnings,
        duplicate_fitids=duplicate_fitids,
        notes=notes,
    )


def _decode_csv_bytes(raw: bytes, path: Path) -> str:
    """Decode CSV bytes safely (UTF-8-SIG -> UTF-8 -> CP1252 -> Latin-1) while rejecting binary files."""
    if b"\x00" in raw:
        raise ValueError(f"Binary/NUL bytes detected in CSV file: {path}")
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Unable to decode CSV file: {path}")


def _detect_csv_delimiter(header_line: str) -> str:
    """Detect comma vs semicolon/tab delimiter outside quoted cells on the CSV header line."""
    counts = {",": 0, ";": 0, "\t": 0}
    in_quotes = False
    for ch in header_line:
        if ch == '"':
            in_quotes = not in_quotes
        elif not in_quotes and ch in counts:
            counts[ch] += 1
    best_delim = ","
    best_count = counts[","]
    for delim in (";", "\t"):
        if counts[delim] > best_count:
            best_delim = delim
            best_count = counts[delim]
    return best_delim


_EU_COMMA_SIGNAL_RE = re.compile(r"(?:\d\.\d{3},\d|\d,\d{1,2}(?!\d))")
_US_DOT_SIGNAL_RE = re.compile(r"(?:\d,\d{3}\.\d|\d\.\d{1,2}(?!\d))")


def _infer_csv_comma_mode(cells: list[str]) -> str:
    """Infer file-wide numeric convention ('decimal' vs 'thousands' vs 'strict') from unambiguous cells."""
    eu_votes = 0
    us_votes = 0
    for raw in cells:
        s = (raw or "").strip()
        if not s or len(s) > MAX_AMOUNT_LEN:
            continue
        if _EU_COMMA_SIGNAL_RE.search(s):
            eu_votes += 1
        elif _US_DOT_SIGNAL_RE.search(s):
            us_votes += 1
    if eu_votes > 0 and us_votes == 0:
        return "decimal"
    if us_votes > 0 and eu_votes == 0:
        return "thousands"
    return "strict"


def reconcile_csv(
    path: Path,
    opening: Optional[str] = None,
    closing: Optional[str] = None,
    check_csv_safety: bool = False,
) -> ReconciliationReport:
    text = _decode_csv_bytes(path.read_bytes(), path)
    # Skip leading blank lines before header recognition while preserving physical line numbers
    all_lines = text.splitlines(keepends=True)
    first_nonempty_idx = 0
    while first_nonempty_idx < len(all_lines) and not all_lines[first_nonempty_idx].strip():
        first_nonempty_idx += 1
    if first_nonempty_idx >= len(all_lines):
        raise ValueError(f"Empty CSV or missing header row: {path}")

    header_line = all_lines[first_nonempty_idx]
    delimiter = _detect_csv_delimiter(header_line)
    trimmed_text = "".join(all_lines[first_nonempty_idx:])
    reader = csv.DictReader(io.StringIO(trimmed_text, newline=""), delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError(f"Empty CSV or missing header row: {path}")

    headers = list(reader.fieldnames)
    seen_headers: set[str] = set()
    dup_headers: list[str] = []
    for h in headers:
        norm_h = (h or "").strip().lower()
        if not norm_h:
            continue
        if norm_h in seen_headers:
            dup_headers.append(h.strip())
        else:
            seen_headers.add(norm_h)
    if dup_headers:
        raise ValueError(
            f"Duplicate CSV header column(s) detected ({', '.join(dup_headers)}); "
            f"refusing to silently overwrite columns."
        )

    date_col = _pick_column(
        headers, ("date", "*date", "transaction date", "posted date", "post date", "txn date")
    )
    desc_col = _pick_column(
        headers, ("description", "memo", "payee", "narration", "details", "particulars")
    )
    amount_col = _pick_column(headers, ("amount", "*amount", "signed amount", "signed_amount"))
    debit_col = _pick_column(headers, ("debit", "withdrawal", "withdrawals", "outflow", "dr"))
    credit_col = _pick_column(headers, ("credit", "deposit", "deposits", "inflow", "cr"))
    bal_col = _pick_column(headers, ("balance", "running balance", "running_balance", "closing balance"))
    currency_col = _pick_column(headers, ("currency", "ccy", "curr", "iso currency"))

    if not amount_col and not (debit_col or credit_col):
        raise ValueError("CSV must include an 'Amount' column or 'Debit'/'Credit' columns.")

    # Capture physical 1-based start line of every CSV record (handles multiline quoted cells & leading blanks)
    numbered_rows: list[tuple[int, dict[str, str]]] = []
    prev_line_num = reader.line_num
    for row in reader:
        phys_line = first_nonempty_idx + prev_line_num + 1
        numbered_rows.append((phys_line, row))
        prev_line_num = reader.line_num

    monetary_cells: list[str] = []
    for _, row in numbered_rows:
        for col in (amount_col, debit_col, credit_col, bal_col):
            if col:
                monetary_cells.append(row.get(col) or "")
    csv_comma_mode = _infer_csv_comma_mode(monetary_cells)

    opening_cents = _parse_explicit_anchor_arg("--opening", opening, comma_mode=csv_comma_mode)
    closing_cents = _parse_explicit_anchor_arg("--closing", closing, comma_mode=csv_comma_mode)
    closing_is_explicit = closing_cents is not None
    file_opening_cents: Optional[int] = None
    file_closing_cents: Optional[int] = None

    sep_order = _infer_slash_date_order(
        [((r.get(date_col) or "") if date_col else "") for _, r in numbered_rows] if date_col else []
    )

    formula_warnings: list[FormulaWarning] = []
    txns: list[_TxnRow] = []
    integrity_errors: list[str] = []
    anchor_date_anomalies: list[DateAnomaly] = []
    observed_currencies: set[str] = set()

    text_check_cols = [
        h
        for h in headers
        if h not in {amount_col, debit_col, credit_col, bal_col}
    ]

    for idx, row in numbered_rows:
        extra_cells = row.get(None)
        if extra_cells and any((c or "").strip() for c in extra_cells):
            integrity_errors.append(
                f"Line {idx} has extra unheadered column(s) beyond CSV header ({len(extra_cells)} extra cell(s))."
            )

        desc = ((row.get(desc_col) or "") if desc_col else "").strip()
        date_val = ((row.get(date_col) or "") if date_col else "").strip()
        row_cur_cell = ((row.get(currency_col) or "") if currency_col else "").strip()
        if row_cur_cell:
            observed_currencies.add(_normalize_currency_token(row_cur_cell))

        if check_csv_safety:
            for col_name in text_check_cols:
                val = row.get(col_name) or ""
                if is_formula_injection_risk(val):
                    formula_warnings.append(
                        FormulaWarning(row_number=idx, column=col_name, value=val)
                    )

        low_desc = desc.lower()
        row_bal: Optional[int] = None
        if bal_col:
            row_bal, bal_cur = _parse_amount_with_currency(row.get(bal_col), comma_mode=csv_comma_mode)
            if bal_cur:
                observed_currencies.add(bal_cur)

        amt_val: Optional[int] = None
        if amount_col and (row.get(amount_col) or "").strip():
            amt_val, amt_cur = _parse_amount_with_currency(row.get(amount_col), comma_mode=csv_comma_mode)
            if amt_cur:
                observed_currencies.add(amt_cur)

        dc_val: Optional[int] = None
        if debit_col or credit_col:
            d_val: Optional[int] = None
            c_val: Optional[int] = None
            if debit_col:
                d_val, d_cur = _parse_amount_with_currency(row.get(debit_col), comma_mode=csv_comma_mode)
                if d_cur:
                    observed_currencies.add(d_cur)
            if credit_col:
                c_val, c_cur = _parse_amount_with_currency(row.get(credit_col), comma_mode=csv_comma_mode)
                if c_cur:
                    observed_currencies.add(c_cur)
            if d_val is not None or c_val is not None:
                dc_val = (abs(c_val) if c_val is not None else 0) - (
                    abs(d_val) if d_val is not None else 0
                )

        signed_cents: Optional[int] = None
        if amt_val is not None and dc_val is not None:
            if amt_val != dc_val:
                integrity_errors.append(
                    f"Line {idx} ({desc}) has conflicting Amount ({format_cents(amt_val)}) "
                    f"vs Debit/Credit ({format_cents(dc_val)})."
                )
            signed_cents = amt_val
        elif amt_val is not None:
            signed_cents = amt_val
        elif dc_val is not None:
            signed_cents = dc_val

        if low_desc in _OPENING_ROW_LABELS:
            _, anchor_dt_ok = _parse_date_string(date_val, sep_order)
            if not anchor_dt_ok:
                anchor_date_anomalies.append(
                    DateAnomaly(
                        row_number=idx,
                        date=date_val,
                        kind="invalid_date",
                        detail=f"Invalid calendar date {date_val!r} on opening-balance row",
                    )
                )
            if signed_cents is not None and signed_cents != 0:
                integrity_errors.append(
                    f"Line {idx} ({desc}) has an unexpected transaction amount ({format_cents(signed_cents)}) "
                    f"on an opening-balance row."
                )
            if row_bal is not None:
                if file_opening_cents is not None and file_opening_cents != row_bal:
                    integrity_errors.append(
                        f"Line {idx} ({desc}) has conflicting opening balance "
                        f"{format_cents(row_bal)} vs prior {format_cents(file_opening_cents)}."
                    )
                else:
                    file_opening_cents = row_bal
                if opening_cents is None:
                    opening_cents = row_bal
            continue
        if low_desc in _CLOSING_ROW_LABELS:
            _, anchor_dt_ok = _parse_date_string(date_val, sep_order)
            if not anchor_dt_ok:
                anchor_date_anomalies.append(
                    DateAnomaly(
                        row_number=idx,
                        date=date_val,
                        kind="invalid_date",
                        detail=f"Invalid calendar date {date_val!r} on closing-balance row",
                    )
                )
            if signed_cents is not None and signed_cents != 0:
                integrity_errors.append(
                    f"Line {idx} ({desc}) has an unexpected transaction amount ({format_cents(signed_cents)}) "
                    f"on a closing-balance row."
                )
            if row_bal is not None:
                if file_closing_cents is not None and file_closing_cents != row_bal:
                    integrity_errors.append(
                        f"Line {idx} ({desc}) has conflicting closing balance "
                        f"{format_cents(row_bal)} vs prior {format_cents(file_closing_cents)}."
                    )
                else:
                    file_closing_cents = row_bal
                if closing_cents is None:
                    closing_cents = row_bal
                    closing_is_explicit = True
            continue

        if signed_cents is None:
            # Completely empty CSV line is benign; a populated row missing its amount is a silent drop risk.
            if date_val or desc or row_bal is not None:
                integrity_errors.append(
                    f"Line {idx} ({date_val} | {desc}) has missing/blank monetary amount."
                )
            continue

        parsed_dt, dt_ok = _parse_date_string(date_val, sep_order)
        is_summary = bool(desc and _SUMMARY_ROW_RE.match(desc))
        txns.append(
            _TxnRow(
                row_number=idx,
                date_raw=date_val,
                description=desc,
                signed_cents=signed_cents,
                balance_cents=row_bal,
                parsed_date=parsed_dt,
                date_valid=dt_ok,
                is_suspected_summary=is_summary,
            )
        )

    extra_notes: list[str] = []
    mixed_currency_unverifiable = False
    if not _currencies_are_compatible(observed_currencies):
        mixed_currency_unverifiable = True
        extra_notes.append(
            f"CSV contains incompatible currencies ({', '.join(sorted(observed_currencies))}); "
            f"refusing to aggregate balances across currencies."
        )

    return _reconcile_transactions(
        source=str(path),
        input_format="csv",
        txns=txns,
        opening_cents=opening_cents,
        closing_cents=closing_cents,
        closing_is_explicit=closing_is_explicit,
        formula_warnings=formula_warnings,
        duplicate_fitids=[],
        extra_notes=extra_notes,
        hard_integrity_errors=integrity_errors,
        force_unverifiable=mixed_currency_unverifiable,
        anchor_date_anomalies=anchor_date_anomalies,
    )


def reconcile_ofx_document(
    doc: OfxDocument,
    opening: Optional[str] = None,
    closing: Optional[str] = None,
    check_csv_safety: bool = False,
) -> ReconciliationReport:
    """Reconcile an already-parsed OFX/QFX/QBO document in exact integer cents."""
    opening_cents = _parse_explicit_anchor_arg("--opening", opening)
    closing_cents = _parse_explicit_anchor_arg("--closing", closing)
    closing_is_explicit = closing_cents is not None

    notes: list[str] = []
    duplicate_fitids: list[str] = []
    formula_warnings: list[FormulaWarning] = []
    txns: list[_TxnRow] = []
    acct_txn_groups: list[list[_TxnRow]] = []
    integrity_errors: list[str] = []
    mixed_currency_unverifiable = False

    if len(doc.accounts) == 1:
        acct = doc.accounts[0]
        if closing_cents is None and acct.ledger_balance_cents is not None:
            closing_cents = acct.ledger_balance_cents
            closing_is_explicit = True
    elif len(doc.accounts) > 1:
        currencies = sorted(
            {
                cur.upper()
                for a in doc.accounts
                for cur in ([a.currency] + [t.currency for t in a.transactions])
                if cur
            }
        )
        if len(currencies) > 1:
            mixed_currency_unverifiable = True
            notes.append(
                f"Multi-account OFX contains mixed currencies ({', '.join(currencies)}); "
                f"refusing to aggregate balances across currencies."
            )
        else:
            notes.append(
                f"Multi-account OFX file ({len(doc.accounts)} accounts, {currencies[0] if currencies else 'USD'}); "
                f"aggregating ledger balances across accounts while checking per-account chains independently."
            )
            if closing_cents is None and all(a.ledger_balance_cents is not None for a in doc.accounts):
                closing_cents = sum(
                    a.ledger_balance_cents for a in doc.accounts if a.ledger_balance_cents is not None
                )
                closing_is_explicit = True

    for acct in doc.accounts:
        duplicate_fitids.extend(acct.duplicate_fitids)
        if acct.invalid_balance_errors:
            integrity_errors.extend(acct.invalid_balance_errors)
        if acct.mixed_currency_transactions:
            mixed_currency_unverifiable = True
            notes.append(
                f"Account {acct.account_id or '(default)'} mixes transaction currencies; "
                f"refusing to sum raw amounts across currencies."
            )
        if acct.skipped_invalid_amount_count > 0:
            integrity_errors.append(
                f"Account {acct.account_id or '(default)'}: {acct.skipped_invalid_amount_count} "
                f"<STMTTRN> block(s) had missing or unparseable TRNAMT."
            )
        grp: list[_TxnRow] = []
        for t in acct.transactions:
            if check_csv_safety:
                text_fields = (
                    ("Description", t.description),
                    ("FITID", t.fitid),
                    ("CheckNum", t.check_num),
                    ("RefNum", t.ref_num),
                    ("Account", t.account_id),
                    ("Type", t.trn_type),
                    ("Currency", t.currency),
                )
                for col_name, val in text_fields:
                    if val and is_formula_injection_risk(val):
                        formula_warnings.append(
                            FormulaWarning(row_number=t.index, column=col_name, value=val)
                        )
            if t.amount_cents is None:
                integrity_errors.append(
                    f"Transaction #{t.index} ({t.description}) has sub-cent amount {t.amount_decimal}"
                )
                continue
            parsed_dt: Optional[datetime.date] = None
            if t.date_valid:
                try:
                    parsed_dt = datetime.date.fromisoformat(t.date)
                except ValueError:
                    parsed_dt = None
            row_obj = _TxnRow(
                row_number=t.index,
                date_raw=t.date if t.date_valid else t.raw_date,
                description=t.description,
                signed_cents=t.amount_cents,
                balance_cents=t.running_balance_cents,
                parsed_date=parsed_dt,
                date_valid=t.date_valid,
                is_suspected_summary=bool(t.description and _SUMMARY_ROW_RE.match(t.description)),
            )
            txns.append(row_obj)
            grp.append(row_obj)
        acct_txn_groups.append(grp)

    if opening_cents is None and closing_cents is not None:
        net = sum(t.signed_cents for t in txns)
        notes.append(
            f"OFX <LEDGERBAL> closing balance is {format_cents(closing_cents)} "
            f"(net activity {format_cents(net)} across {len(txns)} transactions). "
            f"OFX files do not carry opening balance; pass --opening <amount> to verify full equation."
        )

    # Multi-account OFX: verify per-account running balances and date ordering independently
    # so account boundaries never produce cross-account chain/date false mismatches.
    if len(doc.accounts) > 1:
        summary_warnings = [
            SummaryRowWarning(
                row_number=t.row_number,
                date=t.date_raw,
                description=t.description,
                amount_cents=t.signed_cents,
                detail="Transaction description matches a summary/subtotal row pattern",
            )
            for t in txns
            if t.is_suspected_summary
        ]
        total_credits = sum(t.signed_cents for t in txns if t.signed_cents >= 0)
        total_debits = sum(-t.signed_cents for t in txns if t.signed_cents < 0)
        computed_closing: Optional[int] = None
        statement_diff: Optional[int] = None
        if opening_cents is not None and not mixed_currency_unverifiable:
            computed_closing = opening_cents + total_credits - total_debits
            if closing_cents is not None:
                statement_diff = closing_cents - computed_closing

        rb_checked = 0
        mismatches: list[RowMismatch] = []
        date_anomalies: list[DateAnomaly] = []
        same_date_reorders_multi: list[SameDateReorder] = []
        any_desc = False

        def _check_account_tail(
            acct_obj, rows_list: list[_TxnRow]
        ) -> tuple[int, list[RowMismatch]]:
            c_rb, c_mm = _check_chain(rows_list, opening_cents=None)
            if acct_obj.ledger_balance_cents is not None and rows_list:
                bal_indices = [k for k, r in enumerate(rows_list) if r.balance_cents is not None]
                if bal_indices:
                    last_k = bal_indices[-1]
                    last_row = rows_list[last_k]
                    assert last_row.balance_cents is not None
                    tail_expected = last_row.balance_cents + sum(
                        r.signed_cents for r in rows_list[last_k + 1 :]
                    )
                    c_rb += 1
                    if tail_expected != acct_obj.ledger_balance_cents:
                        diff = acct_obj.ledger_balance_cents - tail_expected
                        c_mm.append(
                            RowMismatch(
                                row_number=last_row.row_number,
                                date=last_row.date_raw,
                                description=(
                                    f"{last_row.description} (vs Account "
                                    f"{acct_obj.account_id or '(default)'} <LEDGERBAL>)"
                                ),
                                expected_balance_cents=tail_expected,
                                printed_balance_cents=acct_obj.ledger_balance_cents,
                                diff_cents=diff,
                                suspected_cause="penny_trap" if abs(diff) == 1 else "",
                            )
                        )
            return c_rb, c_mm

        for acct_obj, grp in zip(doc.accounts, acct_txn_groups):
            work_grp = grp
            c_rb, c_mm = _check_account_tail(acct_obj, work_grp)
            # Support reverse-chronological ordering per account cleanly
            if len(work_grp) >= 2 and (c_mm or _dates_strictly_descending(work_grp)):
                rev_grp = list(reversed(work_grp))
                r_rb, r_mm = _check_account_tail(acct_obj, rev_grp)
                if (c_mm and r_rb > 0 and len(r_mm) == 0) or (not c_mm and len(r_mm) == 0):
                    work_grp = rev_grp
                    c_rb, c_mm = r_rb, r_mm
                    any_desc = True
            # Attempt same-date Hamiltonian check within the account if needed
            if c_mm and work_grp:
                # Infer account opening when <LEDGERBAL> is available
                acct_open = (
                    acct_obj.ledger_balance_cents - sum(r.signed_cents for r in work_grp)
                    if acct_obj.ledger_balance_cents is not None
                    else None
                )
                if acct_open is not None:
                    cand_grp, cand_re = _try_same_date_hamiltonian_resolution(
                        work_grp, acct_open, acct_obj.ledger_balance_cents
                    )
                    if cand_re:
                        h_rb, h_mm = _check_account_tail(acct_obj, cand_grp)
                        if len(h_mm) < len(c_mm):
                            work_grp = cand_grp
                            c_rb, c_mm = h_rb, h_mm
                            same_date_reorders_multi.extend(cand_re)
            rb_checked += c_rb
            mismatches.extend(c_mm)
            date_anomalies.extend(_analyze_dates(work_grp))

        hard_date_errors = [
            a for a in date_anomalies if a.kind in ("invalid_date", "cross_year_rollback")
        ]
        all_notes = list(notes) + list(integrity_errors)
        if (
            len(integrity_errors) > 0
            or (statement_diff is not None and statement_diff != 0)
            or len(mismatches) > 0
            or len(hard_date_errors) > 0
        ):
            status = "MISMATCH"
        elif mixed_currency_unverifiable or opening_cents is None or closing_cents is None:
            status = "UNVERIFIABLE"
        else:
            status = "PASS"

        return ReconciliationReport(
            file=doc.source,
            status=status,
            row_count=len(txns),
            opening_cents=opening_cents,
            closing_cents=closing_cents,
            total_credits_cents=total_credits,
            total_debits_cents=total_debits,
            computed_closing_cents=computed_closing,
            statement_diff_cents=statement_diff,
            running_balance_checked=rb_checked,
            running_balance_mismatches=mismatches,
            csv_formula_warnings=formula_warnings,
            input_format="ofx",
            order_detected="desc" if any_desc else "asc",
            date_anomalies=date_anomalies,
            same_date_reorders=same_date_reorders_multi,
            summary_row_warnings=summary_warnings,
            duplicate_fitids=sorted(set(duplicate_fitids)),
            notes=all_notes,
        )

    return _reconcile_transactions(
        source=doc.source,
        input_format="ofx",
        txns=txns,
        opening_cents=opening_cents,
        closing_cents=closing_cents,
        closing_is_explicit=closing_is_explicit,
        formula_warnings=formula_warnings,
        duplicate_fitids=sorted(set(duplicate_fitids)),
        extra_notes=notes,
        hard_integrity_errors=integrity_errors,
        force_unverifiable=mixed_currency_unverifiable,
    )


def reconcile_ofx(
    path: Path,
    opening: Optional[str] = None,
    closing: Optional[str] = None,
    check_csv_safety: bool = False,
) -> ReconciliationReport:
    doc = parse_ofx_file(path)
    return reconcile_ofx_document(
        doc, opening=opening, closing=closing, check_csv_safety=check_csv_safety
    )


def _detect_format(path: Path, explicit_format: str) -> str:
    if explicit_format != "auto":
        return "ofx" if explicit_format in ("ofx", "qfx", "qbo") else "csv"
    suffix = path.suffix.lower()
    if suffix in (".ofx", ".qfx", ".qbo"):
        return "ofx"
    if suffix == ".csv":
        return "csv"
    # Content sniff for extensionless / .txt files
    head = path.read_bytes()[:2048].decode("latin-1", errors="ignore").upper()
    if "OFXHEADER:" in head or "<OFX" in head or "<STMTTRN" in head:
        return "ofx"
    return "csv"


def reconcile_file(
    path: Path,
    opening: Optional[str] = None,
    closing: Optional[str] = None,
    check_csv_safety: bool = False,
    input_format: str = "auto",
) -> ReconciliationReport:
    fmt = _detect_format(path, input_format)
    if fmt == "ofx":
        return reconcile_ofx(
            path, opening=opening, closing=closing, check_csv_safety=check_csv_safety
        )
    return reconcile_csv(
        path, opening=opening, closing=closing, check_csv_safety=check_csv_safety
    )


def _print_human_report(report: ReconciliationReport) -> None:
    badge = {
        "PASS": "PASS ($0.00 discrepancy)",
        "MISMATCH": "MISMATCH",
        "UNVERIFIABLE": "UNVERIFIABLE",
    }[report.status]
    print(f"File:   {sanitize_terminal_text(report.file)} ({report.input_format.upper()})")
    print(f"Status: {badge}")
    print(
        f"Rows:   {report.row_count} | Order: {report.order_detected} | "
        f"Running-balance transitions checked: {report.running_balance_checked}"
    )
    if report.opening_cents is not None:
        print(
            f"Ledger: Opening {format_cents(report.opening_cents)} | "
            f"Credits +{format_cents(report.total_credits_cents)} | "
            f"Debits -{format_cents(report.total_debits_cents)}"
        )
    if report.computed_closing_cents is not None and report.closing_cents is not None:
        print(
            f"Close:  Computed {format_cents(report.computed_closing_cents)} | "
            f"Printed {format_cents(report.closing_cents)} | "
            f"Diff {format_cents(report.statement_diff_cents or 0)}"
        )
    elif report.closing_cents is not None:
        print(f"Close:  Printed {format_cents(report.closing_cents)} (no opening anchor)")

    if report.running_balance_mismatches:
        print("\nFlagged Running-Balance Mismatches:")
        for m in report.running_balance_mismatches:
            tag = f" [{m.suspected_cause}]" if m.suspected_cause else ""
            print(
                f"  Line {m.row_number} ({sanitize_terminal_text(m.date)} | "
                f"{sanitize_terminal_text(m.description)}): "
                f"expected {format_cents(m.expected_balance_cents)}, "
                f"printed {format_cents(m.printed_balance_cents)} "
                f"(diff {format_cents(m.diff_cents)}){tag}"
            )

    if report.same_date_reorders:
        print("\nSame-Date Permutation Reordering Verified (zero numbers modified):")
        for r in report.same_date_reorders:
            print(
                f"  Date {sanitize_terminal_text(r.date)}: "
                f"printed lines {r.original_rows} -> chained as {r.reordered_rows}"
            )

    if report.date_anomalies:
        print("\nDate Anomalies:")
        for a in report.date_anomalies:
            print(
                f"  Line {a.row_number} [{a.kind}] {sanitize_terminal_text(a.date)!r}: "
                f"{sanitize_terminal_text(a.detail)}"
            )

    if report.summary_row_warnings:
        print("\nSuspected Summary-Row Pollution:")
        for s in report.summary_row_warnings:
            print(
                f"  Line {s.row_number} ({sanitize_terminal_text(s.date)} | "
                f"{sanitize_terminal_text(s.description)} | "
                f"{format_cents(s.amount_cents)}): {sanitize_terminal_text(s.detail)}"
            )

    if report.duplicate_fitids:
        print("\nDuplicate OFX FITIDs:")
        print("  " + ", ".join(sanitize_terminal_text(x) for x in report.duplicate_fitids))

    if report.csv_formula_warnings:
        print("\nOWASP CSV Formula-Injection Warnings:")
        for w in report.csv_formula_warnings:
            print(
                f"  Line {w.row_number} [{sanitize_terminal_text(w.column)}]: "
                f"{sanitize_terminal_text(w.value)!r}"
            )

    if report.notes:
        print("\nNotes:")
        for n in report.notes:
            print(f"  - {sanitize_terminal_text(n)}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify bank statement CSV / QFX / OFX / QBO files with exact integer-cent "
            "balance reconciliation."
        )
    )
    parser.add_argument("input_file", type=Path, help="Path to bank statement CSV, QFX, OFX, or QBO file")
    parser.add_argument(
        "--format",
        dest="input_format",
        choices=("auto", "csv", "ofx", "qfx", "qbo"),
        default="auto",
        help="Input file format (default: auto)",
    )
    parser.add_argument("--opening", help="Statement opening balance (overrides file opening row)")
    parser.add_argument("--closing", help="Statement closing balance (overrides file closing/last balance)")
    parser.add_argument(
        "--check-csv-safety",
        action="store_true",
        help="Flag OWASP CSV formula-injection prefixes (=, +, -, @, whitespace-padded) in text columns",
    )
    parser.add_argument(
        "--fail-on-formula",
        action="store_true",
        help="Exit with code 1 if any OWASP CSV formula-injection warnings are found (implies --check-csv-safety)",
    )
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    args = parser.parse_args(argv)

    check_safety = args.check_csv_safety or args.fail_on_formula

    try:
        report = reconcile_file(
            args.input_file,
            opening=args.opening,
            closing=args.closing,
            check_csv_safety=check_safety,
            input_format=args.input_format,
        )
    except (OSError, ValueError, csv.Error) as exc:
        if args.json:
            print(json.dumps({"file": str(args.input_file), "status": "INPUT_ERROR", "error": str(exc)}, indent=2))
        else:
            print(f"Input error: {sanitize_terminal_text(str(exc))}", file=sys.stderr)
        return 2

    try:
        if args.json:
            print(json.dumps(asdict(report), indent=2))
        else:
            _print_human_report(report)
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        return 141

    if report.status == "MISMATCH":
        return 1
    if report.status == "UNVERIFIABLE":
        return 2
    if args.fail_on_formula and report.csv_formula_warnings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
