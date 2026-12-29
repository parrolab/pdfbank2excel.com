#!/usr/bin/env python3
"""Zero-dependency QFX / OFX / QBO to OWASP formula-safe CSV converter.

Supports OFX 1.x SGML (unclosed tags) and OFX 2.x XML, bank accounts
(BANKMSGSRSV1), credit cards (CREDITCARDMSGSRSV1), brokerage cash transfers
(INVSTMTMSGSRSV1), multi-account files, CDATA, numeric XML entities, 4-decimal
brokerage amounts (e.g. -00000000001500.0000), and European decimal commas.

Maintained alongside https://pdfbank2excel.com/qfx-to-csv (MIT License).
"""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


SECTION_RE = re.compile(
    r"<(STMTRS|CCSTMTRS|INVSTMTRS)>([\s\S]*?)(?:</\1>|(?=<(?:STMTRS|CCSTMTRS|INVSTMTRS)>)|$)",
    re.IGNORECASE,
)
STMTTRN_RE = re.compile(
    r"<STMTTRN>([\s\S]*?)(?:</STMTTRN>|(?=<STMTTRN>|</BANKTRANLIST>|</INVBANKTRAN>|</INVTRANLIST>|<LEDGERBAL>|$))",
    re.IGNORECASE,
)
LEDGERBAL_RE = re.compile(
    r"<LEDGERBAL>([\s\S]*?)(?:</LEDGERBAL>|<AVAILBAL>|</STMTRS>|</CCSTMTRS>|$)",
    re.IGNORECASE,
)
CDATA_RE = re.compile(r"<!\[CDATA\[([\s\S]*?)\]\]>", re.IGNORECASE)
FORMULA_PREFIX_RE = re.compile(r"^[=+\-@\t\r]")


@dataclass
class OfxTransaction:
    date: str
    description: str
    amount_cents: int
    debit_cents: Optional[int]
    credit_cents: Optional[int]
    trn_type: str
    fitid: str
    account: str
    currency: str


@dataclass
class OfxParseResult:
    statement_type: str
    currency: str
    bank_id: Optional[str]
    account_id: Optional[str]
    closing_cents: Optional[int]
    account_balances: Dict[str, int]
    transactions: List[OfxTransaction]


def extract_tag(block: str, tag: str) -> str:
    m_xml = re.search(rf"<{tag}>([\s\S]*?)</{tag}>", block, re.IGNORECASE)
    if m_xml:
        return m_xml.group(1).strip()
    m_cdata = re.search(
        rf"<{tag}>\s*(<!\[CDATA\[[\s\S]*?\]\]>)(?=\s*(?:<|$))",
        block,
        re.IGNORECASE,
    )
    if m_cdata:
        return m_cdata.group(1).strip()
    m_sgml = re.search(rf"<{tag}>([^<\r\n]+)", block, re.IGNORECASE)
    return m_sgml.group(1).strip() if m_sgml else ""


def clean_ofx_text(raw: str) -> str:
    unwrapped = CDATA_RE.sub(r"\1", raw or "")
    decoded = html.unescape(unwrapped)
    return re.sub(r"\s+", " ", decoded).strip()


def format_ofx_date(raw: str) -> str:
    m = re.match(r"^(\d{4})(\d{2})(\d{2})", (raw or "").strip())
    if not m:
        return (raw or "").strip()
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"


def parse_ofx_amount_cents(raw: str) -> Optional[int]:
    """Parse OFX <TRNAMT>/<BALAMT> into exact integer cents."""
    s = re.sub(r"\s+", "", (raw or "").strip())
    if not s:
        return None
    normalized = s
    if "," in normalized and "." in normalized:
        if normalized.rfind(",") > normalized.rfind("."):
            normalized = normalized.replace(".", "").replace(",", ".")
        else:
            normalized = normalized.replace(",", "")
    elif "," in normalized:
        parts = normalized.split(",")
        normalized = f"{parts[0]}.{parts[1]}" if len(parts) == 2 else normalized.replace(",", "")
    if not re.match(r"^[+-]?\d+(?:\.\d+)?$", normalized):
        return None
    val = float(normalized)
    return int(round(val * 100))


def build_description(name: str, memo: str, trn_type: str, check_num: str) -> str:
    if name and memo:
        n_low, m_low = name.lower(), memo.lower()
        if m_low == n_low or m_low.startswith(n_low):
            return memo
        if n_low.startswith(m_low):
            return name
        return f"{name} — {memo}"
    if name or memo:
        return name or memo
    clean_type = trn_type or "Transaction"
    if check_num and not re.match(r"^0+$", check_num):
        return f"{clean_type} #{check_num}"
    return clean_type


def neutralize_csv_formula(value: str) -> str:
    """Prefix spreadsheet formula triggers on text cells (OWASP CSV Injection guard)."""
    if value and FORMULA_PREFIX_RE.match(value):
        return f"'{value}"
    return value


def format_cents(cents: Optional[int]) -> str:
    if cents is None:
        return ""
    sign = "-" if cents < 0 else ""
    whole, rem = divmod(abs(cents), 100)
    return f"{sign}{whole}.{rem:02d}"


def parse_ofx(content: str) -> OfxParseResult:
    sections: List[Tuple[str, str]] = [
        (m.group(1).upper(), m.group(2)) for m in SECTION_RE.finditer(content)
    ]
    if not sections:
        fallback_tag = "CCSTMTRS" if re.search(r"<CREDITCARDMSGSRSV1>", content, re.IGNORECASE) else "STMTRS"
        sections.append((fallback_tag, content))

    all_cc = all(tag == "CCSTMTRS" for tag, _ in sections)
    stmt_type = "credit_card" if all_cc else "bank_account"

    primary_currency = ""
    bank_id: Optional[str] = None
    primary_account: Optional[str] = None
    primary_closing: Optional[int] = None
    account_balances: Dict[str, int] = {}
    transactions: List[OfxTransaction] = []

    for tag, body in sections:
        sec_curr = extract_tag(body, "CURDEF") or extract_tag(body, "CURSYM")
        if not primary_currency and sec_curr:
            primary_currency = sec_curr
        sec_bank = extract_tag(body, "BANKID") or extract_tag(body, "BROKERID")
        if not bank_id and sec_bank:
            bank_id = sec_bank
        sec_acct = extract_tag(body, "ACCTID")
        if not primary_account and sec_acct:
            primary_account = sec_acct

        m_ledger = LEDGERBAL_RE.search(body)
        raw_close = parse_ofx_amount_cents(extract_tag(m_ledger.group(1), "BALAMT")) if m_ledger else None
        if primary_closing is None and raw_close is not None:
            primary_closing = raw_close
        if sec_acct and raw_close is not None:
            account_balances[sec_acct] = raw_close

        for bm in STMTTRN_RE.finditer(body):
            blk = bm.group(1)
            amt = parse_ofx_amount_cents(extract_tag(blk, "TRNAMT"))
            if amt is None:
                continue
            dt = format_ofx_date(extract_tag(blk, "DTPOSTED"))
            name = clean_ofx_text(extract_tag(blk, "NAME"))
            memo = clean_ofx_text(extract_tag(blk, "MEMO"))
            trn_type = clean_ofx_text(extract_tag(blk, "TRNTYPE"))
            check_num = clean_ofx_text(extract_tag(blk, "CHECKNUM"))
            fitid = clean_ofx_text(extract_tag(blk, "FITID"))
            desc = build_description(name, memo, trn_type, check_num)
            row_curr = sec_curr or extract_tag(blk, "CURSYM") or primary_currency or "USD"

            # OFX bank-feed sign convention: outflows are negative, inflows are positive
            debit = abs(amt) if amt < 0 else None
            credit = amt if amt > 0 else None
            transactions.append(
                OfxTransaction(
                    date=dt,
                    description=desc,
                    amount_cents=amt,
                    debit_cents=debit,
                    credit_cents=credit,
                    trn_type=trn_type,
                    fitid=fitid,
                    account=sec_acct,
                    currency=row_curr,
                )
            )

    currency = primary_currency or extract_tag(content, "CURDEF") or extract_tag(content, "CURSYM") or "USD"
    return OfxParseResult(
        statement_type=stmt_type,
        currency=currency,
        bank_id=bank_id,
        account_id=primary_account,
        closing_cents=primary_closing,
        account_balances=account_balances,
        transactions=transactions,
    )


def render_csv(
    result: OfxParseResult,
    *,
    include_bom: bool = True,
    sanitize_formulas: bool = True,
) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    has_multi_account = len({t.account for t in result.transactions if t.account}) > 1
    headers = ["Date", "Description", "Debit", "Credit", "Amount", "Type", "FITID"]
    if has_multi_account:
        headers.extend(["Account", "Currency"])
    writer.writerow(headers)

    for t in result.transactions:
        desc = neutralize_csv_formula(t.description) if sanitize_formulas else t.description
        dt = neutralize_csv_formula(t.date) if sanitize_formulas else t.date
        row = [
            dt,
            desc,
            format_cents(t.debit_cents),
            format_cents(t.credit_cents),
            format_cents(t.amount_cents),
            t.trn_type,
            t.fitid,
        ]
        if has_multi_account:
            row.extend([t.account, t.currency])
        writer.writerow(row)

    text = buf.getvalue()
    return f"\ufeff{text}" if include_bom else text


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert QFX / OFX / QBO bank files to OWASP formula-safe CSV (zero dependencies)."
    )
    parser.add_argument("input_file", help="Path to .qfx, .ofx, or .qbo file")
    parser.add_argument("-o", "--output", help="Output CSV path (defaults to stdout)")
    parser.add_argument("--no-bom", action="store_true", help="Omit UTF-8 BOM prefix")
    parser.add_argument(
        "--raw-formulas",
        action="store_true",
        help="Disable OWASP CSV formula-injection neutralization on text columns",
    )
    parser.add_argument("--json", action="store_true", help="Print structured JSON summary instead of CSV")
    args = parser.parse_args(argv)

    raw = Path(args.input_file).read_bytes()
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        content = raw.decode("cp1252", errors="replace")

    result = parse_ofx(content)
    if args.json:
        payload = {
            "statement_type": result.statement_type,
            "currency": result.currency,
            "bank_id": result.bank_id,
            "account_id": result.account_id,
            "closing_cents": result.closing_cents,
            "account_balances": result.account_balances,
            "row_count": len(result.transactions),
            "net_activity_cents": sum(t.amount_cents for t in result.transactions),
            "transactions": [asdict(t) for t in result.transactions],
        }
        out = json.dumps(payload, indent=2) + "\n"
    else:
        out = render_csv(
            result,
            include_bom=not args.no_bom,
            sanitize_formulas=not args.raw_formulas,
        )

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
