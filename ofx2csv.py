#!/usr/bin/env python3
"""
Zero-dependency local QFX / OFX (v1 SGML & v2 XML) / QBO to OWASP-safe CSV converter.

Features:
  - Pure Python 3.9+ stdlib (no ofxparse, lxml, or pandas)
  - Linear O(N) SGML/XML token scanner (immune to ReDoS; handles unclosed SGML tags,
    nested <STMTTRN>/<CURRENCY> blocks, CDATA sections, empty tags, and multi-account files)
  - Encoding-aware decoding (UTF-8, CP1252, ISO-8859-1 / CHARSET headers)
  - Exact Decimal / integer-cent amount parsing (handles leading zeros, 4dp trailing zeros,
    European decimal commas) without IEEE-754 floating-point drift
  - Default OWASP CSV formula-injection neutralization on text columns only
    (neutralizes leading =, +, -, @, tab, CR/LF, whitespace-padded and multiline prefixes
    without corrupting numeric amount columns)
  - Built-in presets: standard, quickbooks (3-col), xero
  - Duplicate FITID detection, invalid date detection, and optional --reconcile linkage
"""

from __future__ import annotations

import argparse
import csv
import datetime
import html
import io
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional

__all__ = [
    "OfxAccountStatement",
    "OfxDocument",
    "OfxTransaction",
    "build_csv_rows",
    "decode_ofx_bytes",
    "format_decimal_amount",
    "is_formula_injection_risk",
    "neutralize_csv_formula",
    "normalize_monetary_string",
    "parse_ofx_amount",
    "parse_ofx_bytes",
    "parse_ofx_date",
    "parse_ofx_file",
    "parse_ofx_text",
    "sanitize_terminal_text",
    "write_csv_from_ofx",
    "main",
]

MAX_AMOUNT_LEN = 128

# Strictly O(N) tag/header regexes (no backtracking quantifiers over tag attributes).
_TAG_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_CLOSE_TAG_NAME_RE = re.compile(r"^([A-Za-z0-9_.:-]+)\s*$")
_HEADER_KV_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$")
_XML_ENCODING_RE = re.compile(rb'<\?xml[^>]*encoding=["\']([A-Za-z0-9._-]+)["\']', re.I)
_OFX_DATE_RE = re.compile(
    r"^(\d{4})(\d{2})(\d{2})"
    r"(?:(\d{2})(\d{2})(?:(\d{2})(?:[.:](\d{1,6}))?)?)?"
    r"(?:\[[^\]]*\])?$"
)

# Container tags that wrap child elements rather than holding leaf text values.
_SECTION_TAGS = frozenset({"STMTRS", "CCSTMTRS", "INVSTMTRS"})
_ACCT_INFO_TAGS = frozenset({"BANKACCTFROM", "CCACCTFROM", "INVACCTFROM"})
_IGNORE_SUBTREE_TAGS = frozenset({"BANKACCTTO", "CCACCTTO"})
_CURRENCY_SUBTREE_TAGS = frozenset({"CURRENCY", "ORIGCURRENCY"})
_TRN_TERMINATORS = frozenset(
    {
        "STMTTRN",
        "BANKTRANLIST",
        "INVTRANLIST",
        "INVBANKTRAN",
        "LEDGERBAL",
        "AVAILBAL",
        "STMTRS",
        "CCSTMTRS",
        "INVSTMTRS",
        "STMTTRNRS",
        "CCSTMTTRNRS",
        "INVSTMTTRNRS",
        "OFX",
    }
)
_CONTAINER_TAGS = frozenset(
    {
        "OFX",
        "SIGNONMSGSRSV1",
        "SONRS",
        "STATUS",
        "FI",
        "BANKMSGSRSV1",
        "CREDITCARDMSGSRSV1",
        "INVSTMTMSGSRSV1",
        "STMTTRNRS",
        "CCSTMTTRNRS",
        "INVSTMTTRNRS",
        "STMTRS",
        "CCSTMTRS",
        "INVSTMTRS",
        "BANKACCTFROM",
        "CCACCTFROM",
        "INVACCTFROM",
        "BANKACCTTO",
        "CCACCTTO",
        "BANKTRANLIST",
        "INVTRANLIST",
        "INVBANKTRAN",
        "STMTTRN",
        "LEDGERBAL",
        "AVAILBAL",
        "CURRENCY",
        "ORIGCURRENCY",
    }
)

# Characters that Excel, LibreOffice Calc, or Google Sheets may interpret as formulas/commands.
_FORMULA_LEADING_CHARS = ("=", "+", "-", "@", "\t", "\r", "\n")
_FORMULA_TRIGGER_CHARS = ("=", "+", "-", "@")
_ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\ufeff"


def _strip_leading_ws_and_zw(value: str) -> str:
    """Strip any alternating sequence of whitespace and zero-width characters."""
    i = 0
    n = len(value)
    while i < n and (value[i].isspace() or value[i] in _ZERO_WIDTH_CHARS):
        i += 1
    return value[i:]


def sanitize_terminal_text(value: str) -> str:
    """Escape C0/C1 control sequences (e.g. ESC/BEL/OSC 52) before printing untrusted text to a terminal."""
    if not value:
        return ""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127 or (0x80 <= code <= 0x9F):
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def is_formula_injection_risk(value: str) -> bool:
    """
    Return True if a spreadsheet text cell could trigger OWASP CSV / Excel formula injection.

    Catches:
      - Direct leading =, +, -, @, tab, CR, LF
      - Any leading/alternating whitespace / NBSP / zero-width chars followed by =, +, -, @
      - Any embedded line after CR/LF starting (after optional whitespace/zero-width chars) with =, +, -, @
    """
    if not value:
        return False
    if value[0] in _FORMULA_LEADING_CHARS:
        return True
    stripped = _strip_leading_ws_and_zw(value)
    if stripped and stripped[0] in _FORMULA_TRIGGER_CHARS:
        return True
    if "\n" in value or "\r" in value:
        for line in value.splitlines()[1:]:
            ls = _strip_leading_ws_and_zw(line)
            if ls and ls[0] in _FORMULA_TRIGGER_CHARS:
                return True
    return False


def neutralize_csv_formula(value: str) -> str:
    """
    Neutralize OWASP CSV formula injection on text cells by prefixing a single quote
    and normalizing dangerous control newlines. Never apply to numeric amount columns.
    """
    if not value:
        return ""
    # Replace embedded CR/LF in single-line text fields with spaces so a secondary line
    # cannot break out as a formula in spreadsheet viewers that split lines inside cells.
    if "\r" in value or "\n" in value:
        cleaned = " ".join(part.strip() for part in value.splitlines() if part.strip())
    else:
        cleaned = value
    if is_formula_injection_risk(cleaned) or is_formula_injection_risk(value):
        return f"'{cleaned}"
    return cleaned


@dataclass
class OfxTransaction:
    date: str  # Normalized YYYY-MM-DD (or raw if invalid)
    raw_date: str
    date_valid: bool
    trn_type: str
    amount_decimal: Decimal
    amount_cents: Optional[int]  # Exact integer cents if <= 2 non-zero decimals; else None
    fitid: str
    name: str
    memo: str
    description: str
    check_num: str = ""
    ref_num: str = ""
    account_id: str = ""
    account_type: str = ""
    currency: str = ""
    currency_rate: str = ""
    running_balance_cents: Optional[int] = None
    running_balance_decimal: Optional[Decimal] = None
    index: int = 0  # 1-based transaction index in file


@dataclass
class OfxAccountStatement:
    section_type: str  # STMTRS | CCSTMTRS | INVSTMTRS
    is_credit_card: bool
    bank_id: str = ""
    branch_id: str = ""
    account_id: str = ""
    account_type: str = ""
    currency: str = ""
    currency_explicit: bool = False
    dt_start: str = ""
    dt_end: str = ""
    ledger_balance_decimal: Optional[Decimal] = None
    ledger_balance_cents: Optional[int] = None
    ledger_balance_date: str = ""
    avail_balance_decimal: Optional[Decimal] = None
    avail_balance_cents: Optional[int] = None
    transactions: list[OfxTransaction] = field(default_factory=list)
    duplicate_fitids: list[str] = field(default_factory=list)
    missing_fitid_count: int = 0
    invalid_date_count: int = 0
    subcent_amount_count: int = 0
    skipped_invalid_amount_count: int = 0
    invalid_balance_errors: list[str] = field(default_factory=list)
    mixed_currency_transactions: bool = False


@dataclass
class OfxDocument:
    source: str
    ofx_version: str
    encoding: str
    headers: dict[str, str]
    accounts: list[OfxAccountStatement]
    warnings: list[str] = field(default_factory=list)

    @property
    def transactions(self) -> list[OfxTransaction]:
        out: list[OfxTransaction] = []
        for acct in self.accounts:
            out.extend(acct.transactions)
        return out


def decode_ofx_bytes(raw: bytes) -> tuple[str, str]:
    """Decode OFX/QFX/QBO bytes honoring BOM, XML encoding, or OFX v1 CHARSET headers."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16"), "utf-16"

    head = raw[:1024]
    # Check XML declaration encoding
    m_xml = _XML_ENCODING_RE.search(head)
    declared_enc: Optional[str] = None
    if m_xml:
        declared_enc = m_xml.group(1).decode("ascii", errors="ignore").strip().lower()
    else:
        # Check OFX 1.x header lines
        head_ascii = head.decode("latin-1")
        charset = ""
        encoding = ""
        for line in head_ascii.splitlines():
            if "<" in line:
                break
            m = _HEADER_KV_RE.match(line.strip())
            if not m:
                continue
            k, v = m.group(1).upper(), m.group(2).strip().upper()
            if k == "CHARSET":
                charset = v
            elif k == "ENCODING":
                encoding = v
        if encoding == "UTF-8" or charset in {"UTF-8", "UTF8"}:
            declared_enc = "utf-8"
        elif charset in {"1252", "CP1252", "WINDOWS-1252"}:
            declared_enc = "cp1252"
        elif charset in {"ISO-8859-1", "8859-1", "LATIN1", "LATIN-1"}:
            declared_enc = "latin-1"

    candidates: list[str] = []
    if declared_enc:
        if declared_enc in {"us-ascii", "usascii", "ascii"}:
            candidates.extend(["utf-8", "cp1252", "latin-1"])
        else:
            candidates.append(declared_enc)
    for enc in ("utf-8", "cp1252", "latin-1"):
        if enc not in candidates:
            candidates.append(enc)

    for enc in candidates:
        try:
            return raw.decode(enc), enc
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1", errors="replace"), "latin-1"


def parse_ofx_date(raw: str) -> tuple[str, bool]:
    """
    Parse OFX DTPOSTED / DTASOF strings (e.g. '20251229120000[-5:EST]', '20260103')
    into ('YYYY-MM-DD', True). Returns (raw.strip(), False) if malformed or invalid calendar date.
    """
    s = (raw or "").strip()
    if not s or len(s) > 64:
        return s, False
    m = _OFX_DATE_RE.match(s)
    if not m:
        return s, False
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    try:
        dt = datetime.date(year, month, day)
    except ValueError:
        return s, False
    return dt.isoformat(), True


def _is_valid_thousands_grouping(parts: list[str], allow_indian: bool = True) -> bool:
    """Validate US/EU 3-digit grouping (1,234,567) or Indian Lakh/Crore grouping (12,34,567)."""
    if len(parts) < 2:
        return False
    if not all(p.isdigit() for p in parts):
        return False
    # Standard 3-digit thousands grouping
    if 1 <= len(parts[0]) <= 3 and all(len(p) == 3 for p in parts[1:]):
        return True
    # Indian Lakh/Crore grouping: last group is 3 digits, middle groups are 2 digits, first is 1-2 digits
    if (
        allow_indian
        and len(parts) >= 3
        and 1 <= len(parts[0]) <= 2
        and len(parts[-1]) == 3
        and all(len(p) == 2 for p in parts[1:-1])
    ):
        return True
    return False


def normalize_monetary_string(unsigned: str) -> Optional[tuple[str, str]]:
    """
    Normalize an unsigned, currency-stripped, space-stripped numeric string into
    exact (whole_digits, frac_digits) with unified US/UK, Indian Lakh/Crore, and
    European decimal-comma rules. Returns None if malformed.
    """
    s = unsigned
    if not s:
        return None

    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            # European format: 1.234,56 (single comma decimal, dot thousands)
            if s.count(",") != 1:
                return None
            int_part, frac_part = s.split(",", 1)
            dot_parts = int_part.split(".")
            if not _is_valid_thousands_grouping(dot_parts, allow_indian=False):
                return None
            s = f"{''.join(dot_parts)}.{frac_part}"
        else:
            # US/UK/Indian Lakh format: 1,234.56 or 12,34,567.89
            if s.count(".") != 1:
                return None
            int_part, frac_part = s.split(".", 1)
            comma_parts = int_part.split(",")
            if not _is_valid_thousands_grouping(comma_parts, allow_indian=True):
                return None
            s = f"{''.join(comma_parts)}.{frac_part}"
    elif "," in s:
        parts = s.split(",")
        if len(parts) == 2:
            if not (parts[0].isdigit() and parts[1].isdigit()):
                return None
            # 1,234 / 12,345 / 123,456 -> US thousands grouping; 0,250 / 1,50 / 1,0000 / 1,2345 -> decimal comma
            if (
                len(parts[1]) == 3
                and 1 <= len(parts[0]) <= 3
                and not parts[0].startswith("0")
            ):
                s = parts[0] + parts[1]
            else:
                s = f"{parts[0]}.{parts[1]}"
        else:
            if not _is_valid_thousands_grouping(parts, allow_indian=True):
                return None
            s = "".join(parts)
    elif s.count(".") > 1:
        parts = s.split(".")
        if not _is_valid_thousands_grouping(parts, allow_indian=False):
            return None
        s = "".join(parts)

    m = re.fullmatch(r"(\d+)(?:\.(\d+))?", s)
    if not m:
        return None
    return m.group(1), (m.group(2) or "")


def parse_ofx_amount(raw: str) -> tuple[Optional[Decimal], Optional[int]]:
    """
    Parse OFX <TRNAMT> / <BALAMT> / <ACCTBAL> into (Decimal, exact_integer_cents_or_None).

    Uses pure string/integer arithmetic (never affected by Decimal context precision):
      - Leading +/- and zero-padded numbers (-00000000001500.0000 -> -150000 cents)
      - European decimal commas (-200,00 -> -20000 cents, 1.234,56 -> 123456 cents)
      - US thousands commas (1,234.56 -> 123456 cents, 1,234 -> 123400 cents)
      - Exact integer cents when fractional precision <= 2 non-zero digits;
        returns exact_cents=None (preserving exact Decimal) when non-zero sub-cent digits exist.
    """
    s = (raw or "").strip()
    if not s or len(s) > MAX_AMOUNT_LEN:
        return None, None
    s = s.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    if not s:
        return None, None

    negative = False
    if s.startswith("-"):
        negative = True
        s = s[1:]
    elif s.startswith("+"):
        s = s[1:]

    norm = normalize_monetary_string(s)
    if norm is None:
        return None, None

    whole_str, frac_str = norm
    has_subcent = len(frac_str) > 2 and any(ch != "0" for ch in frac_str[2:])
    if has_subcent:
        whole_clean = whole_str.lstrip("0") or "0"
        frac_clean = frac_str.rstrip("0")
        sign_prefix = "-" if negative and (whole_clean != "0" or frac_clean != "") else ""
        try:
            dec = Decimal(f"{sign_prefix}{whole_clean}.{frac_clean}")
        except InvalidOperation:
            return None, None
        return dec, None

    cents = int(whole_str) * 100 + int(frac_str[:2].ljust(2, "0"))
    if cents == 0:
        return Decimal("0.00"), 0
    if negative:
        cents = -cents
    ac = abs(cents)
    sign_prefix = "-" if cents < 0 else ""
    dec = Decimal(f"{sign_prefix}{ac // 100}.{ac % 100:02d}")
    return dec, cents


def format_decimal_amount(dec: Decimal, cents: Optional[int] = None) -> str:
    """Format Decimal/cents cleanly for CSV numeric columns (no thousands separator)."""
    if cents is not None:
        sign = "-" if cents < 0 else ""
        ac = abs(cents)
        return f"{sign}{ac // 100}.{ac % 100:02d}"
    # Preserve full sub-cent precision without scientific notation
    return format(dec, "f")


def _clean_text(raw: str) -> str:
    return " ".join(raw.split()).strip()


def _build_description(name: str, memo: str, trn_type: str, check_num: str) -> str:
    if name and memo:
        nl, ml = name.lower(), memo.lower()
        if ml == nl or ml.startswith(nl):
            return memo
        if nl.startswith(ml):
            return name
        return f"{name} - {memo}"
    if name or memo:
        return name or memo
    clean_type = trn_type or "Transaction"
    if check_num and check_num.strip("0"):
        return f"{clean_type} #{check_num}"
    return clean_type


def _parse_header_preamble(text: str) -> tuple[dict[str, str], str, int]:
    """Extract OFX v1 key:value headers (or v2 XML PI) and return index of '<OFX'."""
    headers: dict[str, str] = {}
    ofx_pos = text.upper().find("<OFX")
    if ofx_pos == -1:
        # Fallback: look for first statement section or transaction list
        for marker in ("<STMTRS", "<CCSTMTRS", "<INVSTMTRS", "<BANKTRANLIST", "<STMTTRN"):
            p = text.upper().find(marker)
            if p != -1:
                ofx_pos = p
                break
    if ofx_pos == -1:
        return headers, "unknown", -1

    preamble = text[:ofx_pos]
    version = "unknown"
    if "<?OFX" in preamble.upper() or "<?XML" in preamble.upper():
        m_ofx_pi = re.search(r"<\?OFX\b([^?]*)\?>", preamble, re.I)
        ofx_pi = m_ofx_pi.group(1) if m_ofx_pi else preamble
        m_ver = re.search(r'\bVERSION=["\']([^"\']+)["\']', ofx_pi, re.I)
        version = f"2.x ({m_ver.group(1)})" if m_ver else "2.x"
        for k, v in re.findall(r'([A-Z0-9_]+)=["\']([^"\']+)["\']', ofx_pi, re.I):
            headers[k.upper()] = v
    else:
        for line in preamble.splitlines():
            m = _HEADER_KV_RE.match(line.strip())
            if m:
                headers[m.group(1).upper()] = m.group(2).strip()
        if "VERSION" in headers:
            version = f"1.x ({headers['VERSION']})"
        elif "OFXHEADER" in headers:
            version = f"1.x ({headers['OFXHEADER']})"

    return headers, version, ofx_pos


def _iter_ofx_tokens(body: str):
    """
    Strictly O(N) single-pass OFX SGML/XML tokenizer using str.find() with cached '>'.
    Immune to quadratic backtracking on unclosed <![CDATA[, <!--, <?, repeated '<',
    or arbitrarily padded tag attributes.
    Yields (kind, value, self_close) where kind in {'cdata', 'text', 'open', 'close'}.
    """
    n = len(body)
    pos = 0
    cached_gt = -1
    while pos < n:
        lt = body.find("<", pos)
        if lt == -1:
            yield ("text", body[pos:], False)
            break
        if lt > pos:
            yield ("text", body[pos:lt], False)
            pos = lt

        if body.startswith("<![CDATA[", pos):
            end = body.find("]]>", pos + 9)
            if end == -1:
                # Unclosed CDATA: consume once to EOF (strictly O(N), zero rescanning)
                yield ("cdata", body[pos + 9 :], False)
                break
            yield ("cdata", body[pos + 9 : end], False)
            pos = end + 3
            continue

        if body.startswith("<!--", pos):
            end = body.find("-->", pos + 4)
            if end == -1:
                break
            pos = end + 3
            continue

        if body.startswith("<?", pos):
            end = body.find("?>", pos + 2)
            if end == -1:
                break
            pos = end + 2
            continue

        if cached_gt <= pos:
            cached_gt = body.find(">", pos + 1)
        if cached_gt == -1:
            yield ("text", body[pos:], False)
            break

        # Handle malformed nested '<' before '>' in strictly O(N) amortized time
        next_lt = body.find("<", pos + 1, cached_gt)
        if next_lt != -1:
            yield ("text", body[pos:next_lt], False)
            pos = next_lt
            continue

        gt = cached_gt
        inner = body[pos + 1 : gt]

        if inner.startswith("/"):
            m_close = _CLOSE_TAG_NAME_RE.match(inner[1:])
            if m_close:
                yield ("close", m_close.group(1), False)
            else:
                yield ("text", body[pos : gt + 1], False)
        else:
            # Pure O(N) open-tag parse (no regex over whitespace/attributes)
            if inner and not inner[0].isspace():
                self_close = inner.endswith("/")
                core = inner[:-1] if self_close else inner
                tag_name = core.split(None, 1)[0] if core else ""
                if tag_name and _TAG_NAME_RE.match(tag_name):
                    yield ("open", tag_name, self_close)
                else:
                    yield ("text", body[pos : gt + 1], False)
            else:
                yield ("text", body[pos : gt + 1], False)
        pos = gt + 1


def parse_ofx_text(text: str, source: str = "<string>", encoding: str = "utf-8") -> OfxDocument:
    """Parse OFX v1 (SGML) / OFX v2 (XML) / QFX / QBO text in strict O(N) time."""
    headers, version, start_pos = _parse_header_preamble(text)
    if start_pos == -1:
        raise ValueError(f"Not a valid OFX/QFX/QBO document (missing <OFX> or transaction tags): {source}")

    body = text[start_pos:]
    accounts: list[OfxAccountStatement] = []
    warnings: list[str] = []

    current_acct: Optional[OfxAccountStatement] = None
    in_acct_info = False
    in_ledger_bal = False
    in_avail_bal = False
    in_trn = False
    in_currency_sub = False
    ignore_depth = 0
    active_leaf: Optional[str] = None
    leaf_parts: list[str] = []

    trn_fields: dict[str, str] = {}
    trn_currency: str = ""
    trn_currency_rate: str = ""
    global_txn_counter = 0

    def ensure_default_account() -> OfxAccountStatement:
        nonlocal current_acct
        if current_acct is None:
            is_cc = "<CREDITCARDMSGSRSV1" in body.upper()
            current_acct = OfxAccountStatement(
                section_type="CCSTMTRS" if is_cc else "STMTRS",
                is_credit_card=is_cc,
            )
            accounts.append(current_acct)
        return current_acct

    def commit_leaf() -> None:
        nonlocal active_leaf, leaf_parts, trn_currency, trn_currency_rate
        if active_leaf is None:
            return
        tag = active_leaf
        raw_val = "".join(leaf_parts)
        active_leaf = None
        leaf_parts = []

        if ignore_depth > 0:
            return

        val = _clean_text(raw_val)

        if in_trn:
            if in_currency_sub:
                if val:
                    if tag == "CURSYM" and not trn_currency:
                        trn_currency = val.upper()
                    elif tag == "CURRATE" and not trn_currency_rate:
                        trn_currency_rate = val
            else:
                if val:
                    if tag not in trn_fields:
                        trn_fields[tag] = val
                elif tag == "ACCTBAL" and tag not in trn_fields:
                    # Preserve empty ACCTBAL so malformed empty balance tags are flagged
                    trn_fields[tag] = ""
            return

        if current_acct is None:
            return

        if in_ledger_bal:
            if tag == "BALAMT":
                dec, cents = parse_ofx_amount(val)
                if dec is None:
                    msg = (
                        f"Account {current_acct.account_id or '(default)'}: "
                        f"unparseable <LEDGERBAL><BALAMT> {val!r}"
                    )
                    current_acct.invalid_balance_errors.append(msg)
                    warnings.append(msg)
                else:
                    current_acct.ledger_balance_decimal = dec
                    current_acct.ledger_balance_cents = cents
                    if cents is None:
                        msg = (
                            f"Account {current_acct.account_id or '(default)'}: "
                            f"sub-cent precision in <LEDGERBAL><BALAMT> {val!r}"
                        )
                        current_acct.invalid_balance_errors.append(msg)
                        warnings.append(msg)
            elif tag == "DTASOF" and val:
                dt, _ = parse_ofx_date(val)
                current_acct.ledger_balance_date = dt
            return

        if not val:
            return

        if in_avail_bal:
            if tag == "BALAMT":
                dec, cents = parse_ofx_amount(val)
                if dec is not None:
                    current_acct.avail_balance_decimal = dec
                    current_acct.avail_balance_cents = cents
            return

        if in_acct_info:
            if tag in ("BANKID", "BROKERID") and not current_acct.bank_id:
                current_acct.bank_id = val
            elif tag == "BRANCHID" and not current_acct.branch_id:
                current_acct.branch_id = val
            elif tag == "ACCTID" and not current_acct.account_id:
                current_acct.account_id = val
            elif tag == "ACCTTYPE" and not current_acct.account_type:
                current_acct.account_type = val
            return

        if tag == "CURDEF":
            current_acct.currency = val.upper()
            current_acct.currency_explicit = True
        elif tag == "DTSTART" and not current_acct.dt_start:
            dt, _ = parse_ofx_date(val)
            current_acct.dt_start = dt
        elif tag == "DTEND" and not current_acct.dt_end:
            dt, _ = parse_ofx_date(val)
            current_acct.dt_end = dt

    def flush_trn() -> None:
        nonlocal in_trn, in_currency_sub, trn_fields, trn_currency, trn_currency_rate, global_txn_counter
        commit_leaf()
        if not in_trn:
            return
        in_trn = False
        in_currency_sub = False
        fields = trn_fields
        curr = trn_currency
        curr_rate = trn_currency_rate
        trn_fields = {}
        trn_currency = ""
        trn_currency_rate = ""

        acct = ensure_default_account()
        if not fields:
            acct.skipped_invalid_amount_count += 1
            warnings.append("Skipped empty <STMTTRN> block missing TRNAMT")
            return

        raw_amt = fields.get("TRNAMT", "")
        dec, cents = parse_ofx_amount(raw_amt)
        if dec is None:
            acct.skipped_invalid_amount_count += 1
            warnings.append(f"Skipped <STMTTRN> with missing/unparseable TRNAMT: {raw_amt!r}")
            return

        raw_dt = fields.get("DTPOSTED") or fields.get("DTUSER") or ""
        norm_dt, dt_ok = parse_ofx_date(raw_dt)
        if not dt_ok:
            acct.invalid_date_count += 1
            warnings.append(
                f"Account {acct.account_id or '(default)'}: invalid or missing DTPOSTED {raw_dt!r}"
            )

        if cents is None:
            acct.subcent_amount_count += 1
            warnings.append(
                f"Account {acct.account_id or '(default)'}: sub-cent precision in TRNAMT {raw_amt!r}"
            )

        name = fields.get("NAME", "")
        memo = fields.get("MEMO", "")
        trn_type = fields.get("TRNTYPE", "")
        check_num = fields.get("CHECKNUM", "")
        ref_num = fields.get("REFNUM", "")
        fitid = fields.get("FITID", "")

        rb_dec: Optional[Decimal] = None
        rb_cents: Optional[int] = None
        if "ACCTBAL" in fields:
            raw_rb = fields["ACCTBAL"]
            rb_dec, rb_cents = parse_ofx_amount(raw_rb)
            if rb_dec is None:
                msg = (
                    f"Account {acct.account_id or '(default)'}: "
                    f"unparseable <ACCTBAL> {raw_rb!r}"
                )
                acct.invalid_balance_errors.append(msg)
                warnings.append(msg)
            elif rb_cents is None:
                msg = (
                    f"Account {acct.account_id or '(default)'}: "
                    f"sub-cent precision in <ACCTBAL> {raw_rb!r}"
                )
                acct.invalid_balance_errors.append(msg)
                warnings.append(msg)

        global_txn_counter += 1
        acct.transactions.append(
            OfxTransaction(
                date=norm_dt,
                raw_date=raw_dt,
                date_valid=dt_ok,
                trn_type=trn_type,
                amount_decimal=dec,
                amount_cents=cents,
                fitid=fitid,
                name=name,
                memo=memo,
                description=_build_description(name, memo, trn_type, check_num),
                check_num=check_num,
                ref_num=ref_num,
                account_id=acct.account_id,
                account_type=acct.account_type or ("CREDITCARD" if acct.is_credit_card else ""),
                currency=curr or acct.currency,
                currency_rate=curr_rate,
                running_balance_cents=rb_cents,
                running_balance_decimal=rb_dec,
                index=global_txn_counter,
            )
        )

    for kind, tok_val, self_close in _iter_ofx_tokens(body):
        if kind == "cdata":
            if active_leaf is not None and ignore_depth == 0:
                # CDATA is literal text — do NOT HTML-unescape per XML spec.
                leaf_parts.append(tok_val)
            continue

        if kind == "text":
            if active_leaf is not None and ignore_depth == 0:
                leaf_parts.append(html.unescape(tok_val))
            continue

        if kind == "open":
            tag = tok_val.upper()

            if tag in _IGNORE_SUBTREE_TAGS:
                commit_leaf()
                if not self_close:
                    ignore_depth += 1
                continue

            if ignore_depth > 0:
                continue

            if tag in _SECTION_TAGS:
                flush_trn()
                in_acct_info = False
                in_ledger_bal = False
                in_avail_bal = False
                in_currency_sub = False
                current_acct = OfxAccountStatement(
                    section_type=tag,
                    is_credit_card=(tag == "CCSTMTRS"),
                )
                accounts.append(current_acct)
                continue

            if tag in _TRN_TERMINATORS and in_trn:
                flush_trn()

            if tag == "STMTTRN":
                commit_leaf()
                ensure_default_account()
                in_acct_info = False
                in_ledger_bal = False
                in_avail_bal = False
                if self_close:
                    acct = ensure_default_account()
                    acct.skipped_invalid_amount_count += 1
                    warnings.append("Skipped empty <STMTTRN/> block missing TRNAMT")
                else:
                    in_trn = True
                    in_currency_sub = False
                    trn_fields = {}
                    trn_currency = ""
                    trn_currency_rate = ""
                continue

            if tag in _ACCT_INFO_TAGS:
                commit_leaf()
                ensure_default_account()
                in_ledger_bal = False
                in_avail_bal = False
                if not self_close:
                    in_acct_info = True
                continue

            if tag == "LEDGERBAL":
                commit_leaf()
                ensure_default_account()
                in_acct_info = False
                in_avail_bal = False
                if not self_close:
                    in_ledger_bal = True
                continue

            if tag == "AVAILBAL":
                commit_leaf()
                ensure_default_account()
                in_acct_info = False
                in_ledger_bal = False
                if not self_close:
                    in_avail_bal = True
                continue

            if tag in _CURRENCY_SUBTREE_TAGS:
                commit_leaf()
                if not self_close:
                    in_currency_sub = True
                continue

            if tag in _CONTAINER_TAGS:
                commit_leaf()
                continue

            # Leaf tag: commit any prior unclosed SGML leaf tag first.
            commit_leaf()
            if not self_close:
                active_leaf = tag
                leaf_parts = []
            continue

        if kind == "close":
            tag = tok_val.upper()

            if tag in _IGNORE_SUBTREE_TAGS:
                if ignore_depth > 0:
                    ignore_depth -= 1
                continue

            if ignore_depth > 0:
                continue

            commit_leaf()
            if tag == "STMTTRN":
                flush_trn()
            elif tag in _ACCT_INFO_TAGS:
                in_acct_info = False
            elif tag == "LEDGERBAL":
                in_ledger_bal = False
            elif tag == "AVAILBAL":
                in_avail_bal = False
            elif tag in _CURRENCY_SUBTREE_TAGS:
                in_currency_sub = False
            elif tag in _SECTION_TAGS:
                flush_trn()
                in_acct_info = False
                in_ledger_bal = False
                in_avail_bal = False
                current_acct = None

    flush_trn()

    # Post-pass: resolve account currency, detect intra-account mixed currencies,
    # and check duplicate/missing FITIDs per account.
    for acct in accounts:
        txn_currencies = sorted({txn.currency.upper() for txn in acct.transactions if txn.currency})
        if not acct.currency:
            if len(txn_currencies) == 1:
                acct.currency = txn_currencies[0]
            elif len(txn_currencies) == 0:
                acct.currency = "USD"
        seen_fitids: set[str] = set()
        dup_set: set[str] = set()
        acct_cur = acct.currency.upper()
        for txn in acct.transactions:
            if not txn.currency:
                txn.currency = acct_cur or "USD"
            else:
                txn.currency = txn.currency.upper()
            if acct_cur and txn.currency != acct_cur:
                acct.mixed_currency_transactions = True
            if not txn.fitid:
                acct.missing_fitid_count += 1
            elif txn.fitid in seen_fitids:
                dup_set.add(txn.fitid)
            else:
                seen_fitids.add(txn.fitid)
        if len(txn_currencies) > 1:
            acct.mixed_currency_transactions = True
        acct.duplicate_fitids = sorted(dup_set)
        if acct.duplicate_fitids:
            warnings.append(
                f"Account {acct.account_id or '(default)'}: duplicate FITID(s) detected: "
                + ", ".join(acct.duplicate_fitids)
            )
        if acct.missing_fitid_count:
            warnings.append(
                f"Account {acct.account_id or '(default)'}: {acct.missing_fitid_count} transaction(s) missing FITID"
            )
        if acct.mixed_currency_transactions:
            warnings.append(
                f"Account {acct.account_id or '(default)'}: mixed transaction currencies detected "
                f"(account={acct_cur or 'unspecified'}, txns={', '.join(txn_currencies)})"
            )

    return OfxDocument(
        source=source,
        ofx_version=version,
        encoding=encoding,
        headers=headers,
        accounts=accounts,
        warnings=warnings,
    )


def parse_ofx_bytes(raw: bytes, source: str = "<bytes>") -> OfxDocument:
    text, enc = decode_ofx_bytes(raw)
    return parse_ofx_text(text, source=source, encoding=enc)


def parse_ofx_file(path: Path) -> OfxDocument:
    raw = path.read_bytes()
    return parse_ofx_bytes(raw, source=str(path))


def _format_date_for_preset(txn: OfxTransaction, preset: str) -> str:
    if preset == "quickbooks" and txn.date_valid:
        y, m, d = txn.date.split("-")
        return f"{m}/{d}/{y}"
    return txn.date


def build_csv_rows(
    doc: OfxDocument,
    preset: str = "standard",
    sanitize_formulas: bool = True,
) -> tuple[list[str], list[list[str]]]:
    """Convert an OfxDocument to (headers, rows) for standard, quickbooks, or xero CSV."""
    if preset not in ("standard", "quickbooks", "xero"):
        raise ValueError(f"Unsupported preset: {preset!r} (expected standard, quickbooks, or xero)")

    def safe(text: str) -> str:
        return neutralize_csv_formula(text) if sanitize_formulas else text

    txns = doc.transactions
    has_running_bal = any(t.running_balance_decimal is not None for t in txns)

    if preset == "quickbooks":
        headers = ["Date", "Description", "Amount"]
        rows = [
            [
                safe(_format_date_for_preset(t, preset)),
                safe(t.description),
                format_decimal_amount(t.amount_decimal, t.amount_cents),
            ]
            for t in txns
        ]
        return headers, rows

    if preset == "xero":
        headers = ["*Date", "*Amount", "Description", "Reference"]
        rows = [
            [
                safe(_format_date_for_preset(t, preset)),
                format_decimal_amount(t.amount_decimal, t.amount_cents),
                safe(t.description),
                safe(t.fitid or t.ref_num or t.check_num),
            ]
            for t in txns
        ]
        return headers, rows

    # Standard audit-grade CSV
    headers = ["Date", "Type", "Description", "Amount"]
    if has_running_bal:
        headers.append("Balance")
    headers.extend(["FITID", "CheckNum", "Account", "Currency"])

    rows = []
    for t in txns:
        row = [
            safe(_format_date_for_preset(t, preset)),
            safe(t.trn_type),
            safe(t.description),
            format_decimal_amount(t.amount_decimal, t.amount_cents),
        ]
        if has_running_bal:
            bal_str = (
                format_decimal_amount(t.running_balance_decimal, t.running_balance_cents)
                if t.running_balance_decimal is not None
                else ""
            )
            row.append(bal_str)
        row.extend(
            [
                safe(t.fitid),
                safe(t.check_num),
                safe(t.account_id),
                safe(t.currency),
            ]
        )
        rows.append(row)
    return headers, rows


def write_csv_from_ofx(
    doc: OfxDocument,
    preset: str = "standard",
    sanitize_formulas: bool = True,
    include_bom: bool = False,
) -> str:
    headers, rows = build_csv_rows(doc, preset=preset, sanitize_formulas=sanitize_formulas)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(headers)
    writer.writerows(rows)
    out = buf.getvalue()
    return f"\ufeff{out}" if include_bom else out


def _format_summary_dict(doc: OfxDocument) -> dict:
    return {
        "source": doc.source,
        "ofx_version": doc.ofx_version,
        "encoding": doc.encoding,
        "account_count": len(doc.accounts),
        "transaction_count": len(doc.transactions),
        "accounts": [
            {
                "section_type": a.section_type,
                "is_credit_card": a.is_credit_card,
                "bank_id": a.bank_id,
                "account_id": a.account_id,
                "account_type": a.account_type,
                "currency": a.currency,
                "dt_start": a.dt_start,
                "dt_end": a.dt_end,
                "transaction_count": len(a.transactions),
                "ledger_balance": (
                    format_decimal_amount(a.ledger_balance_decimal, a.ledger_balance_cents)
                    if a.ledger_balance_decimal is not None
                    else None
                ),
                "ledger_balance_date": a.ledger_balance_date,
                "duplicate_fitids": a.duplicate_fitids,
                "missing_fitid_count": a.missing_fitid_count,
                "invalid_date_count": a.invalid_date_count,
                "subcent_amount_count": a.subcent_amount_count,
            }
            for a in doc.accounts
        ],
        "warnings": doc.warnings,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Convert QFX / OFX (v1 SGML & v2 XML) / QBO files to OWASP formula-safe CSV "
            "with zero external dependencies."
        )
    )
    parser.add_argument("ofx_file", type=Path, help="Path to .ofx, .qfx, or .qbo file")
    parser.add_argument("-o", "--output", type=Path, help="Output CSV file path (default: stdout)")
    parser.add_argument(
        "--preset",
        choices=("standard", "quickbooks", "xero"),
        default="standard",
        help="CSV column preset (default: standard)",
    )
    parser.add_argument(
        "--raw-unsafe",
        action="store_true",
        help="Disable OWASP CSV formula-injection neutralization (testing/comparison only)",
    )
    parser.add_argument(
        "--bom",
        action="store_true",
        help="Prepend UTF-8 BOM for Microsoft Excel compatibility on Windows",
    )
    parser.add_argument(
        "--reconcile",
        action="store_true",
        help="Run integer-cent reconciliation check on the OFX statement (use with --opening if known)",
    )
    parser.add_argument(
        "--opening",
        help="Known opening balance for --reconcile (OFX files only carry closing <LEDGERBAL>)",
    )
    parser.add_argument(
        "--json-summary",
        action="store_true",
        help="Print parse/audit summary as JSON to stderr (or stdout when -o is used)",
    )
    args = parser.parse_args(argv)

    if args.output:
        try:
            if args.output.resolve() == args.ofx_file.resolve():
                print(
                    f"Error: Refusing to overwrite input file {sanitize_terminal_text(str(args.ofx_file))}",
                    file=sys.stderr,
                )
                return 2
        except OSError:
            pass

    try:
        doc = parse_ofx_file(args.ofx_file)
    except (OSError, ValueError) as exc:
        print(f"Error: {sanitize_terminal_text(str(exc))}", file=sys.stderr)
        return 2

    # Validate --reconcile / --opening BEFORE writing any CSV output to stdout or -o
    exit_code = 0
    rep = None
    reconcile_payload: Optional[dict] = None
    if args.reconcile:
        from reconcile import format_cents, reconcile_ofx_document  # local stdlib sibling

        try:
            rep = reconcile_ofx_document(doc, opening=args.opening)
        except ValueError as exc:
            print(f"Error: {sanitize_terminal_text(str(exc))}", file=sys.stderr)
            return 2
        reconcile_payload = asdict(rep)
        if rep.status == "MISMATCH":
            exit_code = 1
        elif rep.status == "UNVERIFIABLE":
            exit_code = 2

    csv_text = write_csv_from_ofx(
        doc,
        preset=args.preset,
        sanitize_formulas=not args.raw_unsafe,
        include_bom=args.bom,
    )

    if args.output:
        try:
            with args.output.open("w", encoding="utf-8", newline="") as fh:
                fh.write(csv_text)
        except OSError as exc:
            print(f"Error: {sanitize_terminal_text(str(exc))}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(csv_text)

    if rep is not None and not args.json_summary:
        stream = sys.stderr if not args.output else sys.stdout
        op_str = format_cents(rep.opening_cents) if rep.opening_cents is not None else "N/A"
        cl_str = format_cents(rep.closing_cents) if rep.closing_cents is not None else "N/A"
        diff_str = (
            format_cents(rep.statement_diff_cents)
            if rep.statement_diff_cents is not None
            else "N/A"
        )
        print(
            f"Reconcile: {rep.status} | Rows: {rep.row_count} | "
            f"Opening: {op_str} | Closing: {cl_str} | Diff: {diff_str}",
            file=stream,
        )
        for note in rep.notes:
            print(f"  Note: {sanitize_terminal_text(note)}", file=stream)

    if args.json_summary:
        summary = _format_summary_dict(doc)
        if reconcile_payload is not None:
            summary["reconciliation"] = reconcile_payload
        stream = sys.stdout if args.output else sys.stderr
        print(json.dumps(summary, indent=2), file=stream)
    elif doc.warnings:
        for w in doc.warnings:
            print(f"Warning: {sanitize_terminal_text(w)}", file=sys.stderr)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
