# Bank Statement Reconciler & Local OFX/QFX/QBO to CSV CLI

[![CI](https://github.com/parrolab/pdfbank2excel.com/actions/workflows/ci.yml/badge.svg)](https://github.com/parrolab/pdfbank2excel.com/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey.svg)](LICENSE)

Two **zero-dependency Python 3.9+ CLIs** (stdlib only — no `pandas`, `lxml`, or `ofxparse`) built to catch silent OCR/LLM financial extraction errors and safely convert bank feeds before data enters QuickBooks, Xero, or tax workbooks:

1. **`reconcile.py` (`bank-reconcile`)** — Deterministic integer-cent balance-equation & running-balance verifier for **CSV, QFX, OFX (v1 SGML & v2 XML), and QBO** exports. Catches `$0.01` balance fudging, dropped rows, sign flips, cross-year date rollbacks, invalid calendar dates, summary-row pollution, and unescaped CSV formulas.
2. **`ofx2csv.py` (`ofx2csv`)** — Local **QFX / OFX v1 SGML / OFX v2 XML / QBO → OWASP formula-safe CSV** converter with QuickBooks & Xero presets, duplicate `<FITID>` detection, and built-in `--reconcile` linkage.

---

## 10-Second Quickstart

Run directly as standalone scripts (no install needed):

```bash
# 1. Verify a clean statement CSV (exit 0 = PASS)
python3 reconcile.py samples/us_checking_verified.csv

# 2. Catch an intentional $0.01 OCR penny trap (exit 1 = MISMATCH)
python3 reconcile.py samples/us_checking_penny_trap.csv

# 3. Verify same-date out-of-order rows without altering any numbers (exit 0 = PASS)
python3 reconcile.py samples/same_date_out_of_order.csv

# 4. Catch a cross-year Dec->Jan date rollback & invalid Feb 29 date (exit 1 = MISMATCH)
python3 reconcile.py samples/cross_year_rollback_trap.csv

# 5. Convert OFX v1 SGML (.qfx) to QuickBooks 3-col CSV + reconcile in one pass
python3 ofx2csv.py samples/us_checking_ofx_v1.qfx --preset quickbooks --reconcile --opening 5000.00

# 6. Convert QBO with malicious formula payloads (OWASP-neutralized by default)
python3 ofx2csv.py samples/ofx_duplicate_fitid_formula.qbo --preset standard
```

Or install cleanly with `pipx`, `uvx`, or `pip` (0 third-party dependencies):

```bash
pipx install git+https://github.com/parrolab/pdfbank2excel.com.git
# or: pip install .

bank-reconcile samples/us_checking_verified.csv --json
ofx2csv samples/eu_checking_ofx_v2.ofx --preset xero -o xero_import.csv
```

### Real Terminal Output

```text
$ python3 reconcile.py samples/us_checking_penny_trap.csv
File:   samples/us_checking_penny_trap.csv (CSV)
Status: MISMATCH
Rows:   4 | Order: asc | Running-balance transitions checked: 4
Ledger: Opening 5,000.00 | Credits +4,090.25 | Debits -1,578.44
Close:  Computed 7,511.81 | Printed 7,511.80 | Diff -0.01

Flagged Running-Balance Mismatches:
  Line 5 (2026-01-07 | WHOLE FOODS MARKET #104 (OCR misread .45 as .44)): expected 6,671.56, printed 6,671.55 (diff -0.01) [penny_trap]
```

```text
$ python3 reconcile.py samples/same_date_out_of_order.csv
File:   samples/same_date_out_of_order.csv (CSV)
Status: PASS ($0.00 discrepancy)
Rows:   4 | Order: asc | Running-balance transitions checked: 4
Ledger: Opening 1,000.00 | Credits +200.00 | Debits -100.00
Close:  Computed 1,100.00 | Printed 1,100.00 | Diff 0.00

Same-Date Permutation Reordering Verified (zero numbers modified):
  Date 2026-01-15: printed lines [3, 4, 5] -> chained as [4, 5, 3]
```

```text
$ python3 ofx2csv.py samples/ofx_duplicate_fitid_formula.qbo --preset standard
Date,Type,Description,Amount,FITID,CheckNum,Account,Currency
2026-02-05,DEBIT,'=CMD|' /C calc'!A0 - MALICIOUS FORMULA PAYLOAD,-19.99,DUP-20260205-01,,99887766,USD
2026-02-05,DEBIT,'+SUM(A1:A9) - DUPLICATE FITID AND PADDED FORMULA,-19.99,DUP-20260205-01,,99887766,USD
2026-02-10,CREDIT,"'@HYPERLINK(""https://example.test"") - AT-PREFIX PAYLOAD",100.00,UNIQ-20260210-01,,99887766,USD
Warning: Account 99887766: duplicate FITID(s) detected: DUP-20260205-01
```

---

## 5 Silent Failure Modes Caught by `reconcile.py`

LLM and OCR PDF converters frequently return clean-looking spreadsheets that fail silently. `reconcile.py` checks five concrete failure classes and returns CI-friendly exit codes (`0 = PASS`, `1 = MISMATCH/FAIL`, `2 = UNVERIFIABLE/INPUT_ERROR`):

| # | Silent Failure Mode | How Converters Fail | Deterministic Check | Fixture |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **`$0.01` Balance Fudging & Equation Breaks** | OCR misreads `.45` as `.44`, or an LLM quietly adjusts a number so totals "look close" | Exact integer-cent invariant: `opening + credits - debits == closing` (0-cent tolerance) | `samples/us_checking_penny_trap.csv` |
| 2 | **Dropped Rows & Cross-Page Chain Breaks** | A transaction at a page boundary disappears while the printed running balance jumps | Row-by-row chain check: `prev_balance + signed_amount == printed_balance` with exact line number | `samples/us_checking_penny_trap.csv` |
| 3 | **Same-Date Print Order Scramble** | Bank SQL exports print same-day rows out of balance-chain order, causing false-positive alarms | Zero-tamper integer-cent bounded permutation search on contiguous same-date blocks (`2 <= k <= 8`) | `samples/same_date_out_of_order.csv` |
| 4 | **Cross-Year Rollbacks & Illegal Dates** | `Dec 29 -> Jan 03` both stamped `2025` (wrong tax year) or OCR emits `2025-02-29` | Calendar validation via `datetime.date` + same-year `Nov/Dec -> Jan/Feb` rollback detection | `samples/cross_year_rollback_trap.csv` |
| 5 | **Sign Flips & Summary-Row Pollution** | Withdrawal exported as positive credit (`diff == -2 * amount`), or `Total Debits` parsed as a row | Exact `2x` sign-flip diagnostic + summary/subtotal pattern detector (avoiding merchant false positives) | `samples/sign_flip_trap.csv`, `samples/summary_row_pollution_trap.csv` |

Plus optional **OWASP CSV formula-injection auditing** (`--check-csv-safety` / `--fail-on-formula`) covering leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, leading whitespace/NBSP/zero-width padding, and embedded multiline formulas in quoted CSV fields.

---

## 5 Engineering Design Decisions

### 1. Integer Cents & `Decimal`, Never IEEE-754 Float
`0.1 + 0.2 != 0.3` breaks strict zero-tolerance reconciliation on multi-page statements. `reconcile.py` parses US (`$1,234.56`), accounting parens (`(45.00)`), Indian Lakh/Crore (`12,34,567.89`, `DR`/`CR`), European decimal comma (`1.234,56`), and space-thousands (`1 234,56 CZK`) directly into Python arbitrary-precision `int` cents. Trailing exact zeros (e.g. brokerage OFX `-00000000001500.0000`) are preserved losslessly; non-zero sub-cent digits and ambiguous bare single-comma 3-digit values (`1,234` without a currency or file-level convention) are explicitly rejected rather than silently rounded or shifted by `1,000×`. Mixed currencies (both in OFX and CSV) return `UNVERIFIABLE` instead of summing incompatible units.

### 2. Zero-Tamper Bounded Same-Date Permutation Verification (DoS-Safe)
Real bank statements frequently print multiple same-day transactions in arbitrary database order even though the printed running balances follow an exact chronological sequence. Instead of ignoring running-balance checks or mutating printed numbers, `reconcile.py` searches contiguous same-date blocks for a permutation where **every** row satisfies `cur_bal + amount == printed_balance` and the exit balance matches the next row / closing balance. To prevent combinatorial DoS (`k!`), search is strictly capped at `k <= 8` and `5,000` DFS steps with immediate branch pruning — a `$0.01` penny trap can never pass because no permutation changes the integer sum.

### 3. Linear O(N) OFX v1 SGML + v2 XML Scanner (No Backtracking Regexes)
Real-world bank OFX/QFX/QBO files mix unclosed OFX 1.02 SGML leaf tags (`<NAME>ACME &amp; CO\n<MEMO>...`), minified single-line empty tags (`<NAME></NAME>`), `CHARSET:1252` byte streams, CDATA blocks containing literal `<` and `&`, nested `<CURRENCY>` / `<BANKACCTTO>` subtrees inside `<STMTTRN>`, European decimal commas (`-200,00`), and multi-account `<STMTRS>` / `<CCSTMTRS>` / `<INVSTMTRS>` sections. `ofx2csv.py` uses a single-pass `str.find()` token scanner (`O(N)` time, zero catastrophic backtracking) so even `20,000–64,000`-character malformed payloads finish in milliseconds.

### 4. Column-Wide Date Order Inference & Cross-Year Rollback Detection
Statements arrive in ISO (`2026-01-07`, including ISO timestamps), US (`01/07/2026`), UK/India (`07/01/2026`), and European dot (`07.01.2026`) formats. `reconcile.py` infers column-level `DMY` vs `MDY` across all rows before validating calendar dates (preventing false alarms on `31/03/2026`), validates month/day bounds on yearless dates (catching `02/30`), verifies reverse-chronological ledgers cleanly when the reversed balance chain holds with `$0.00` diff, and flags `Nov/Dec -> Jan/Feb` same-year rollbacks when a year is present. CSV reading supports comma, semicolon, and tab delimiters plus UTF-8 / CP1252 / Latin-1 decoding.

### 5. OWASP CSV Formula Injection Defense Without Breaking Numeric Columns
Neutralizing spreadsheet formula injection naively breaks negative numbers (`-42.50` becomes `'-42.50`, turning amounts into text in Excel/QuickBooks). `ofx2csv.py` applies formula neutralization **strictly to text columns** (`Description`, `FITID`, `Account`, `Reference`, etc.) — catching leading `=`, `+`, `-`, `@`, control characters, whitespace/NBSP/zero-width padded prefixes (`"  =CMD..."`), and multiline breakouts (`"Safe\n=SUM(A1)"`) — while keeping every numeric `Amount` and `Balance` column strictly numeric. Use `--raw-unsafe` only when comparing raw vs. sanitized output.

---

## CLI Reference

### `reconcile.py` / `bank-reconcile`

```bash
python3 reconcile.py <file.{csv,ofx,qfx,qbo}> [options]
```

| Flag | Description |
| :--- | :--- |
| `--format {auto,csv,ofx,qfx,qbo}` | Input format (default: `auto` via extension + content sniffing) |
| `--opening <amount>` | Explicit opening balance (required to close the statement equation on OFX/QFX/QBO files) |
| `--closing <amount>` | Explicit closing balance override |
| `--check-csv-safety` | Report OWASP CSV formula-injection warnings in text columns |
| `--fail-on-formula` | Exit with code `1` if any formula-injection warnings are found |
| `--json` | Emit machine-readable JSON report |

### `ofx2csv.py` / `ofx2csv`

```bash
python3 ofx2csv.py <file.{ofx,qfx,qbo}> [options]
```

| Flag | Description |
| :--- | :--- |
| `-o, --output <path>` | Write CSV to file (default: stdout; refuses overwriting input file via path/samefile check) |
| `--preset {standard,quickbooks,xero}` | Column schema: `standard` (full audit), `quickbooks` (3-col `MM/DD/YYYY`), `xero` (`*Date,*Amount,Description,Reference`) |
| `--account <id>` | Filter export/reconciliation to one `<ACCTID>` (required for `quickbooks`/`xero` on multi-account OFX files) |
| `--raw-unsafe` | Disable OWASP formula neutralization (testing/comparison only) |
| `--bom` | Prepend UTF-8 BOM for Excel on Windows |
| `--reconcile` | Run integer-cent reconciliation check alongside conversion |
| `--opening <amount>` | Opening balance for `--reconcile` |
| `--json-summary` | Output account metadata, duplicate FITIDs, warnings, and reconciliation summary as JSON |

---

## Benchmarks, Methodology & Verification Suite

Run the full zero-dependency test suite (unit tests + 1,000 seeded adversarial fuzz cases + 20,000-char ReDoS torture tests + Hamiltonian DoS guard):

```bash
python3 -m unittest discover -v
```

See **[BENCHMARK.md](BENCHMARK.md)** for full methodology and empirical measurements across wild digital PDFs, multi-page scanned statements, and 2,000-case adversarial mutation benchmarks.

## Scope & Honest Limitations

- **Arithmetic consistency != semantic OCR perfection**: If an upstream OCR tool corrupts a merchant name without altering any number, or drops two equal-and-opposite transactions between balance checkpoints, math reconciliation alone cannot detect it.
- **OFX files lack opening balances**: By specification, OFX/QFX/QBO files carry `<LEDGERBAL>` (closing balance) and `<STMTTRN>` rows, not an opening balance. Without `--opening`, `reconcile.py` honestly returns `UNVERIFIABLE` (exit code `2`) rather than faking a `PASS`.
- **Two-decimal integer-cent mode**: Designed for 2-decimal currencies (`USD`, `EUR`, `GBP`, `CAD`, `AUD`, `INR`, etc.), not 3-decimal currencies such as `KWD` or `BHD`.
- **Yearless dates & companion PDF fixtures**: Yearless date cells (e.g. `01/15`) are checked for valid month/day bounds (`02/30` fails) but remain outside cross-year rollback detection. The two synthetic PDF files in `samples/` (`sample-us-checking-*.pdf`) are companion fixtures for testing PDF extractors; `reconcile.py` itself verifies extracted CSV/OFX/QFX/QBO outputs.

---

## License & Companion Project

MIT License (see [LICENSE](LICENSE)). Security vulnerability reporting instructions are in [SECURITY.md](SECURITY.md).

This repository is a standalone, offline MIT-licensed Python CLI implementing the balance/date reconciliation rules and QFX/OFX-to-CSV converter. It is maintained alongside a separate closed-source browser companion, [pdfbank2excel.com](https://pdfbank2excel.com/), which runs a TypeScript port locally via `pdf.js` for native text PDFs and offers an optional cloud OCR path for scanned PDFs. For a 46-second screen recording of the local conversion flow running in Airplane Mode with DevTools Network open, see the [offline verification demo on YouTube](https://youtu.be/X31fs7PKsao).
