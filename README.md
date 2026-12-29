# Bank Statement Reconciler & Local QFX/OFX to CSV Toolkit

[![CI](https://github.com/parrolab/pdfbank2excel.com/actions/workflows/ci.yml/badge.svg)](https://github.com/parrolab/pdfbank2excel.com/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)

Zero-dependency Python CLI tools and reproducible test fixtures for:
1. **Integer-cent double-entry reconciliation (`reconcile.py`)** — catching dropped rows, flipped debit/credit signs, and `$0.01` penny traps in converted bank statement CSVs before bad numbers enter QuickBooks, Xero, Wave, or tax workbooks.
2. **Local QFX / OFX / QBO to formula-safe CSV conversion (`ofx2csv.py`)** — converting Quicken `.qfx`, bank `.ofx`, and QuickBooks `.qbo` downloads (SGML 1.x & XML 2.x, CDATA, 4-decimal brokerage amounts, European comma decimals, multi-account files) with OWASP spreadsheet formula neutralization.

> **Browser-based online version (zero upload for text/password PDFs & QFX/OFX/QBO):** [PDFBank2Excel](https://pdfbank2excel.com/) · [QFX/OFX/QBO to CSV & Excel](https://pdfbank2excel.com/qfx-to-csv) · [Methodology & Benchmarks](https://pdfbank2excel.com/methodology)

> **Why this exists:** Generic OCR and AI PDF converters often return clean-looking spreadsheets that silently drop one row at a page break, misread a decimal comma, or flip a withdrawal into a deposit. Instead of trusting advertised accuracy percentages, run every converted ledger through deterministic integer-cent math.

## Two Mathematical Invariants Checked

All arithmetic runs strictly in **integer cents** (never IEEE-754 floating point):

1. **Statement-Level Equation (Invariant A)**
   ```text
   opening_cents + sum(signed_amount_cents) === closing_cents
   ```
2. **Row-by-Row Running Balance Chain (Invariant B)**
   ```text
   prev_balance_cents + row_amount_cents === row_balance_cents   (for every row i)
   ```

Plus optional **OWASP CSV Formula-Injection inspection** (`--check-csv-safety`) to flag unescaped text memos starting with `=`, `+`, `-`, or `@` that trigger `#NAME?` errors or spreadsheet formula execution in Microsoft Excel.

## Quickstart (Zero Dependencies, Python 3.9+)

```bash
# 1. Verify a clean US checking statement (PASS, exit code 0)
python3 reconcile.py samples/us_checking_verified.csv

# 2. Catch an intentional $0.01 OCR penny trap (MISMATCH, exit code 1)
python3 reconcile.py samples/us_checking_penny_trap.csv

# 3. Catch a flipped debit/credit sign on a rent payment (MISMATCH, exit code 1)
python3 reconcile.py samples/sign_flip_trap.csv

# 4. Verify Indian Lakh/Crore (12,34,567.89) & DR/CR formatting (PASS)
python3 reconcile.py samples/india_lakh_hdfc_style.csv

# 5. Verify European decimal commas (1.234,56) + OWASP CSV formula audit
python3 reconcile.py samples/eu_decimal_comma.csv --check-csv-safety

# 6. Machine-readable JSON output for CI pipelines
python3 reconcile.py samples/us_checking_penny_trap.csv --json

# 7. Run the full reproducible unit test suite
python3 -m unittest discover -v
```

## Local QFX / OFX / QBO to Formula-Safe CSV (`ofx2csv.py`)

Convert Quicken `.qfx`, bank `.ofx`, or QuickBooks `.qbo` downloads locally without desktop software or cloud uploads — handles SGML 1.x unclosed tags, XML 2.x `<![CDATA[...]]>`, numeric XML entities (`&#39;`), 4-decimal brokerage amounts (`-00000000001500.0000`), European decimal commas (`-200,50`), and multi-account files:

```bash
# Convert a Quicken SGML .qfx statement to OWASP formula-safe UTF-8 BOM CSV
python3 ofx2csv.py samples/sample_us_checking.qfx -o checking.csv

# Convert a multi-account XML .ofx file (4-decimal USD brokerage + EUR comma decimal)
python3 ofx2csv.py samples/sample_multi_account_eu_fidelity.ofx --json
```

Prefer a zero-install browser tool (with native `.xlsx` export and QuickBooks/Xero presets)? Use [PDFBank2Excel QFX/OFX/QBO to CSV & Excel](https://pdfbank2excel.com/qfx-to-csv) — runs 100% locally in your browser with zero file uploads.

### Example Output (`$0.01` Penny Trap Detected)

```text
File: samples/us_checking_penny_trap.csv
Status: MISMATCH
Transactions: 4 | Running-balance transitions checked: 4
Opening: 5,000.00 | Credits: +4,090.25 | Debits: -1,578.44
Computed Closing: 7,511.81 | Printed Closing: 7,511.80 | Diff: -0.01

Flagged Running-Balance Mismatches:
  Line 5 (2026-01-07 | WHOLE FOODS MARKET #104 (OCR misread .45 as .44)): expected 6,671.56, printed 6,671.55 (diff -0.01)
```

## Supported Number Formats

| Regional Convention | Example Input | Parsed Integer Cents |
| :--- | :--- | ---: |
| US / UK standard | `$1,234.56`, `-89.99`, `(45.00)` | `123456`, `-8999`, `-4500` |
| Indian Lakh / Crore + `DR`/`CR` | `12,34,567.89`, `1,25,000.00 DR` | `123456789`, `-12500000` |
| European decimal commas | `EUR 2.500,00`, `-84,56` | `250000`, `-8456` |

## Reproducible Sample Fixtures Included (`samples/`)

| File | Purpose | Expected Verdict |
| :--- | :--- | :--- |
| `samples/us_checking_verified.csv` | Clean 6-row US checking export | `PASS` (`$0.00` diff) |
| `samples/us_checking_penny_trap.csv` | Injected `$0.01` OCR digit error on line 5 | `MISMATCH` (`-0.01` on line 5) |
| `samples/sign_flip_trap.csv` | Injected debit-to-credit sign reversal on line 4 | `MISMATCH` (`-2,400.00` on line 4) |
| `samples/india_lakh_hdfc_style.csv` | Indian Lakh/Crore grouping + `DR`/`CR` suffixes | `PASS` (`$0.00` diff) |
| `samples/eu_decimal_comma.csv` | European `1.234,56` format + `=` / `-` memo prefixes | `PASS` + 2 OWASP CSV warnings |
| `samples/sample-us-checking-verified.pdf` | Synthetic digital PDF statement for converter testing | Reconciles to `$0.00` |
| `samples/sample-us-checking-mismatch.pdf` | Synthetic digital PDF with intentional arithmetic mismatch | Must flag mismatch (never fudge) |
| `samples/sample_us_checking.qfx` | SGML 1.x Quicken `.qfx` with CDATA, `&#39;`, prefix memo & formula-injection test | 3 rows, OWASP-safe CSV |
| `samples/sample_multi_account_eu_fidelity.ofx` | Multi-account XML 2.x `.ofx` (4-decimal brokerage + EUR comma decimal) | 3 rows across 2 accounts |

## Comparison: Local & Reconciled Bank Statement Converters (2026)

If you need to convert raw bank statement PDFs (including password-protected or scanned statements) into Excel/CSV/QBO before or alongside running this verifier:

| Tool | Processing Model | Math Verification | Export Formats | Pricing / Limits (Dec 2026) | Best Fit / Honest Caveats |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **[PDFBank2Excel](https://pdfbank2excel.com/)** | Local browser (`pdf.js`, zero upload for text & password PDFs); opt-in zero-storage AI Vision for scans | Built-in integer-cent Opening/Closing + row-by-row running balance audit ([methodology](https://pdfbank2excel.com/methodology)) | `.xlsx` (2 sheets), OWASP-safe `.csv`, `.qbo`, `.ofx` | Free unlimited local text/password PDFs (no account, up to 50 MB) + 5 AI scan pages/day; `$10` one-time 200-page Tax Pack | Best for privacy-first tax batches, Indian Lakh/EU formats & [password-protected PDFs](https://pdfbank2excel.com/password-protected-bank-statement-to-excel). Not for Plaid bank sync or auto GL categorization. |
| **Tabula** (Open Source) | 100% local desktop (Java) | None (manual audit required) | `.csv` | Free (MIT) | Great for manual table selection on digital PDFs; no OCR for scanned PDFs and no `.qbo`/`.ofx` export. |
| **ProperSoft ProperConvert** | 100% local desktop app (Windows / Mac) | Transaction review & total reconciliation | `.xlsx`, `.csv`, `.qbo`, `.qfx`, `.ofx`, `.qif`, `.iif` | `$24.99/mo` or `$199.99/yr` | Best if compliance policy requires an installed desktop binary with offline OCR. |
| **DocuClipper** | Cloud SaaS | Statement balance reconciliation | `.xlsx`, `.csv`, `.qbo`, QBO/Xero sync | Starts ~`$30/mo` | Best for accounting firms needing GL expense categorization and invoice OCR; see [2026 comparison](https://pdfbank2excel.com/docuclipper-alternative). |

## Honest Scope & Limitations of This Verifier

- **Reconciliation proves arithmetic consistency, not semantic correctness**: if a converter misreads a merchant description without changing any number, or drops two equal-and-opposite transactions that cancel out between balance checkpoints, arithmetic reconciliation alone cannot detect it.
- **Unanchored statements**: when a CSV has neither an Opening Balance row nor `--opening`, Invariant B still checks rows 2..N against running balances, while Row 1 must be spot-checked manually against the source PDF.
- **Sub-cent precision**: strictly operates in 2-decimal integer cents (not 3-decimal currencies such as KWD/BHD).

## Maintainer & License

MIT Licensed. Maintained alongside [PDFBank2Excel](https://pdfbank2excel.com/) ([Reconciliation Methodology & Benchmarks](https://pdfbank2excel.com/methodology)) so accountants, developers, and independent reviewers can verify any converter's CSV output locally without uploading financial data.
