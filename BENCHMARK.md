# Reconciliation Methodology & Empirical Benchmarks

This document records the empirical rationale behind deterministic integer-cent balance reconciliation and summarizes measured results from our internal multi-bank validation corpora (no private user statements or PII are published in this repository).

---

## 1. Why Pure LLM / OCR Extraction Fails Silently ("Balance Fudging")

When extracting tabular bank statements from PDFs with generic OCR or vision-language models (VLMs), three silent failure patterns appear repeatedly:

1. **Boundary row loss**: A single line at the top or bottom of a page break disappears, leaving a clean-looking CSV that is off by hundreds of dollars.
2. **Sign / column drift**: A withdrawal is emitted in the credit column (or without a minus sign), creating a `2×` balance error.
3. **LLM balance fudging**: Autoregressive models frequently hallucinate a closing balance—or subtly tweak a single digit (`128.45 -> 128.44`)—so the output appears plausible on visual inspection.

Probabilistic accuracy scores ("98% field accuracy") do not protect accounting workflows: a single `$0.01` discrepancy invalidates a QuickBooks or Xero bank reconciliation. Enforcing two deterministic integer-cent invariants converts silent errors into loud, line-pinned failures:

```text
Invariant A:  opening_cents + sum(signed_amount_cents) == closing_cents
Invariant B:  prev_balance_cents + row_amount_cents    == row_balance_cents   (every row i)
```

Crucially, the verifier **never** alters printed amounts or running balances to force a `PASS`.

---

## 2. Adversarial Fuzzing & `$0.01` Penny-Trap Catch Rate

We test reconciliation invariants against deterministic, seeded adversarial mutation suites across both the TypeScript browser engine and this standalone Python CLI:

| Suite | Cases | Mutations Tested | Crashes | Silent False `PASS` | `$0.01` Penny-Trap Catch Rate | Runtime |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: |
| **Production TS Engine Fuzz Suite** | 2,000 | 1-cent amount/closing fudges, dropped rows, sign flips, forged summary rows, same-date shuffles, US/EU/Indian number formats, cross-year dates | `0` | **`0`** | **`600 / 600` (`100.0%`)** | `< 2.6 s` |
| **Python V1.2 Chaos Suite (Suite B)** | 2,000 | Randomized synthetic ledgers + 400 injected traps (incl. 100 penny traps) | `0` | **`0`** | **`100 / 100` (`100.0%`)** | `11.4 s` |
| **This Repo CLI Fuzz Suite (`test_fuzz_redos.py`)** | 1,000 | 300 clean (incl. same-date shuffle & reverse order), 600 traps (penny fudge, dropped row, sign flip, summary pollution, cross-year rollback, invalid Feb 29), 100 formula payloads | `0` | **`0`** | **`200 / 200` (`100.0%`)** | `< 0.5 s` |

All regex and token-scanner entrypoints are additionally stress-tested against `20,000`-character adversarial ReDoS payloads (`< 200 ms` threshold per payload in `test_fuzz_redos.py`, and `< 500 ms` across 16 payloads in the TS engine) plus bounded Hamiltonian permutation search (`k <= 8`, max `5,000` DFS steps) to guarantee immunity to combinatorial DoS.

---

## 3. Browser-Local Zero-Template Digital PDF Benchmark (`wild_western`)

Before escalating any PDF to vision OCR, native digital bank PDFs can be parsed locally in memory using purely geometric / layout-driven rules (zero bank-specific templates or issuer hardcoding) and gated by exact integer-cent reconciliation.

Measured across `541` real/public/synthetic PDFs (`1,117` pages total; `7.54 s` end-to-end, `0` crashes, `0` silent false passes on negative trap fixtures), focusing on the **`126` valid digital Western & global bank statements** independently confirmed reconcilable in the V1.2 reference corpus:

| Metric (`wild_western` valid digital subset, `n = 126`) | Measured Result |
| :--- | :--- |
| **Local Zero-Template `PASS` (`$0.00` diff)** | **`114 / 126` (`90.5%`)** |
| **Local `PASS` among `pdf.js`-readable PDFs (`n = 123`)** | **`114 / 123` (`92.7%`)** *(3 fixtures fail PDF xref structure load)* |
| **Honest `MISMATCH` (flagged, never fudged)** | `9 / 126` *(includes source-PDF arithmetic typos, e.g. `$0.09` anonymization error)* |
| **Silent False `PASS` / Crashes** | **`0` / `0`** |
| **Per-Statement Local Latency (`PASS` subset)** | `p50 = 17 ms` · `p90 = 61 ms` · `p95 = 117 ms` · `max = 311 ms` (range `2–311 ms`) |
| **Cloud Compute Cost** | **`$0.00`** (100% local in-memory parsing) |

### Key Generic Layout Problems Solved Without Bank Hardcoding

Raising local digital straight-through `PASS` from `46.8%` (`59/126`) to `90.5%` (`114/126`) came entirely from general-purpose geometric and accounting improvements rather than bank-specific templates:

- **2D spatial summary-card pairing**: Matching opening/closing balance labels with values positioned directly underneath (stacked headers) or across wide x-gaps without confusing Credit Limit / Minimum Payment fields.
- **Section-based tables without running balances**: Handling statements partitioned into `Deposits & Additions` / `Withdrawals & Subtractions` / `Payments & Credits` / `Purchases` where row sign is determined by section context and verified via Invariant A.
- **Side-by-side dual mini-tables & faux-bold deduplication**: Splitting two-column check/fee tables cleanly and deduplicating overlapping faux-bold PDF glyph strokes (`>= 50%` horizontal bounding-box overlap so adjacent digits like `11.23` never collapse to `1.23`).
- **Same-date Hamiltonian chain verification**: Resolving banks that print same-day rows out of balance-chain order without altering a single printed digit.

---

## 4. Multi-Page Scanned PDF Benchmark (VLM + Balance Verification)

For non-digital scanned statements (where no PDF text layer exists), combining vision extraction with deterministic integer-cent balance verification and targeted row-level audit yields:

| Scanned Corpus (`344` multi-page PDFs, `1,123` pages) | Overall `PASS` (`n = 344`) | Verifiable `PASS` (`n = 335`) | Row-Level Running-Balance Accuracy | Crashes |
| :--- | :---: | :---: | :---: | :---: |
| **DotsOCR + Tushar multi-bank scanned set** | **`279 / 344` (`81.1%`)** | **`279 / 335` (`83.3%`)** | **`97.13%`** (`10,748 / 11,066` transitions) | `0` |

Status breakdown across all `344` scanned PDFs: **`279` `PASS`**, **`56` `MISMATCH`**, **`5` `NO_ROWS`**, and **`4` `UNVERIFIABLE`** (`279 + 56 + 5 + 4 = 344`; the `335` verifiable subset excludes the `5` `NO_ROWS` and `4` `UNVERIFIABLE` files). Among the `56` flagged `MISMATCH` statements, **`46.4%` (`26` files)** had only `1–2` flagged rows—pinpointed by exact line number for rapid human verification—while several others were confirmed via visual inspection to contain tampered or miscalculated figures in the original source PDF itself.

---

## 5. Reproducing the Open-Source CLI Benchmarks Locally

```bash
git clone https://github.com/parrolab/pdfbank2excel.com.git
cd pdfbank2excel.com
python3 -m unittest discover -v
```

This runs all unit tests, the `1,000`-case seeded adversarial fuzzer (`seed=20261230`), the `21`-payload ReDoS/quadratic torture suite (including `16,000`-char XML PI identifiers, `4,000×` repeated `LEDGERBAL/STMTRS` sections, `20,000`-char padded tag attributes, `64,000×` repeated `<`, and `4,000×` unclosed CDATA/comment/PI sequences), and both bounded same-date permutation DoS guards (`k <= 8` size guard + `5,000`-step DFS budget) using only Python 3.9+ standard library modules.
