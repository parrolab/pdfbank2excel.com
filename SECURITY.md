# Security Policy

## Scope

`reconcile.py` and `ofx2csv.py` are offline, local-only Python 3.9+ scripts using only the Python standard library (zero network client imports and zero telemetry).

We treat the following classes of bugs as security issues:
- Regular-expression denial of service (ReDoS) or quadratic/combinatorial CPU exhaustion on untrusted CSV/OFX/QFX/QBO inputs
- CSV / spreadsheet formula-injection bypasses (`=`, `+`, `-`, `@`, whitespace/zero-width/multiline breakouts)
- Terminal control-sequence injection (ANSI / OSC escape sequences) in CLI output
- Unintended local file overwrite or path-handling bugs
- Silent false `PASS` outcomes on corrupted or conflicting financial inputs

## Reporting a Vulnerability

Please report suspected security issues privately by emailing **support@pdfbank2excel.com** with:
- A minimal anonymized reproducer (never send real bank statements or PII)
- The exact command and Python version used
- Expected vs. actual output

We aim to acknowledge reports within 48 hours and publish a fix with a regression test once verified.
