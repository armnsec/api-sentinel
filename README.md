# api-sentinel

A lightweight **API security scanner** that checks a REST API against the
**OWASP API Security Top 10 (2023)** and produces a VAPT-style report.

Built as a focused, readable tool — the detection logic is separated from the
network layer so every check is unit-tested.

## What it checks

| # | Check | OWASP API Top 10 |
|---|-------|------------------|
| 1 | Missing security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Cache-Control) | API8: Security Misconfiguration |
| 2 | Verbose errors / stack-trace disclosure | API8: Security Misconfiguration |
| 3 | Protected endpoint reachable without authentication | API2: Broken Authentication |
| 4 | No rate limiting (burst test for HTTP 429) | API4: Unrestricted Resource Consumption |
| 5 | Insecure CORS (wildcard origin + credentials) | API8: Security Misconfiguration |

Each finding gets a severity, an approximate **CVSS 3.1** score, evidence, and remediation.

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Markdown report
python -m api_sentinel.cli https://api.example.com --path /api/v1/users

# JSON report (for pipelines)
python -m api_sentinel.cli https://api.example.com --path /api/v1/users --format json

# Lab target with a self-signed cert
python -m api_sentinel.cli https://localhost:8443 --path /admin --insecure
```

Exit code is non-zero when any **High/Critical** finding is present, so it can
gate a CI pipeline.

## Tests

```bash
python tests/test_checks.py      # or: python -m pytest -q
```

## Design

```
api_sentinel/
  checks.py     # pure functions: (status, headers, body) -> [Finding]   <- unit tested
  scanner.py    # requests-based collector that feeds the checks
  report.py     # JSON / Markdown rendering
  cli.py        # argparse entry point
tests/
  test_checks.py
```

## Scope & ethics

Only run this against systems you own or are explicitly authorised to test.
It performs active requests (including a small burst for the rate-limit check).

## Roadmap

- JWT weakness checks (alg=none, weak secret)
- BOLA/IDOR helper (compare two users' object access)
- Auth token support for authenticated scans
