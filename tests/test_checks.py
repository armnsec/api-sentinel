"""
Unit tests for the pure checks. No network needed.

Run:  python -m pytest -q      (or)   python tests/test_checks.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api_sentinel.checks import (  # noqa: E402
    check_auth_enforced,
    check_cors,
    check_rate_limiting,
    check_security_headers,
    check_verbose_errors,
    sort_findings,
)


def test_missing_headers_flagged():
    findings = check_security_headers({})          # no headers at all
    ids = {f.id for f in findings}
    assert "HEADER_STRICT_TRANSPORT_SECURITY" in ids
    assert "HEADER_CONTENT_SECURITY_POLICY" in ids


def test_present_headers_not_flagged():
    good = {
        "Strict-Transport-Security": "max-age=63072000",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "Cache-Control": "no-store",
    }
    assert check_security_headers(good) == []


def test_verbose_error_detected():
    body = "Traceback (most recent call last):\n  File ..."
    findings = check_verbose_errors(500, body)
    assert findings and findings[0].id == "VERBOSE_ERROR"


def test_clean_body_no_error_finding():
    assert check_verbose_errors(200, '{"ok": true}') == []


def test_broken_auth_when_200_without_token():
    assert check_auth_enforced(200)          # reachable -> finding
    assert check_auth_enforced(401) == []    # correctly protected


def test_no_rate_limit_when_no_429():
    assert check_rate_limiting([200] * 20)
    assert check_rate_limiting([200, 200, 429]) == []


def test_cors_wildcard_with_credentials():
    bad = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
    assert check_cors(bad)
    assert check_cors({"Access-Control-Allow-Origin": "https://app.example.com"}) == []


def test_sort_puts_high_first():
    findings = check_security_headers({}) + check_auth_enforced(200)
    ordered = sort_findings(findings)
    assert ordered[0].severity in ("Critical", "High")


if __name__ == "__main__":
    # Minimal runner so it works even without pytest installed.
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = 0
    for fn in fns:
        fn()
        passed += 1
        print(f"  ok  {fn.__name__}")
    print(f"\n{passed}/{len(fns)} tests passed")
