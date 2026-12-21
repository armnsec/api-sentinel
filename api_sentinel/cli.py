"""Command-line entry point for api-sentinel."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .report import to_json, to_markdown
from .scanner import Scanner


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="api-sentinel",
        description="Scan a REST API for OWASP API Security Top 10 issues.",
    )
    p.add_argument("url", help="Base URL of the target API, e.g. https://api.example.com")
    p.add_argument("--path", default="", help="A protected endpoint path to test for broken auth / rate limiting")
    p.add_argument("--burst", type=int, default=20, help="Requests to send for the rate-limit test (default 20)")
    p.add_argument("--format", choices=["md", "json"], default="md", help="Report format")
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification (lab use only)")
    p.add_argument("--version", action="version", version=f"api-sentinel {__version__}")
    args = p.parse_args(argv)

    scanner = Scanner(args.url, verify_tls=not args.insecure)
    try:
        findings = scanner.scan(protected_path=args.path, burst=args.burst)
    except Exception as exc:  # network errors, bad URL, etc.
        print(f"[!] Scan failed: {exc}", file=sys.stderr)
        return 2

    out = to_json(args.url, findings) if args.format == "json" else to_markdown(args.url, findings)
    print(out)
    # Non-zero exit if anything High/Critical, handy for CI gates.
    return 1 if any(f.severity in ("High", "Critical") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
