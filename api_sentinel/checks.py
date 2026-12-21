"""
Stateless security checks for API responses.

Every function here is PURE: it takes already-collected response data
(status code, headers, body) and returns a list of Finding objects.
Keeping the checks free of network I/O makes them trivial to unit-test
(see tests/test_checks.py) and easy to reason about.

Each finding is mapped to the OWASP API Security Top 10 (2023) and given
an approximate CVSS 3.1 base score so reports read like a real VAPT output.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Dict, List


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


@dataclass
class Finding:
    id: str
    title: str
    severity: str          # Critical | High | Medium | Low | Info
    owasp: str             # e.g. "API8:2023 Security Misconfiguration"
    cvss: float            # approximate CVSS 3.1 base score
    evidence: str
    remediation: str
    extra: Dict = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return asdict(self)


# Headers that should be present on a security-conscious API, with the
# severity assigned when they are missing.
_REQUIRED_HEADERS = {
    "strict-transport-security": ("Medium", 5.3),
    "x-content-type-options": ("Low", 3.1),
    "content-security-policy": ("Medium", 5.3),
    "x-frame-options": ("Low", 3.1),
    "cache-control": ("Low", 2.0),
}

# Strings that, if reflected in a response body, suggest a verbose
# stack trace / debug leak (API8: Security Misconfiguration).
_ERROR_SIGNATURES = (
    "traceback (most recent call last)",
    "stack trace",
    "sqlstate",
    "syntax error at or near",
    "java.lang.",
    "org.springframework",
    "system.nullreferenceexception",
    "fatal error:",
    "warning: mysqli",
    "ora-0",
)


def _norm_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def check_security_headers(headers: Dict[str, str]) -> List[Finding]:
    """Flag missing HTTP security headers (OWASP API8:2023)."""
    h = _norm_headers(headers)
    findings: List[Finding] = []
    for name, (severity, cvss) in _REQUIRED_HEADERS.items():
        if name not in h:
            findings.append(
                Finding(
                    id=f"HEADER_{name.upper().replace('-', '_')}",
                    title=f"Missing security header: {name}",
                    severity=severity,
                    owasp="API8:2023 Security Misconfiguration",
                    cvss=cvss,
                    evidence=f"Response did not include the '{name}' header.",
                    remediation=f"Set the '{name}' header on all API responses.",
                )
            )
    return findings


def check_verbose_errors(status: int, body: str) -> List[Finding]:
    """Detect stack traces / debug output leaking in a response body."""
    low = (body or "").lower()
    for sig in _ERROR_SIGNATURES:
        if sig in low:
            return [
                Finding(
                    id="VERBOSE_ERROR",
                    title="Verbose error / stack trace disclosed",
                    severity="Medium",
                    owasp="API8:2023 Security Misconfiguration",
                    cvss=5.3,
                    evidence=f"Response (HTTP {status}) contained debug marker: '{sig}'.",
                    remediation="Return generic error messages; log details server-side only.",
                )
            ]
    return []


def check_auth_enforced(status_without_token: int) -> List[Finding]:
    """
    A protected endpoint accessed WITHOUT credentials should answer 401/403.
    Anything 2xx means broken authentication (API2:2023).
    """
    if 200 <= status_without_token < 300:
        return [
            Finding(
                id="BROKEN_AUTH",
                title="Protected endpoint reachable without authentication",
                severity="High",
                owasp="API2:2023 Broken Authentication",
                cvss=7.5,
                evidence=f"Unauthenticated request returned HTTP {status_without_token} (expected 401/403).",
                remediation="Enforce authentication middleware on every non-public route.",
            )
        ]
    return []


def check_rate_limiting(statuses: List[int]) -> List[Finding]:
    """
    Fire a burst of requests; a missing 429 (Too Many Requests) across the
    whole burst suggests no rate limiting (API4:2023 Unrestricted Resource
    Consumption).
    """
    if statuses and 429 not in statuses:
        return [
            Finding(
                id="NO_RATE_LIMIT",
                title="No rate limiting observed",
                severity="Medium",
                owasp="API4:2023 Unrestricted Resource Consumption",
                cvss=5.3,
                evidence=f"Sent {len(statuses)} rapid requests; none were throttled (no HTTP 429).",
                remediation="Add per-client rate limiting / throttling at the API gateway.",
            )
        ]
    return []


def check_cors(headers: Dict[str, str]) -> List[Finding]:
    """Flag a wildcard CORS policy combined with credentials (API8:2023)."""
    h = _norm_headers(headers)
    origin = h.get("access-control-allow-origin", "")
    creds = h.get("access-control-allow-credentials", "").lower()
    if origin == "*" and creds == "true":
        return [
            Finding(
                id="CORS_WILDCARD_CREDS",
                title="Insecure CORS: wildcard origin with credentials",
                severity="High",
                owasp="API8:2023 Security Misconfiguration",
                cvss=7.1,
                evidence="Access-Control-Allow-Origin: * together with Allow-Credentials: true.",
                remediation="Reflect only an explicit allow-list of trusted origins when credentials are allowed.",
            )
        ]
    return []


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Most severe first, for report ordering."""
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.cvss))
