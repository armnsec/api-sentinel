"""
Network layer: collect responses from a target API and run the pure checks
from checks.py against them.

Design note: all HTTP I/O lives here so the detection logic stays testable.
"""
from __future__ import annotations

from typing import Dict, List, Optional

import requests

from .checks import (
    Finding,
    check_auth_enforced,
    check_cors,
    check_rate_limiting,
    check_security_headers,
    check_verbose_errors,
    sort_findings,
)

DEFAULT_TIMEOUT = 10


class Scanner:
    def __init__(self, base_url: str, timeout: int = DEFAULT_TIMEOUT,
                 verify_tls: bool = True, user_agent: str = "api-sentinel/1.0"):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent

    def _get(self, path: str = "", **kwargs) -> requests.Response:
        url = self.base_url + (path if path.startswith("/") else "/" + path if path else "")
        return self.session.get(url, timeout=self.timeout, verify=self.verify_tls, **kwargs)

    def scan(self, protected_path: str = "", burst: int = 20) -> List[Finding]:
        """Run every check and return findings, most severe first."""
        findings: List[Finding] = []

        # 1) Baseline request for headers / error / CORS checks.
        resp = self._get(protected_path)
        findings += check_security_headers(dict(resp.headers))
        findings += check_verbose_errors(resp.status_code, resp.text[:5000])
        findings += check_cors(dict(resp.headers))

        # 2) Broken auth: hit the protected path with NO auth header.
        #    (The session carries no token unless the caller added one.)
        if protected_path:
            noauth = self._get(protected_path)
            findings += check_auth_enforced(noauth.status_code)

        # 3) Rate limiting: a quick burst.
        statuses = []
        for _ in range(burst):
            try:
                statuses.append(self._get(protected_path).status_code)
            except requests.RequestException:
                break
        findings += check_rate_limiting(statuses)

        return sort_findings(findings)
