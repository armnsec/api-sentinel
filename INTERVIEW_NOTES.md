# Interview notes — api-sentinel (READ THIS, don't just push it)

You must be able to explain this project in your own words. Here is the map.

## One-line pitch
"I built a Python scanner that tests a REST API against the OWASP API Security
Top 10 and outputs a CVSS-scored VAPT report. I split the pure detection logic
from the HTTP layer so each check is unit-tested."

## How it works (the flow)
1. `cli.py` parses the target URL and options.
2. `scanner.py` uses `requests` to hit the API: one baseline request, one
   no-auth request to the protected path, and a short burst of requests.
3. It passes the status code / headers / body to the **pure** functions in
   `checks.py`, which return `Finding` objects.
4. `report.py` renders the findings as Markdown or JSON, sorted by severity.

## Why this design?
- **Pure checks = testable.** The functions in `checks.py` take plain data, not
  live responses, so `tests/test_checks.py` runs with no network. This is the
  single most important thing to say in an interview.
- Non-zero exit on High/Critical lets it run as a **CI gate**.

## Be ready to answer
- *What is API2 Broken Authentication?* An endpoint that should need a token but
  responds 2xx without one. My `check_auth_enforced` flags that.
- *How do you test rate limiting?* Send a burst and look for HTTP 429; none seen
  across the burst = likely no throttling (API4).
- *Why is wildcard CORS + credentials bad?* `Allow-Origin: *` with
  `Allow-Credentials: true` lets any site make authenticated cross-origin calls.
- *What's a false positive here?* e.g. an API behind a gateway that adds headers
  the app itself doesn't — so I note that manual verification still matters.
- *CVSS?* I used approximate CVSS 3.1 base scores to prioritise; I can walk
  through the vector for, say, broken auth (AV:N/AC:L/PR:N/UI:N → 7.5).

## Things to actually do before interviews
- Run it against a lab target (e.g. OWASP crAPI, or your own Flask app) and keep
  one real report.
- Add ONE feature yourself (the roadmap has ideas) and commit it — a commit in
  your own words is worth more than the whole starter.
