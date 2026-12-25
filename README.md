# Website Security Checker

Checks a site's basic security posture using only Python's standard library:
HTTPS, security headers (HSTS, CSP, X-Frame-Options, etc.), cookie flags
(Secure / HttpOnly / SameSite) and TLS certificate expiry. Gives a 0–100 score.

## Run
```bash
python src/checker.py https://example.com
python -m pytest tests -q
```

## Skills shown
Web security fundamentals, HTTP headers, TLS, Python, unit testing.
Connects to my cyber security internship work on XSS/CSRF and secure data handling.

Built by Karthik R — B.E. CSE (Honors in Cyber Security), 2026.
