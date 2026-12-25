"""Check a website's basic security posture.

Checks HTTPS, security headers, cookie flags and TLS certificate expiry.
Uses only the Python standard library.
"""
import ssl, socket, urllib.request, urllib.error
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

SECURITY_HEADERS = {
    "strict-transport-security": "Forces HTTPS (HSTS)",
    "content-security-policy": "Limits where scripts/resources can load from (CSP)",
    "x-frame-options": "Prevents clickjacking via iframes",
    "x-content-type-options": "Stops MIME-type sniffing",
    "referrer-policy": "Controls referrer information leakage",
}

@dataclass
class Report:
    url: str
    https: bool
    present: dict = field(default_factory=dict)
    missing: list = field(default_factory=list)
    cookie_issues: list = field(default_factory=list)
    cert_days_left: int | None = None
    @property
    def score(self) -> int:
        total = len(SECURITY_HEADERS) + 1
        got = len(self.present) + (1 if self.https else 0)
        return round(got / total * 100)

def evaluate_headers(headers: dict) -> tuple[dict, list]:
    lower = {k.lower(): v for k, v in headers.items()}
    present = {h: lower[h] for h in SECURITY_HEADERS if h in lower}
    missing = [h for h in SECURITY_HEADERS if h not in lower]
    return present, missing

def check_cookies(set_cookie_values: list[str]) -> list[str]:
    issues = []
    for cookie in set_cookie_values:
        low = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        if "secure" not in low: issues.append(f"{name}: missing Secure flag")
        if "httponly" not in low: issues.append(f"{name}: missing HttpOnly flag")
        if "samesite" not in low: issues.append(f"{name}: missing SameSite attribute")
    return issues

def cert_days_left(hostname: str, port: int = 443) -> int:
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (expires - datetime.now(timezone.utc)).days

def check(url: str) -> Report:
    if not urlparse(url).scheme:
        url = "https://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "security-checker/1.0"})
    try:
        resp = urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as e:
        resp = e  # headers still tell us a lot
    headers = dict(resp.headers.items())
    present, missing = evaluate_headers(headers)
    cookies = resp.headers.get_all("Set-Cookie") or []
    report = Report(url=url, https=url.startswith("https://"), present=present,
                    missing=missing, cookie_issues=check_cookies(cookies))
    if report.https:
        try: report.cert_days_left = cert_days_left(urlparse(url).hostname)
        except Exception: report.cert_days_left = None
    return report

if __name__ == "__main__":
    import sys
    r = check(sys.argv[1] if len(sys.argv) > 1 else "https://example.com")
    print(f"{r.url}  score={r.score}/100  https={r.https}  cert_days_left={r.cert_days_left}")
    print("Present:", ", ".join(r.present) or "none")
    print("Missing:", ", ".join(r.missing) or "none")
    for issue in r.cookie_issues: print("Cookie:", issue)
