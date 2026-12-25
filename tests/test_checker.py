import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "src"))
from checker import evaluate_headers, check_cookies, Report

def test_headers_case_insensitive():
    present, missing = evaluate_headers({"X-Frame-Options": "DENY", "Strict-Transport-Security": "max-age=31536000"})
    assert "x-frame-options" in present and "content-security-policy" in missing

def test_cookie_flags():
    assert check_cookies(["sid=1; Secure; HttpOnly; SameSite=Lax"]) == []
    assert len(check_cookies(["sid=1; Path=/"])) == 3

def test_score():
    r = Report(url="https://x.test", https=True, present={"a": "1", "b": "2"})
    assert r.score == 50
