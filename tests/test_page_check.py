"""Phase 7: Layer 5 page check (engine/layers/page.py, POST /check-page) and the demo site."""

import http.client
import threading

from engine import config, db
from engine.layers import page
from engine.url_utils import parse_url
from tools import demo_site

DEMO_URL = demo_site.PHISHING_URL  # http://bdb-netbanking-kyc.test/verify-account/login
ELSEWHERE = ["https://bdb-secure-verify.example/collect"]


def codes(reasons):
    return {r.code for r in reasons}


# --- The two rules ----------------------------------------------------------
def test_password_and_brand_in_title_on_unofficial_site():
    reasons = page.check(parse_url(DEMO_URL), "Bharat Demo Bank | Login", True, [])
    assert codes(reasons) == {"page_password_brand"}
    assert reasons[0].points == 30
    assert "Bharat Demo Bank" in reasons[0].text_en


def test_brand_in_title_without_password_box_adds_nothing():
    assert page.check(parse_url(DEMO_URL), "Bharat Demo Bank | Offers", False, []) == []


def test_password_box_without_brand_adds_nothing():
    assert page.check(parse_url("https://myblog.example/"), "My blog - sign in", True, []) == []


def test_short_brands_must_be_a_whole_word_in_the_title():
    assert page.find_brand_in_title("SBI Online - Login") == "sbi"
    assert page.find_brand_in_title("Praxis Academy login") is None  # not "axis"


def test_form_posting_to_another_site():
    reasons = page.check(parse_url(DEMO_URL), "Login", False, ELSEWHERE)
    assert codes(reasons) == {"page_form_elsewhere"}
    assert reasons[0].points == 15
    assert "example" not in reasons[0].text_en  # the other site is not named (Gemini)


def test_form_to_the_same_site_or_a_subdomain_is_fine():
    parsed = parse_url("https://shop.example.com/login")
    targets = ["https://shop.example.com/session", "https://api.example.com/auth"]
    assert page.check(parsed, "Login", False, targets) == []


def test_non_web_form_targets_are_ignored():
    assert page.check(parse_url(DEMO_URL), "Login", False, ["javascript:void(0)"]) == []


def test_official_site_is_never_flagged():
    parsed = parse_url("https://netbanking.bharatdemobank.example/login")
    assert page.check(parsed, "Bharat Demo Bank | Login", True, ELSEWHERE) == []
    parsed = parse_url("https://retail.onlinesbi.sbi/retail/login.htm")
    assert page.check(parsed, "SBI Online", True, ["https://other.example/x"]) == []


# --- POST /check-page --------------------------------------------------------
def test_check_page_needs_the_token(client):
    response = client.post("/check-page", json={"url": DEMO_URL})
    assert response.status_code == 401


def test_demo_page_url_alone_is_suspicious_and_page_check_makes_it_dangerous(client, token):
    headers = {config.TOKEN_HEADER: token}
    url_only = client.post("/scan", json={"url": DEMO_URL}, headers=headers).json()
    assert url_only["verdict"] == "suspicious"  # rules only (no ML in tests): 30
    assert url_only["score"] == 30

    body = {
        "url": DEMO_URL,
        "title": "Bharat Demo Bank | Net Banking Login",
        "has_password": True,
        "form_targets": ELSEWHERE,
    }
    result = client.post("/check-page", json=body, headers=headers).json()
    assert result["verdict"] == "dangerous"
    assert result["score"] == 75  # 30 (URL) + 30 + 15 (page)
    assert {"page_password_brand", "page_form_elsewhere"} <= {r["code"] for r in result["reasons"]}
    assert "L5 page check" in result["checked_layers"]
    assert any(row["verdict"] == "dangerous" for row in db.list_history())


def test_page_with_nothing_found_keeps_the_url_verdict(client, token):
    headers = {config.TOKEN_HEADER: token}
    body = {"url": "https://sbi.bank.in", "title": "SBI", "has_password": True}
    result = client.post("/check-page", json=body, headers=headers).json()
    assert result["verdict"] == "safe"
    assert result["score"] == 0


def test_check_page_limits_its_input(client, token):
    headers = {config.TOKEN_HEADER: token}
    too_many = {"url": DEMO_URL, "form_targets": ["https://a.example/"] * 11}
    assert client.post("/check-page", json=too_many, headers=headers).status_code == 422
    long_title = {"url": DEMO_URL, "title": "x" * 301}
    assert client.post("/check-page", json=long_title, headers=headers).status_code == 422
    extra = {"url": DEMO_URL, "cookies": "abc"}
    assert client.post("/check-page", json=extra, headers=headers).status_code == 422


# --- The demo site -------------------------------------------------------------
def test_fictional_brand_has_only_a_reserved_official_domain():
    from engine.layers import official

    assert official.brands()["bharatdemobank"] == "Bharat Demo Bank"
    bdb = [d for d in official.official_domains() if "bharatdemobank" in d]
    assert bdb == ["bharatdemobank.example"]


def test_demo_server_serves_the_login_page_on_loopback_only():
    server = demo_site.http.server.ThreadingHTTPServer(("127.0.0.1", 0), demo_site.DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request(
            "GET", "/verify-account/login", headers={"Host": demo_site.PHISHING_HOST}
        )
        response = connection.getresponse()
        html = response.read().decode("utf-8")
        assert response.status == 200
        assert "<title>Bharat Demo Bank" in html
        assert 'type="password"' in html
        assert 'method="post" action="https://bdb-secure-verify.example/collect"' in html
        # Asking for a file outside the demo folder still returns only the page.
        connection.request("GET", "/../../.env")
        assert "<title>Bharat Demo Bank" in connection.getresponse().read().decode("utf-8")
    finally:
        server.shutdown()
        server.server_close()
