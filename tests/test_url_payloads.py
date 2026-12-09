from engine import scanner
from engine.layers import url_payloads
from engine.url_utils import parse_url


def test_encoded_script_tag_is_attack_code():
    url = "https://example.com/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
    assert [r.code for r in url_payloads.find_attack_payloads(url)] == ["attack_payload"]


def test_double_encoded_and_javascript_scheme():
    assert url_payloads.find_attack_payloads("https://a.com/?x=%253Cscript%253E")
    assert url_payloads.find_attack_payloads("javascript:alert(1)")


def test_clean_url_has_no_attack_code():
    assert url_payloads.find_attack_payloads("https://example.com/page?id=5") == []


def test_hidden_url_is_unpacked():
    parsed = parse_url("https://www.google.com/url?q=http%3A%2F%2Fsbi-kyc-update.in%2Flogin")
    assert url_payloads.find_hidden_urls(parsed) == ["http://sbi-kyc-update.in/login"]


def test_open_redirect_to_phishing_site_is_dangerous():
    result = scanner.scan_url("https://www.google.com/url?q=http://sbi-kyc-update.in/login")
    reason_codes = {r["code"] for r in result["reasons"]}
    assert {"hidden_url", "hidden_url_risk"} <= reason_codes
    assert result["verdict"] == "dangerous"


def test_redirect_within_same_site_is_ignored():
    parsed = parse_url("https://example.com/login?next=https://example.com/home")
    reasons, _, _ = scanner.rule_layers(parsed)
    assert "hidden_url" not in {r.code for r in reasons}
