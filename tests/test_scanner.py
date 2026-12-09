"""The three demo URLs, checked fully offline (network layers stubbed in conftest)."""

import pytest

from engine import explain, scanner
from engine.layers import intel


@pytest.mark.parametrize(
    ("url", "verdict"),
    [
        ("https://sbi.bank.in", "safe"),
        ("http://203.0.113.7/verify-account", "suspicious"),
        ("http://sbi-kyc-update.in/login", "dangerous"),
    ],
)
def test_demo_urls(url, verdict):
    result = scanner.scan_url(url)
    assert result["verdict"] == verdict
    assert result["reasons"], "every verdict needs at least one reason"
    for reason in result["reasons"]:
        assert reason["text_en"] and reason["text_hi"]
    assert result["explanation"]["en"] and result["explanation"]["hi"]


def test_safe_scan_comes_from_cache():
    first = scanner.scan_url("https://sbi.bank.in")
    second = scanner.scan_url("https://sbi.bank.in")
    assert not first["cached"] and second["cached"]
    assert second["score"] == first["score"]


def test_template_fallback_is_not_cached_so_gemini_can_answer_later(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")
    url = "http://sbi-kyc-update.in/login"

    def gemini_down(*args):
        raise TimeoutError

    monkeypatch.setattr(explain, "_ask_gemini", gemini_down)
    first = scanner.scan_url(url)
    assert first["explanation"]["source"] == "template"

    # Gemini comes back: the next scan must not be stuck with the cached template.
    monkeypatch.setattr(explain, "_ask_gemini", lambda *a: {"en": "Fake.", "hi": "नकली।"})
    second = scanner.scan_url(url)
    assert not second["cached"]
    assert second["explanation"]["source"] == "gemini"

    # A Gemini explanation IS cached.
    third = scanner.scan_url(url)
    assert third["cached"] and third["explanation"]["source"] == "gemini"


def test_dns_block_adds_60(monkeypatch):
    monkeypatch.setattr(intel, "dns_check", lambda host: "blocked")
    result = scanner.scan_url("https://some-unknown-site.com")
    assert result["score"] >= 60
    assert "dns_blocked" in {r["code"] for r in result["reasons"]}


def test_feed_hit_sets_score_to_100(monkeypatch):
    monkeypatch.setattr(intel, "openphish_lookup", lambda parsed: True)
    result = scanner.scan_url("https://example.com/")
    assert result["score"] == 100
    assert result["verdict"] == "dangerous"


def test_dangerous_url_skips_network(monkeypatch):
    def fail(*args):
        raise AssertionError("network layer should not run")

    monkeypatch.setattr(intel, "dns_check", fail)
    assert scanner.scan_url("http://sbi-kyc-update.in/login")["verdict"] == "dangerous"


def test_new_domain_only_checked_when_suspicious(monkeypatch):
    monkeypatch.setattr(intel, "domain_age_days", lambda domain: 3)
    result = scanner.scan_url("http://free-gift-claim.xyz/verify")
    assert "new_domain" in {r["code"] for r in result["reasons"]}
