"""The three demo URLs, checked fully offline (network layers stubbed in conftest)."""

import pytest

from engine import scanner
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


def test_second_scan_comes_from_cache():
    first = scanner.scan_url("http://sbi-kyc-update.in/login")
    second = scanner.scan_url("http://sbi-kyc-update.in/login")
    assert not first["cached"] and second["cached"]
    assert second["score"] == first["score"]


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
