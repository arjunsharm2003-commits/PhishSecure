"""No-key mode: with every API key empty the app must still work, with no errors,
no network calls to the key-based services, and fixed template explanations."""

import re
from pathlib import Path

import httpx
import pytest

from engine import api_keys, config, email_check, explain, message_check, scanner
from engine.download_guard import guard, virustotal
from engine.layers import intel

# The real function, captured before conftest replaces it with a stub, so this file can
# prove that "no key" really means "skipped" and not "answered by a stub".
REAL_SAFE_BROWSING_CHECK = intel.safe_browsing_check

FIXTURES = Path(__file__).parent / "fixtures"
DEVANAGARI = re.compile(r"[ऀ-ॿ]")
SCAM_TEXT = (
    "This is a CBI officer. A parcel in your name contains drugs. You are under digital "
    "arrest. Do not tell anyone and pay the fine immediately."
)


@pytest.fixture
def no_keys(monkeypatch):
    """All four environment values empty, empty Credential Manager (conftest), and a record
    of every call that would have used a key. The tests assert that the record is empty."""
    for name in ("GEMINI_API_KEY", "GEMINI_MODEL", "SAFE_BROWSING_KEY", "VT_API_KEY"):
        monkeypatch.setenv(name, "")
    calls: list[str] = []

    def record(name):
        def fake(*args, **kwargs):
            calls.append(name)
            raise httpx.ConnectError("blocked in test")

        return fake

    monkeypatch.setattr(explain, "_ask_gemini", record("gemini"))
    monkeypatch.setattr(httpx, "post", record("httpx.post"))
    monkeypatch.setattr(httpx, "get", record("httpx.get"))
    monkeypatch.setattr(virustotal, "lookup", record("virustotal"))
    monkeypatch.setattr(intel, "safe_browsing_check", REAL_SAFE_BROWSING_CHECK)
    assert not api_keys.any_active()
    return calls


def assert_template_text(explanation: dict) -> None:
    assert explanation["source"] == "template"
    assert explanation["en"].strip()
    assert DEVANAGARI.search(explanation["hi"])  # the Hindi line is really Hindi


def test_no_key_means_every_service_is_off():
    settings = config.get_settings()
    assert not settings.gemini_enabled
    assert not settings.safe_browsing_enabled
    assert not settings.virustotal_enabled
    assert {api_keys.key_source(service) for service in api_keys.ENV_NAMES} == {"none"}


def test_website_scan_without_keys(no_keys):
    result = scanner.scan_url("http://sbi-kyc-update.example/login")
    assert result["verdict"] == "dangerous"
    assert_template_text(result["explanation"])
    assert no_keys == []


def test_safe_website_scan_without_keys(no_keys):
    result = scanner.scan_url("https://sbi.bank.in")
    assert result["verdict"] == "safe"
    assert_template_text(result["explanation"])
    assert no_keys == []


def test_file_check_without_keys(no_keys, tmp_path):
    path = tmp_path / "invoice.pdf.exe"
    path.write_bytes(b"MZ\x90\x00" + b"\x00" * 200)
    result = guard.check_file(path)
    assert result["verdict"] == "dangerous"  # the local checks alone catch it
    assert result["quarantined"]
    assert no_keys == []  # VirusTotal was never asked


def test_harmless_file_check_without_keys(no_keys, tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("shopping list")
    result = guard.check_file(path)
    assert result["verdict"] == "safe"
    assert no_keys == []


def test_message_check_without_keys(no_keys):
    result = message_check.check_message(SCAM_TEXT)
    assert result["verdict"] == "scam"
    assert_template_text(result["explanation"])
    assert no_keys == []


def test_email_check_without_keys(no_keys):
    raw = (FIXTURES / "spoofed_sbi_alerts.eml").read_text(encoding="utf-8")
    result = email_check.check_email(raw)
    assert result["verdict"] == "dangerous"
    assert_template_text(result["explanation"])
    assert no_keys == []


def test_health_reports_every_service_off(client, no_keys):
    services = client.get("/health").json()["services"]
    assert services == {"gemini": False, "safe_browsing": False, "virustotal": False}
