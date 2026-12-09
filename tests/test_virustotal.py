"""VirusTotal hash lookups: answers, caching, failures = unknown, points."""

import httpx
import pytest

from engine import db
from engine.download_guard import virustotal

SHA = "a" * 64


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def found(malicious):
    stats = {"malicious": malicious, "suspicious": 0, "undetected": 60 - malicious}
    return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": stats}}})


@pytest.fixture
def with_key(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "test-key")


def test_no_key_means_unknown_and_no_request(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("no request without a key")

    monkeypatch.setattr(httpx, "get", fail)
    assert virustotal.lookup(SHA) is None


def test_found_result_is_cached(with_key, monkeypatch):
    sent = {}

    def fake_get(url, headers, timeout):
        sent.update(url=url, headers=headers, timeout=timeout)
        return found(57)

    monkeypatch.setattr(httpx, "get", fake_get)
    result = virustotal.lookup(SHA)
    assert result == {"status": "found", "malicious": 57, "engines": 60}
    assert sent["url"].endswith(f"/files/{SHA}")  # only the hash is sent
    assert sent["timeout"] == virustotal.TIMEOUT_SECONDS
    assert db.get_file_result(SHA) == result


def test_not_found_is_cached(with_key, monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: FakeResponse(404))
    assert virustotal.lookup(SHA) == {"status": "not_found"}
    assert db.get_file_result(SHA) == {"status": "not_found"}


@pytest.mark.parametrize("status", [401, 429, 500])
def test_errors_are_unknown_and_not_cached(with_key, monkeypatch, status):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: FakeResponse(status))
    assert virustotal.lookup(SHA) is None
    assert db.get_file_result(SHA) is None


def test_network_failure_is_unknown(with_key, monkeypatch):
    def boom(*args, **kwargs):
        raise httpx.ConnectTimeout("timeout")

    monkeypatch.setattr(httpx, "get", boom)
    assert virustotal.lookup(SHA) is None


def test_points():
    assert [r.code for r in virustotal.reasons_from({"status": "found", "malicious": 3})] == [
        "vt_malicious"
    ]
    assert virustotal.reasons_from({"status": "found", "malicious": 3})[0].points == 100
    assert [r.code for r in virustotal.reasons_from({"status": "found", "malicious": 1})] == [
        "vt_few_detections"
    ]
    assert virustotal.reasons_from({"status": "found", "malicious": 0}) == []
    assert virustotal.reasons_from({"status": "not_found"}) == []
    assert virustotal.reasons_from(None) == []
