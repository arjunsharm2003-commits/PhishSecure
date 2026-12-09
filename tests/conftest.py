"""Shared test setup. Tests never touch the network, the real .env or %LOCALAPPDATA%."""

import os
import tempfile

# These must be set BEFORE any engine module is imported.
os.environ["PHISHSECURE_SKIP_DOTENV"] = "1"  # never load real keys in tests
os.environ["PHISHSECURE_DATA_DIR"] = tempfile.mkdtemp(prefix="phishsecure-test-")
for key in ("GEMINI_API_KEY", "GEMINI_MODEL", "SAFE_BROWSING_KEY", "VT_API_KEY"):
    os.environ[key] = ""

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from engine import config  # noqa: E402
from engine.layers import intel  # noqa: E402


@pytest.fixture(autouse=True)
def offline_and_isolated(tmp_path, monkeypatch):
    """Fresh data folder per test, and every network lookup answers "unknown"."""
    monkeypatch.setenv("PHISHSECURE_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(intel, "dns_check", lambda host: "unknown")
    monkeypatch.setattr(intel, "openphish_lookup", lambda parsed: False)
    monkeypatch.setattr(intel, "refresh_openphish_async", lambda: None)
    monkeypatch.setattr(intel, "safe_browsing_check", lambda host: "unknown")
    monkeypatch.setattr(intel, "domain_age_days", lambda domain: None)
    monkeypatch.setattr(intel, "cert_age_days", lambda host: None)


@pytest.fixture
def client():
    from engine.api import app

    # base_url sets the Host header to 127.0.0.1:8000, like a real local request.
    with TestClient(app, base_url="http://127.0.0.1:8000") as test_client:
        yield test_client


@pytest.fixture
def token():
    return config.api_token()
