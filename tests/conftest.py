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

from engine import config, dns_helper_elevated, dns_switch  # noqa: E402
from engine.download_guard import filechecks  # noqa: E402
from engine.layers import intel, ml_model  # noqa: E402
from engine.ui import notify  # noqa: E402


@pytest.fixture(autouse=True)
def offline_and_isolated(tmp_path, monkeypatch):
    """Fresh data folder per test, every network lookup answers "unknown", no ML model."""
    monkeypatch.setenv("PHISHSECURE_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(intel, "dns_check", lambda host: "unknown")
    monkeypatch.setattr(intel, "openphish_lookup", lambda parsed: False)
    monkeypatch.setattr(intel, "refresh_openphish_async", lambda: None)
    monkeypatch.setattr(intel, "safe_browsing_check", lambda host: "unknown")
    monkeypatch.setattr(intel, "domain_age_days", lambda domain: None)
    monkeypatch.setattr(intel, "cert_age_days", lambda host: None)
    # No ML model by default, so rule tests don't depend on a trained file.
    # tests/test_ml_model.py swaps in a fake (or the real) model where needed.
    monkeypatch.setattr(ml_model, "_get_model", lambda: None)
    # Download guard: no PowerShell signature check and no toasts in tests.
    # (VirusTotal needs no stub: VT_API_KEY is empty, so lookups return "unknown".)
    monkeypatch.setattr(filechecks, "signature_status", lambda path: "unknown")
    monkeypatch.setattr(notify, "notify", lambda title, en, hi: None)
    # "Protect my whole PC": no test may ever show a UAC prompt, run PowerShell or
    # change this PC's DNS. Tests that need these pass their own fakes.
    monkeypatch.setattr(dns_switch, "run_elevated", _never("run_elevated"))
    monkeypatch.setattr(dns_helper_elevated, "run_powershell", _never("run_powershell"))


def _never(name):
    def refuse(*args, **kwargs):
        raise AssertionError(f"tests must not call the real {name}")

    return refuse


@pytest.fixture
def client():
    from engine.api import app

    # base_url sets the Host header to 127.0.0.1:8000, like a real local request.
    with TestClient(app, base_url="http://127.0.0.1:8000") as test_client:
        yield test_client


@pytest.fixture
def token():
    return config.api_token()
