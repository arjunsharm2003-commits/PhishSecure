"""Key storage (engine/api_keys.py), the Settings values in config.py and the Test button
(engine/key_check.py). conftest.py gives every test an empty in-memory Credential Manager."""

import json
import logging

import httpx
import pytest

from engine import api_keys, config, key_check

# Not a real key, and deliberately NOT shaped like one (no "AIza" prefix), so secret scanners
# (GitHub's included) don't flag this file.
DUMMY = "dummy-test-key-0123456789-abcdefghij"


# --- Order of lookup ---------------------------------------------------------------
def test_environment_wins_over_credential_manager(monkeypatch):
    api_keys.save_key("virustotal", "from-keyring")
    monkeypatch.setenv("VT_API_KEY", "from-env")
    assert config.get_settings().vt_api_key == "from-env"
    assert api_keys.key_source("virustotal") == "env"


def test_empty_environment_value_falls_through_to_credential_manager(monkeypatch):
    """A copied .env.example has empty values: those must not hide a saved key."""
    monkeypatch.setenv("VT_API_KEY", "   ")
    api_keys.save_key("virustotal", "from-keyring")
    assert config.get_settings().vt_api_key == "from-keyring"
    assert api_keys.key_source("virustotal") == "keyring"


def test_no_key_anywhere(monkeypatch):
    for name in api_keys.ENV_NAMES.values():
        monkeypatch.setenv(name, "")
    assert api_keys.get_key("gemini") == ""
    assert api_keys.key_source("gemini") == "none"
    assert not api_keys.any_active()


# --- Saving and removing take effect at once -----------------------------------------
def test_saved_key_is_used_without_restart():
    assert not config.get_settings().safe_browsing_enabled
    assert api_keys.save_key("safe_browsing", DUMMY) is None
    assert config.get_settings().safe_browsing_enabled
    assert config.get_settings().safe_browsing_key == DUMMY


def test_removed_key_stops_being_used():
    api_keys.save_key("virustotal", "abc")
    assert config.get_settings().virustotal_enabled
    still_active = api_keys.remove_key("virustotal")
    assert still_active is False
    assert not config.get_settings().virustotal_enabled


def test_removing_the_saved_key_does_not_touch_an_env_key(monkeypatch):
    api_keys.save_key("virustotal", "saved")
    monkeypatch.setenv("VT_API_KEY", "from-env")
    assert api_keys.remove_key("virustotal") is True  # still active, from the environment
    assert config.get_settings().vt_api_key == "from-env"


def test_gemini_needs_key_and_model(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "")
    assert config.gemini_model() == config.DEFAULT_GEMINI_MODEL
    api_keys.save_key("gemini", DUMMY)
    assert config.get_settings().gemini_enabled  # the default model is enough
    config.save_app_setting("gemini_model", "my-model")
    assert config.get_settings().gemini_model == "my-model"
    monkeypatch.setenv("GEMINI_MODEL", "env-model")
    assert config.get_settings().gemini_model == "env-model"  # environment still wins


@pytest.mark.parametrize(
    "value", ["", "   ", "has space inside", "line\nbreak", "tab\tinside", "x" * 513]
)
def test_bad_values_are_refused(value):
    problem = api_keys.save_key("gemini", value)
    assert problem is not None
    english, hindi = problem
    assert english and hindi
    assert api_keys.key_source("gemini") == "none"


def test_surrounding_spaces_are_stripped():
    api_keys.save_key("gemini", f"  {DUMMY}\n")
    assert api_keys.get_key("gemini") == DUMMY


# --- A broken Credential Manager never crashes anything ------------------------------
def test_keyring_failures_mean_no_key(monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("vault locked")

    monkeypatch.setattr(api_keys, "_keyring_read", broken)
    monkeypatch.setattr(api_keys, "_keyring_write", broken)
    monkeypatch.setattr(api_keys, "_keyring_delete", broken)
    api_keys.forget_cache()
    assert api_keys.get_key("virustotal") == ""
    problem = api_keys.save_key("virustotal", "abc")
    assert problem is not None  # a plain message, not an exception
    assert api_keys.remove_key("virustotal") is False


# --- A key never ends up anywhere it shouldn't ---------------------------------------
def test_key_is_not_written_to_config_json_logs_or_repr(caplog, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    with caplog.at_level(logging.DEBUG):
        api_keys.save_key("gemini", DUMMY)
        config.get_settings()
        api_keys.remove_key("gemini")
        api_keys.save_key("gemini", DUMMY)
        config.save_app_setting("gemini_model", "m")
    config_text = (config.data_dir() / "config.json").read_text(encoding="utf-8")
    assert DUMMY not in config_text
    assert set(json.loads(config_text)) >= {"api_token", "gemini_model"}
    assert DUMMY not in caplog.text
    assert DUMMY not in repr(config.get_settings())


def test_saved_key_is_not_put_in_the_environment():
    import os

    api_keys.save_key("virustotal", "abc-secret")
    assert os.environ.get("VT_API_KEY", "") == ""  # children like PowerShell can't inherit it


def test_failure_log_names_only_the_error_type(caplog, monkeypatch):
    def broken(service):
        raise RuntimeError("secret-looking text " + DUMMY)

    monkeypatch.setattr(api_keys, "_keyring_read", broken)
    api_keys.forget_cache()
    with caplog.at_level(logging.DEBUG):
        api_keys.get_key("virustotal")
    assert "RuntimeError" in caplog.text
    assert DUMMY not in caplog.text


# --- Plain-language status ---------------------------------------------------------
def test_status_text_has_english_and_hindi_for_every_state(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "")
    seen = {api_keys.describe("virustotal")}  # not set
    api_keys.save_key("virustotal", "abc")
    seen.add(api_keys.describe("virustotal"))  # saved
    monkeypatch.setenv("VT_API_KEY", "xyz")
    seen.add(api_keys.describe("virustotal"))  # from .env
    assert len(seen) == 3
    for english, hindi in seen:
        assert english and hindi and english != hindi


def test_every_service_has_a_card_text():
    assert set(api_keys.SERVICE_INFO) == set(api_keys.ENV_NAMES)
    for name, adds_en, adds_hi in api_keys.SERVICE_INFO.values():
        assert name and adds_en and adds_hi


# --- The Test button ---------------------------------------------------------------
class FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code


@pytest.mark.parametrize(
    ("status", "ok"),
    [(200, True), (400, False), (401, False), (403, False), (429, False), (500, False)],
)
def test_safe_browsing_test_maps_status_codes(monkeypatch, status, ok):
    seen = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        seen["headers"], seen["timeout"], seen["url"] = headers, timeout, url
        return FakeResponse(status)

    monkeypatch.setattr(httpx, "post", fake_post)
    good, english, hindi = key_check.run_test("safe_browsing", DUMMY)
    assert good is ok
    assert english and hindi
    assert seen["headers"] == {"X-Goog-Api-Key": DUMMY}
    assert DUMMY not in seen["url"]  # the key is in a header, not the address
    assert seen["timeout"] == key_check.TIMEOUT_SECONDS


@pytest.mark.parametrize(("status", "ok"), [(200, True), (404, True), (401, False), (429, False)])
def test_virustotal_test_maps_status_codes(monkeypatch, status, ok):
    seen = {}

    def fake_get(url, headers=None, timeout=None):
        seen["url"], seen["headers"], seen["timeout"] = url, headers, timeout
        return FakeResponse(status)

    monkeypatch.setattr(httpx, "get", fake_get)
    good, _, _ = key_check.run_test("virustotal", "vt-key")
    assert good is ok
    assert key_check.EICAR_SHA256 in seen["url"]  # only a public hash is sent
    assert seen["headers"] == {"x-apikey": "vt-key"}
    assert seen["timeout"] == key_check.TIMEOUT_SECONDS


def test_network_error_is_reported_not_raised(monkeypatch):
    def fail(*args, **kwargs):
        raise httpx.ConnectTimeout("slow")

    monkeypatch.setattr(httpx, "post", fail)
    monkeypatch.setattr(httpx, "get", fail)
    for service in ("safe_browsing", "virustotal"):
        good, english, hindi = key_check.run_test(service, "k")
        assert good is False
        assert "internet" in english.lower()
        assert hindi


def test_gemini_test_maps_errors(monkeypatch):
    class ApiError(Exception):
        def __init__(self, code):
            self.code = code

    class FakeModels:
        def __init__(self, error):
            self.error = error

        def generate_content(self, **kwargs):
            if self.error:
                raise self.error

    class FakeClient:
        error = None

        def __init__(self, **kwargs):
            self.models = FakeModels(FakeClient.error)

    from google import genai

    monkeypatch.setattr(genai, "Client", FakeClient)
    FakeClient.error = None
    assert key_check.run_test("gemini", "k", "m")[0] is True
    for error, expected in [
        (ApiError(400), "did not accept"),
        (ApiError(403), "did not accept"),
        (ApiError(404), "model name"),
        (ApiError(429), "limit"),
        (TimeoutError(), "internet"),
    ]:
        FakeClient.error = error
        good, english, _ = key_check.run_test("gemini", "k", "m")
        assert good is False
        assert expected in english


def test_test_without_a_key_makes_no_request(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("no request without a key")

    monkeypatch.setattr(httpx, "post", refuse)
    monkeypatch.setattr(httpx, "get", refuse)
    good, english, hindi = key_check.run_test("virustotal", "")
    assert good is False
    assert english and hindi
