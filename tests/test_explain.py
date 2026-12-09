import re

from engine import explain
from engine.scoring import make_reason

DEVANAGARI = re.compile(r"[ऀ-ॿ]")
REASONS = [make_reason("brand_unofficial", "L1", brand="State Bank of India")]


def test_no_key_uses_template():
    result = explain.explain("sbi-kyc-update.in", "dangerous", REASONS)
    assert result["source"] == "template"
    assert "State Bank of India" in result["en"]
    assert DEVANAGARI.search(result["hi"])


def test_gemini_failure_falls_back_to_template(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")

    def broken(*args):
        raise TimeoutError

    monkeypatch.setattr(explain, "_ask_gemini", broken)
    assert explain.explain("x.in", "dangerous", REASONS)["source"] == "template"


def test_gemini_answer_is_used_and_cached(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")
    calls = []

    def fake(domain, verdict, reasons):
        calls.append(domain)
        return {"en": "Fake bank site.", "hi": "नकली बैंक साइट।"}

    monkeypatch.setattr(explain, "_ask_gemini", fake)
    first = explain.explain("x.in", "dangerous", REASONS)
    second = explain.explain("x.in", "dangerous", REASONS)
    assert first["source"] == second["source"] == "gemini"
    assert calls == ["x.in"]  # second answer came from the SQLite cache


def test_safe_verdict_never_calls_gemini(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")
    monkeypatch.setattr(explain, "_ask_gemini", lambda *a: (_ for _ in ()).throw(AssertionError))
    assert explain.explain("sbi.bank.in", "safe", [])["source"] == "template"
