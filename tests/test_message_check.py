"""POST /check-message: scam phrases (English, Hinglish, Hindi), links, explanations."""

import re

import pytest

from engine import config, explain, message_check

DEVANAGARI = re.compile(r"[ऀ-ॿ]")

SBI_KYC_SMS = (
    "Dear SBI customer, your KYC has expired and your account will be blocked within "
    "24 hours. Update immediately: http://sbi-kyc-update.in/login"
)
DIGITAL_ARREST = (
    "Main CBI officer bol raha hoon. Aapke naam par ek parcel mila hai jisme drugs hain. "
    "Aapko digital arrest kiya ja raha hai, turant video call par aaiye."
)
NORMAL = "Hi beta, kal lunch pe milte hain at 1 pm? Mom says hi. Mr.Sharma ne file bhej di."


@pytest.mark.parametrize(
    ("text", "verdict"),
    [(SBI_KYC_SMS, "scam"), (DIGITAL_ARREST, "scam"), (NORMAL, "safe")],
)
def test_demo_messages(text, verdict):
    result = message_check.check_message(text)
    assert result["verdict"] == verdict
    assert result["reasons"]
    for reason in result["reasons"]:
        assert reason["text_en"] and DEVANAGARI.search(reason["text_hi"])
    assert result["explanation"]["en"] and DEVANAGARI.search(result["explanation"]["hi"])


def test_link_goes_through_url_layers():
    result = message_check.check_message(SBI_KYC_SMS)
    assert [link["domain"] for link in result["links"]] == ["sbi-kyc-update.in"]
    assert result["links"][0]["verdict"] == "dangerous"
    assert result["reasons"][0]["code"] == "msg_link"  # strongest reason first


def test_official_link_adds_no_points():
    result = message_check.check_message("Visit https://sbi.bank.in for details.")
    assert result["verdict"] == "safe"
    assert result["links"][0]["score"] == 0


def test_find_links_skips_names_and_email_addresses():
    text = "Mail help@sbi.co.in or Mr.Sharma, then open www.example.xyz/win and bit.ly/x."
    assert message_check.find_links(text) == ["www.example.xyz/win", "bit.ly/x"]


def test_hinglish_digital_arrest_reasons():
    codes = {r["code"] for r in message_check.check_message(DIGITAL_ARREST)["reasons"]}
    assert {"msg_digital_arrest", "msg_authority", "msg_urgency"} <= codes


def test_devanagari_hindi_is_detected():
    text = "आपका केवाईसी अपडेट नहीं हुआ, तुरंत करें वरना खाता बंद हो जाएगा।"
    codes = {r["code"] for r in message_check.check_message(text)["reasons"]}
    assert {"msg_kyc", "msg_urgency", "msg_account_threat"} <= codes


@pytest.mark.parametrize(
    "text",
    [
        "Your OTP for login is 482913. Do not share it with anyone. -SBI",
        "OTP kisi ko mat batao. Bank kabhi OTP nahi maangta.",
    ],
)
def test_otp_safety_tips_are_not_requests(text):
    assert message_check.check_message(text)["verdict"] == "safe"


def test_otp_request_is_flagged():
    result = message_check.check_message("Sir please share the OTP you received, jaldi")
    assert result["reasons"][0]["code"] == "msg_otp_request"
    assert result["verdict"] == "suspicious"


def test_template_fallback_is_not_cached_and_message_text_is_not_sent(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")
    sent = []

    def gemini_down(*args):
        raise TimeoutError

    def gemini_up(key, verdict, reasons, kind):
        sent.append((key, kind, " ".join(r.text_en for r in reasons)))
        return {"en": "Scam.", "hi": "धोखा।"}

    monkeypatch.setattr(explain, "_ask_gemini", gemini_down)
    assert message_check.check_message(DIGITAL_ARREST)["explanation"]["source"] == "template"

    # Gemini is back: the template must not have been cached, so Gemini answers now.
    monkeypatch.setattr(explain, "_ask_gemini", gemini_up)
    assert message_check.check_message(DIGITAL_ARREST)["explanation"]["source"] == "gemini"
    key, kind, reason_text = sent[0]
    assert key.startswith("message:") and kind == "message"
    assert DIGITAL_ARREST not in reason_text  # only our reasons go to Gemini


# --- API -------------------------------------------------------------------
def test_api_check_message(client, token):
    response = client.post(
        "/check-message", json={"text": DIGITAL_ARREST}, headers={config.TOKEN_HEADER: token}
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "scam"


def test_api_check_message_needs_token(client):
    assert client.post("/check-message", json={"text": NORMAL}).status_code == 401


@pytest.mark.parametrize("text", ["", "a" * 5001])
def test_api_check_message_length_limits(client, token, text):
    response = client.post(
        "/check-message", json={"text": text}, headers={config.TOKEN_HEADER: token}
    )
    assert response.status_code == 422
