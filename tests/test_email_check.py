"""Layer 7: email check (engine/email_check.py) and POST /check-email.

The fixtures in tests/fixtures/ use only fictional domains (.example / .test) and
documentation IP addresses (192.0.2.x, 198.51.100.x, 203.0.113.x).
"""

import re
from pathlib import Path

import pytest

from engine import config, db, email_check, explain
from engine.url_utils import parse_url

FIXTURES = Path(__file__).parent / "fixtures"
SPOOFED = (FIXTURES / "spoofed_sbi_alerts.eml").read_text(encoding="utf-8")
CLEAN = (FIXTURES / "clean_email.eml").read_text(encoding="utf-8")
DEVANAGARI = re.compile(r"[ऀ-ॿ]")


def codes(result: dict) -> set[str]:
    return {reason["code"] for reason in result["reasons"]}


def headers(*lines: str) -> str:
    return "\n".join(lines) + "\n\nBody.\n"


# --- The two fixtures --------------------------------------------------------
def test_spoofed_sbi_alerts_email_is_dangerous():
    result = email_check.check_email(SPOOFED)
    assert result["verdict"] == "dangerous"
    assert result["score"] == 100
    assert result["from_domain"] == "secure-netbanking.example"
    assert result["auth"] == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    assert {
        "email_spf_fail",
        "email_dkim_fail",
        "email_dmarc_fail",
        "email_reply_to_mismatch",
        "email_return_path_mismatch",
        "email_brand_name",  # "SBI Alerts" on a domain that is not SBI's
        "email_hops",
        "msg_link",  # the KYC link goes through the URL layers
    } <= codes(result)
    assert [link["domain"] for link in result["links"]] == ["sbi-kyc-verify.example"]


def test_clean_email_is_safe():
    result = email_check.check_email(CLEAN)
    assert result["verdict"] == "safe"
    assert result["score"] == 0
    assert result["auth"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert {"email_auth_pass", "email_hops", "no_warning_signs"} <= codes(result)
    assert result["links"][0]["score"] == 0


@pytest.mark.parametrize("raw", [SPOOFED, CLEAN])
def test_every_reason_and_explanation_has_english_and_hindi(raw):
    result = email_check.check_email(raw)
    for reason in result["reasons"]:
        assert reason["text_en"] and DEVANAGARI.search(reason["text_hi"])
    assert result["explanation"]["en"] and DEVANAGARI.search(result["explanation"]["hi"])
    assert result["explanation"]["source"] == "template"  # no Gemini key in tests


def test_reasons_use_plain_words_not_jargon():
    # docs/design-system.md: "SPF fail" -> plain language.
    for reason in email_check.check_email(SPOOFED)["reasons"]:
        assert not re.search(r"\b(SPF|DKIM|DMARC)\b", reason["text_en"])


# --- Sender security checks ---------------------------------------------------------
def test_only_the_top_authentication_results_header_is_trusted():
    # A scammer can add a fake "everything passed" header lower down; the top one is
    # added by the user's own mail provider.
    raw = headers(
        "Authentication-Results: mx.inbox.example; spf=fail; dkim=fail; dmarc=fail",
        "Authentication-Results: fake.example; spf=pass; dkim=pass; dmarc=pass",
        "From: Shop <news@shop.example>",
    )
    assert email_check.check_email(raw)["auth"] == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}


def test_one_passing_dkim_signature_is_enough_and_comments_are_ignored():
    raw = headers(
        "Authentication-Results: mx.inbox.example; dkim=fail header.d=relay.example;"
        " dkim=pass header.d=shop.example; spf=softfail (says spf=pass here) smtp.mailfrom=x",
        "From: Shop <news@shop.example>",
    )
    auth = email_check.check_email(raw)["auth"]
    assert auth["dkim"] == "pass"
    assert auth["spf"] == "softfail"


def test_received_spf_is_used_when_authentication_results_has_no_spf():
    raw = headers("Received-SPF: fail (bad server) client-ip=203.0.113.9", "From: a@shop.example")
    result = email_check.check_email(raw)
    assert result["auth"]["spf"] == "fail"
    assert "email_spf_fail" in codes(result)


def test_missing_check_results_are_explained_but_add_no_points():
    result = email_check.check_email(headers("From: Friend <friend@mail.example>"))
    assert "email_auth_missing" in codes(result)
    assert "email_no_hops" in codes(result)
    assert result["score"] == 0


# --- From / Reply-To / Return-Path and the sender name -------------------------------
def test_same_site_reply_to_and_return_path_are_fine():
    raw = headers(
        "Return-Path: <bounce@mail.shop.example>",
        "From: Shop <news@shop.example>",
        "Reply-To: help@support.shop.example",
    )
    found = codes(email_check.check_email(raw))
    assert "email_reply_to_mismatch" not in found
    assert "email_return_path_mismatch" not in found


def test_brand_name_on_an_official_domain_is_not_flagged():
    raw = headers(
        "Authentication-Results: mx.inbox.example; spf=pass; dkim=pass; dmarc=pass",
        'From: "SBI Alerts" <alerts@sbi.co.in>',
    )
    result = email_check.check_email(raw)
    assert "email_brand_name" not in codes(result)
    assert result["verdict"] == "safe"


def test_brand_name_on_a_free_mail_address_is_suspicious():
    result = email_check.check_email(headers('From: "HDFC Bank Care" <hdfc.care@freemail.example>'))
    assert "email_brand_name" in codes(result)
    assert result["verdict"] == "suspicious"


def test_brand_counted_once_when_it_is_also_in_the_address():
    result = email_check.check_email(headers('From: "SBI" <alerts@sbi-alerts.example>'))
    assert "email_sender_domain" in codes(result)  # brand_unofficial via Layer 1
    assert "email_brand_name" not in codes(result)


# --- Links and parsing ------------------------------------------------------------------
def test_html_links_come_from_href_only_one_per_site():
    raw = (
        "From: Shop <news@shop.example>\n"
        "Content-Type: text/html\n\n"
        '<a href="https://shop.example/a">https://bank.example</a>'
        '<a href="https://shop.example/b">b</a>'
        '<a href="mailto:x@shop.example">mail</a>'
        '<a href="http://win-prize.test/claim">c</a>'
    )
    links = email_check.find_links(email_check.parse(raw))
    assert links == ["https://shop.example/a", "http://win-prize.test/claim"]


def test_attachments_are_not_searched_for_links():
    raw = (
        "From: a@shop.example\n"
        'Content-Type: multipart/mixed; boundary="B"\n\n'
        "--B\nContent-Type: text/plain\n\nHello\n"
        '--B\nContent-Type: text/plain\nContent-Disposition: attachment; filename="a.txt"\n\n'
        "http://in-attachment.test/x\n--B--\n"
    )
    assert email_check.find_links(email_check.parse(raw)) == []


def test_pasted_headers_with_leading_blank_lines_work():
    result = email_check.check_email("\n\n   " + headers("From: Friend <friend@mail.example>"))
    assert result["from_domain"] == "mail.example"


@pytest.mark.parametrize("raw", ["Hello, how are you?", "Subject: hi\n\nno sender"])
def test_text_without_a_sender_is_not_an_email(raw):
    with pytest.raises(email_check.NotAnEmail):
        email_check.check_email(raw)


def test_history_keeps_only_the_sender_domain():
    email_check.check_email(SPOOFED)
    email_check.check_email(CLEAN)  # safe: not recorded
    items = db.list_history()
    assert len(items) == 1
    assert items[0]["kind"] == "email"
    assert items[0]["target"] == "from secure-netbanking.example"
    stored = str(items[0])
    assert "Subject" not in stored and "blocked today" not in stored


def test_eml_file_size_limit(tmp_path):
    big = tmp_path / "big.eml"
    big.write_bytes(b"From: a@b.example\n\n" + b"x" * email_check.MAX_EMAIL_BYTES)
    with pytest.raises(ValueError):
        email_check.read_eml_file(big)
    small = tmp_path / "small.eml"
    small.write_bytes(CLEAN.encode())
    assert email_check.read_eml_file(small).startswith("Delivered-To")


def test_email_template_explanation():
    assert explain.template("safe", [], kind="email")["en"] == "This email looks safe."


def test_unlisted_endings_still_give_a_site_name():
    # .example / .test are not in the Public Suffix List; the last part is used instead.
    parsed = parse_url("alerts.mail.demo-bank.example")
    assert parsed.registered_domain == "demo-bank.example"
    assert parsed.subdomain == "alerts.mail"
    assert parsed.suffix_known is False
    assert parse_url("sbi.co.in").suffix_known is True


# --- POST /check-email -------------------------------------------------------------------
def test_api_checks_an_email(client, token):
    response = client.post(
        "/check-email", json={"raw": SPOOFED}, headers={config.TOKEN_HEADER: token}
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "dangerous"


def test_api_needs_the_token(client):
    assert client.post("/check-email", json={"raw": CLEAN}).status_code == 401


def test_api_rejects_websites(client, token):
    headers_ = {config.TOKEN_HEADER: token, "Origin": "https://evil.example"}
    assert client.post("/check-email", json={"raw": CLEAN}, headers=headers_).status_code == 403


def test_api_says_400_for_text_that_is_not_an_email(client, token):
    response = client.post(
        "/check-email", json={"raw": "just some text"}, headers={config.TOKEN_HEADER: token}
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "not_an_email"


def test_api_rejects_emails_over_1_mb(client, token):
    body = {"raw": "From: a@b.example\n\n" + "x" * email_check.MAX_EMAIL_CHARS}
    response = client.post("/check-email", json=body, headers={config.TOKEN_HEADER: token})
    assert response.status_code == 422
