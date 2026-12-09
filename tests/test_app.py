"""Desktop app pieces that run without a screen: the port-8000 check and History."""

import socket

from engine import db, message_check, scanner
from engine.app import api_port_free


def test_port_in_use_is_detected():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))  # any free port
        listener.listen()
        port = listener.getsockname()[1]
        assert api_port_free("127.0.0.1", port) is False
    assert api_port_free("127.0.0.1", port) is True  # free again once closed


def test_dangerous_url_goes_to_history_but_safe_does_not():
    scanner.scan_url("https://sbi.bank.in")
    assert db.list_history() == []
    scanner.scan_url("http://sbi-kyc-update.xyz/verify")
    [item] = db.list_history()
    assert item["kind"] == "url"
    assert item["verdict"] != "safe"


def test_message_history_never_stores_the_text():
    text = "URGENT: your SBI account will be blocked. Share OTP now"
    result = message_check.check_message(text)
    assert result["verdict"] != "safe"
    [item] = db.list_history()
    assert item["kind"] == "message"
    assert "OTP" not in item["target"] and "SBI" not in item["target"]
