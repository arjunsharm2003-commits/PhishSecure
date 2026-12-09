"""Layer 6 local file checks: names, magic bytes, Mark-of-the-Web, signature command."""

import subprocess

from engine.download_guard import filechecks

MZ_HEADER = b"MZ\x90\x00" + b"\x00" * 60  # how every Windows program starts
# Saved at import time, before conftest swaps in the "unknown" stub for each test.
REAL_SIGNATURE_STATUS = filechecks.signature_status


def codes(reasons):
    return [r.code for r in reasons]


def test_double_extension_found():
    assert filechecks.double_extension("invoice.pdf.exe") == ("pdf", "exe")
    assert filechecks.double_extension("Invoice.PDF.EXE") == ("pdf", "exe")
    assert filechecks.double_extension("photo.jpg      .scr") == ("jpg", "scr")


def test_normal_names_are_not_double_extensions():
    assert filechecks.double_extension("setup.exe") == ("", "")
    assert filechecks.double_extension("report.v2.pdf") == ("", "")
    assert filechecks.double_extension("backup.tar.gz") == ("", "")


def test_right_to_left_character_in_name():
    assert "rtlo_name" in codes(filechecks.check_name("invoice\u202efdp.exe"))


def test_program_disguised_as_pdf_is_a_type_mismatch():
    reasons = filechecks.check_type("invoice.pdf.exe", MZ_HEADER)
    assert codes(reasons) == ["type_mismatch"]
    assert ".pdf" in reasons[0].text_en


def test_single_extension_lie_is_a_type_mismatch():
    assert codes(filechecks.check_type("holiday.jpg", MZ_HEADER)) == ["type_mismatch"]


def test_honest_files_have_no_type_mismatch():
    assert filechecks.check_type("setup.exe", MZ_HEADER) == []
    assert filechecks.check_type("report.pdf", b"%PDF-1.7\n") == []


def test_real_type_from_magic_bytes():
    assert filechecks.real_type(MZ_HEADER) == "exe"
    assert filechecks.real_type(b"%PDF-1.7\n" + b"\x00" * 300) == "pdf"


def test_unfinished_downloads_are_ignored():
    for name in ["a.crdownload", "a.part", "a.partial", "a.tmp", "a.download", "desktop.ini"]:
        assert filechecks.is_ignored_name(name)
    assert not filechecks.is_ignored_name("a.pdf")


def test_zone_identifier_gives_download_addresses():
    text = (
        "[ZoneTransfer]\r\nZoneId=3\r\n"
        "ReferrerUrl=https://example.com/page\r\nHostUrl=https://cdn.example.com/file.exe\r\n"
    )
    assert filechecks.parse_zone_identifier(text) == [
        "https://cdn.example.com/file.exe",
        "https://example.com/page",
    ]
    assert filechecks.parse_zone_identifier("[ZoneTransfer]\nHostUrl=about:internet\n") == []


def test_mark_of_the_web_is_read_from_the_hidden_stream(tmp_path):
    path = tmp_path / "file.txt"
    path.write_text("hello")
    with open(f"{path}:Zone.Identifier", "w") as stream:  # NTFS alternate data stream
        stream.write("[ZoneTransfer]\nZoneId=3\nHostUrl=http://203.0.113.7/f.txt\n")
    assert filechecks.source_urls(path) == ["http://203.0.113.7/f.txt"]
    assert filechecks.source_urls(tmp_path / "missing.txt") == []


def test_signature_points(monkeypatch):
    monkeypatch.setattr(filechecks, "signature_status", lambda path: "NotSigned")
    assert codes(filechecks.check_signature("x.exe")) == ["unsigned_program"]
    monkeypatch.setattr(filechecks, "signature_status", lambda path: "HashMismatch")
    assert codes(filechecks.check_signature("x.exe")) == ["bad_signature"]
    for status in ["Valid", "unknown", "NotSupportedFileFormat"]:
        monkeypatch.setattr(filechecks, "signature_status", lambda path, s=status: s)
        assert filechecks.check_signature("x.exe") == []


def test_signature_command_never_contains_the_file_name(monkeypatch, tmp_path):
    """The path goes in an environment variable, never into the PowerShell code."""
    real = REAL_SIGNATURE_STATUS
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"], seen["kwargs"] = args, kwargs
        return subprocess.CompletedProcess(args, 0, stdout="NotSigned\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("VT_API_KEY", "secret-for-test")
    evil = tmp_path / "x'; Remove-Item C:\\ -Recurse; '.exe"
    assert real(evil) == "NotSigned"
    assert all(str(evil) not in arg for arg in seen["args"])
    assert seen["kwargs"]["env"]["PHISHSECURE_FILE"] == str(evil)
    assert "VT_API_KEY" not in seen["kwargs"]["env"]  # keys are not passed to PowerShell
    assert "shell" not in seen["kwargs"]


def test_signature_failure_is_unknown(monkeypatch):
    real = REAL_SIGNATURE_STATUS

    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired("powershell.exe", 15)

    monkeypatch.setattr(subprocess, "run", boom)
    assert real("x.exe") == "unknown"
