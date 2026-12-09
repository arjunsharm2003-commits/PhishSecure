"""The whole download-guard policy: decide, quarantine, trust, Mark-of-the-Web, threads."""

import queue
import threading

from engine import db, scoring
from engine.download_guard import guard, virustotal
from engine.download_guard.watcher import FolderWatcher

MZ_PROGRAM = b"MZ\x90\x00" + b"\x00" * 200


def codes(result):
    return [r["code"] for r in result["reasons"]]


def test_program_named_like_a_pdf_is_quarantined(tmp_path):
    """Test (a): notepad.exe copied as invoice.pdf.exe."""
    path = tmp_path / "invoice.pdf.exe"
    path.write_bytes(MZ_PROGRAM)
    result = guard.check_file(path)
    assert result["verdict"] == "dangerous"
    assert result["score"] == 90  # double_extension 50 + type_mismatch 40
    assert set(codes(result)) == {"double_extension", "type_mismatch"}
    assert result["quarantined"]
    assert not path.exists()
    assert db.list_quarantine()[0]["original_path"] == str(path)
    assert db.list_history()[0]["kind"] == "file"


def test_virustotal_detection_is_quarantined(tmp_path, monkeypatch):
    """Test (b): EICAR. A harmless stand-in file is used, with VirusTotal's answer stubbed,
    because Windows Defender would delete a real EICAR file written by the tests."""
    monkeypatch.setenv("VT_API_KEY", "test-key")
    asked = []

    def fake_lookup(sha256):
        asked.append(sha256)
        return {"status": "found", "malicious": 62, "engines": 70}

    monkeypatch.setattr(virustotal, "lookup", fake_lookup)
    path = tmp_path / "eicar.com"
    path.write_bytes(b"stand-in for the EICAR test file")
    result = guard.check_file(path)
    assert asked == [result["sha256"]]
    assert "vt_malicious" in codes(result)
    assert result["verdict"] == "dangerous"
    assert result["quarantined"]


def test_text_file_is_safe_and_not_sent_to_virustotal(tmp_path, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr(virustotal, "lookup", lambda sha: (_ for _ in ()).throw(AssertionError))
    path = tmp_path / "notes.txt"
    path.write_text("shopping list")
    result = guard.check_file(path)
    assert result["verdict"] == "safe"
    assert not result["quarantined"]
    assert path.exists()


def test_ignored_files(tmp_path):
    unfinished = tmp_path / "setup.exe.crdownload"
    unfinished.write_bytes(MZ_PROGRAM)
    empty = tmp_path / "empty.exe"
    empty.write_bytes(b"")
    assert guard.check_file(unfinished) is None
    assert guard.check_file(empty) is None
    assert guard.check_file(tmp_path / "gone.exe") is None


def test_restored_file_is_trusted_next_time(tmp_path):
    from engine.download_guard import quarantine

    path = tmp_path / "invoice.pdf.exe"
    path.write_bytes(MZ_PROGRAM)
    guard.check_file(path)
    quarantine.restore(db.list_quarantine()[0]["id"])
    again = guard.check_file(path)
    assert codes(again) == ["trusted_by_user"]
    assert again["verdict"] == "safe"
    assert path.exists()


def test_download_source_from_mark_of_the_web(tmp_path):
    path = tmp_path / "statement.txt"
    path.write_text("hello")
    with open(f"{path}:Zone.Identifier", "w") as stream:
        stream.write("[ZoneTransfer]\nZoneId=3\nHostUrl=http://203.0.113.7/verify-account\n")
    result = guard.check_file(path)
    [source] = [r for r in result["reasons"] if r["code"] == "file_source_url"]
    assert source["points"] > 0
    assert "203.0.113.7" in source["text_en"]


def test_large_program_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(scoring, "HASH_LIMIT_BYTES", 10)  # pretend 10 bytes is "over 5 GB"
    path = tmp_path / "game.exe"
    path.write_bytes(MZ_PROGRAM)
    result = guard.check_file(path)
    assert "large_program" in codes(result)
    assert result["sha256"]  # programs are still hashed


def test_large_media_skips_the_hash(tmp_path, monkeypatch):
    monkeypatch.setattr(scoring, "HASH_LIMIT_BYTES", 10)
    path = tmp_path / "movie.mp4"
    path.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 100)
    result = guard.check_file(path)
    assert result["sha256"] == ""
    assert result["verdict"] == "safe"


def test_threads_check_a_file_and_stop_cleanly(tmp_path, monkeypatch):
    """Watcher -> hasher thread -> VirusTotal worker -> on_result, then shutdown."""
    monkeypatch.setattr(scoring, "FILE_SETTLE_SECONDS", 0.2)
    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr(
        virustotal, "lookup", lambda sha: {"status": "found", "malicious": 0, "engines": 70}
    )
    results: queue.Queue = queue.Queue()
    stop = threading.Event()
    download_guard = guard.DownloadGuard(stop, results.put)
    watcher = FolderWatcher(download_guard.submit, stop)
    download_guard.start()
    watcher.start([tmp_path])
    try:
        (tmp_path / "setup.exe.crdownload").write_bytes(MZ_PROGRAM)  # ignored until renamed
        (tmp_path / "setup.exe.crdownload").rename(tmp_path / "setup.exe")
        result = results.get(timeout=15)
        assert result["name"] == "setup.exe"
        assert result["verdict"] == "safe"
    finally:
        stop.set()
        watcher.stop()
        download_guard.stop()
    assert not any(t.is_alive() for t in download_guard._threads)
