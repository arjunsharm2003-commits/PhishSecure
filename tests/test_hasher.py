"""SHA-256 in 1 MB pieces, stop on shutdown, and zip inner-program hashing with limits."""

import hashlib
import io
import threading
import zipfile

import pytest

from engine.download_guard import hasher


def test_sha256_matches_hashlib(tmp_path):
    data = b"PhishSecure" * 300_000  # about 3.3 MB, so several 1 MB pieces
    path = tmp_path / "big.bin"
    path.write_bytes(data)
    assert hasher.sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_hashing_stops_when_the_app_quits(tmp_path):
    path = tmp_path / "big.bin"
    path.write_bytes(b"x" * 3_000_000)
    stop = threading.Event()
    stop.set()
    with pytest.raises(hasher.Stopped):
        hasher.sha256_file(path, stop)


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_zip_programs_hashed_including_nested_and_traversal_skipped(tmp_path):
    inner = _zip_bytes({"b.exe": b"inner program"})
    path = tmp_path / "big.zip"
    path.write_bytes(
        _zip_bytes(
            {
                "a.exe": b"program a",
                "readme.txt": b"not a program",
                "../evil.exe": b"path traversal",
                "nested.zip": inner,
            }
        )
    )
    found = dict(hasher.zip_program_hashes(path))
    assert found == {
        "a.exe": hashlib.sha256(b"program a").hexdigest(),
        "nested.zip/b.exe": hashlib.sha256(b"inner program").hexdigest(),
    }


def test_zip_entry_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(hasher, "ZIP_MAX_ENTRIES", 3)
    path = tmp_path / "many.zip"
    path.write_bytes(_zip_bytes({f"{n}.exe": b"x" for n in range(10)}))
    assert len(hasher.zip_program_hashes(path)) == 3


def test_broken_zip_gives_no_hashes(tmp_path):
    path = tmp_path / "broken.zip"
    path.write_bytes(b"PK\x03\x04 not really a zip")
    assert hasher.zip_program_hashes(path) == []
