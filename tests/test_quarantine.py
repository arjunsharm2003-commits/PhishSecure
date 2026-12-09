"""Quarantine: move + rename + read-only + SQLite row; restore (and trust); delete."""

import os
import stat

import pytest

from engine import config, db
from engine.download_guard import quarantine

SHA = "b" * 64


def make_file(folder, name="bad.exe", data=b"MZ bad"):
    path = folder / name
    path.write_bytes(data)
    return path


def test_quarantine_moves_renames_and_locks(tmp_path):
    original = make_file(tmp_path)
    item_id = quarantine.quarantine_file(original, SHA, 90, [{"code": "x"}])

    stored = config.quarantine_dir() / f"{SHA}.quarantined"
    assert not original.exists()
    assert stored.read_bytes() == b"MZ bad"
    assert not os.stat(stored).st_mode & stat.S_IWRITE  # read-only
    [item] = db.list_quarantine()
    assert item["id"] == item_id
    assert item["original_path"] == str(original)
    assert item["sha256"] == SHA


def test_same_file_twice_keeps_both_copies(tmp_path):
    quarantine.quarantine_file(make_file(tmp_path), SHA, 90, [])
    quarantine.quarantine_file(make_file(tmp_path), SHA, 90, [])
    assert len(db.list_quarantine()) == 2
    assert len(list(config.quarantine_dir().iterdir())) == 2


def test_restore_puts_it_back_and_trusts_it(tmp_path):
    original = make_file(tmp_path)
    item_id = quarantine.quarantine_file(original, SHA, 90, [])
    destination = quarantine.restore(item_id)
    assert destination == original
    assert original.read_bytes() == b"MZ bad"
    assert db.is_trusted_file(SHA)
    assert db.list_quarantine() == []
    with pytest.raises(ValueError):
        quarantine.restore(item_id)  # can't restore twice


def test_restore_does_not_overwrite_a_new_file(tmp_path):
    original = make_file(tmp_path)
    item_id = quarantine.quarantine_file(original, SHA, 90, [])
    make_file(tmp_path, data=b"a new file with the same name")
    destination = quarantine.restore(item_id)
    assert destination.name == "bad (restored).exe"
    assert original.read_bytes() == b"a new file with the same name"


def test_delete(tmp_path):
    item_id = quarantine.quarantine_file(make_file(tmp_path), SHA, 90, [])
    quarantine.delete(item_id)
    assert list(config.quarantine_dir().iterdir()) == []
    assert db.list_quarantine() == []
    assert not db.is_trusted_file(SHA)
