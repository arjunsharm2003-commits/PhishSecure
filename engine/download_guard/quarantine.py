"""Quarantine: move a dangerous file somewhere it can't be run by accident.

Rules (docs/security.md):
  - move to %LOCALAPPDATA%\\PhishSecure\\quarantine\\
  - rename to <sha256>.quarantined (no .exe/.pdf extension, so a double-click can't run it)
  - make it read-only
  - record the original path, hash and reasons in SQLite
  - restore or delete only after an explicit click in the app window

A restored file's hash is marked "trusted", so the download guard doesn't catch it again.
"""

import os
import shutil
import stat
import time
from pathlib import Path

from engine import config, db


def _make_writable(path: Path) -> None:
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def quarantine_file(path: Path, sha256: str, score: int, reasons: list[dict]) -> int:
    """Move `path` into quarantine. Returns the quarantine row id.

    Raises OSError if the file can't be moved (e.g. it is open in another program).
    """
    folder = config.quarantine_dir()
    stored = folder / f"{sha256}.quarantined"
    if stored.exists():  # the same file was caught before and is still there
        stored = folder / f"{sha256}-{int(time.time() * 1000)}.quarantined"
    shutil.move(str(path), str(stored))
    os.chmod(stored, stat.S_IREAD)  # read-only
    return db.add_quarantine(sha256, str(path), stored.name, score, reasons)


def _free_destination(original: Path) -> Path:
    """The original path, or "name (restored).ext" if something new is there now."""
    if not original.exists():
        return original
    for number in range(1, 100):
        label = " (restored)" if number == 1 else f" (restored {number})"
        candidate = original.with_name(f"{original.stem}{label}{original.suffix}")
        if not candidate.exists():
            return candidate
    raise OSError("No free file name to restore to")


def restore(item_id: int) -> Path:
    """Put a quarantined file back where it was, and trust its hash from now on."""
    item = db.get_quarantine(item_id)
    if not item or item["status"] != "quarantined":
        raise ValueError("This file is not in quarantine")
    stored = config.quarantine_dir() / item["stored_name"]
    destination = _free_destination(Path(item["original_path"]))
    destination.parent.mkdir(parents=True, exist_ok=True)
    db.trust_file(item["sha256"])  # before the move, so the watcher sees it as trusted
    _make_writable(stored)
    shutil.move(str(stored), str(destination))
    db.set_quarantine_status(item_id, "restored")
    return destination


def delete(item_id: int) -> None:
    """Delete a quarantined file for good."""
    item = db.get_quarantine(item_id)
    if not item or item["status"] != "quarantined":
        raise ValueError("This file is not in quarantine")
    stored = config.quarantine_dir() / item["stored_name"]
    if stored.exists():
        _make_writable(stored)
        stored.unlink()
    db.set_quarantine_status(item_id, "deleted")
