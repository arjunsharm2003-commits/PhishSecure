"""SHA-256 fingerprints of files, read in 1 MB pieces.

Reading in pieces keeps memory use the same (about 1 MB) for a 1 KB file or a 50 GB one.
Files are only read, never run or extracted to disk.
"""

import hashlib
import threading
import zipfile
from pathlib import Path, PurePosixPath

from engine import scoring
from engine.download_guard.filechecks import PROGRAM_EXTENSIONS

# Zip-bomb and path-traversal limits (docs/security.md)
ZIP_MAX_ENTRIES = 1000
ZIP_MAX_TOTAL_BYTES = 2 * 1024**3  # 2 GB uncompressed in total
ZIP_MAX_DEPTH = 3  # zip inside zip inside zip
ZIP_MAX_PROGRAMS = 10  # inner programs hashed (each may cost a VirusTotal lookup)


class Stopped(Exception):
    """The app is shutting down: stop hashing at the next 1 MB piece."""


def _hash_stream(stream, stop_event: threading.Event | None, budget: list[int] | None = None):
    digest = hashlib.sha256()
    while chunk := stream.read(scoring.HASH_CHUNK_BYTES):
        if stop_event is not None and stop_event.is_set():
            raise Stopped
        if budget is not None:  # zip limit: total bytes read from inside archives
            budget[0] -= len(chunk)
            if budget[0] < 0:
                raise ValueError("zip content over the size limit")
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path, stop_event: threading.Event | None = None) -> str:
    """SHA-256 of a whole file as 64 hex characters. Raises Stopped on shutdown."""
    with open(path, "rb") as handle:
        return _hash_stream(handle, stop_event)


def _safe_entry_name(name: str) -> bool:
    """No absolute paths, drive letters or ".." parts (path-traversal names are skipped)."""
    pure = PurePosixPath(name.replace("\\", "/"))
    return not pure.is_absolute() and ".." not in pure.parts and ":" not in name


def zip_program_hashes(
    path: Path, stop_event: threading.Event | None = None
) -> list[tuple[str, str]]:
    """Hash the programs inside a zip (used for zips over 5 GB). Streams entries in memory;
    nothing is written to disk. Returns [(inner name, sha256)].

    Limits: 1,000 entries, 2 GB uncompressed, 3 levels deep, 10 programs. Encrypted and
    path-traversal entries are skipped. Any limit hit or broken zip just stops the walk.
    """
    results: list[tuple[str, str]] = []
    counters = {"entries": 0}
    budget = [ZIP_MAX_TOTAL_BYTES]

    def walk(archive: zipfile.ZipFile, prefix: str, depth: int) -> None:
        for info in archive.infolist():
            counters["entries"] += 1
            if counters["entries"] > ZIP_MAX_ENTRIES or len(results) >= ZIP_MAX_PROGRAMS:
                return
            if info.is_dir() or info.flag_bits & 0x1 or not _safe_entry_name(info.filename):
                continue  # folder, encrypted entry, or a "../../evil.exe" style name
            inner_ext = PurePosixPath(info.filename).suffix.lower().lstrip(".")
            if inner_ext == "zip" and depth < ZIP_MAX_DEPTH:
                with archive.open(info) as inner_stream, zipfile.ZipFile(inner_stream) as inner:
                    walk(inner, f"{prefix}{info.filename}/", depth + 1)
            elif inner_ext in PROGRAM_EXTENSIONS:
                with archive.open(info) as inner_stream:
                    sha = _hash_stream(inner_stream, stop_event, budget)
                results.append((prefix + info.filename, sha))

    try:
        with zipfile.ZipFile(path) as archive:
            walk(archive, "", 1)
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError, NotImplementedError):
        pass  # broken, over a limit, or unsupported compression: keep what we have
    return results
