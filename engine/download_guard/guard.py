"""Layer 6 download guard: the file policy from docs/tech-stack.md, step by step.

  1. ignore unfinished downloads, empty files and the quarantine folder
  2. (the watcher waits until the file is quiet and readable)
  3. always, any size: name tricks, real type, Mark-of-the-Web source, signature
  4. SHA-256 (rules for files over 5 GB below); a hash the user restored before is trusted
  5. VirusTotal hash lookup for risky types (cached; 4 a minute through VirusTotalWorker)
  6. score -> verdict; dangerous -> quarantine; record in History; tell the app (toast)

inspect() does steps 1-4, finish() does step 6. DownloadGuard runs them on two
background "hasher" threads and sends VirusTotal lookups to the queue worker.
"""

import ctypes
import hashlib
import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from engine import config, db, scanner, scoring
from engine.download_guard import filechecks, hasher, quarantine, virustotal
from engine.download_guard.filechecks import LAYER
from engine.scoring import Reason, make_reason, total_score, verdict_for
from engine.url_utils import parse_url

log = logging.getLogger(__name__)

HASHER_THREADS = 2
RECHECK_AFTER_SECONDS = 60  # the same unchanged file is not checked twice within a minute


@dataclass
class FileReport:
    """Everything found about one file before the final verdict."""

    path: Path
    size: int
    reasons: list[Reason] = field(default_factory=list)
    sha256: str = ""  # "" when the policy skips the full hash (huge media / huge zip)
    lookup_hashes: list[str] = field(default_factory=list)  # hashes to ask VirusTotal about
    trusted: bool = False


def should_ignore(path: Path) -> bool:
    """Step 1: unfinished downloads, our own quarantine folder, things that aren't files."""
    if filechecks.is_ignored_name(path.name):
        return True
    try:
        path.resolve().relative_to(config.quarantine_dir().resolve())
        return True  # inside the quarantine folder
    except ValueError:
        pass
    return not path.is_file()


def _source_reason(path: Path) -> Reason | None:
    """Mark-of-the-Web: score the page the file came from with Layers 1-4."""
    worst: tuple[int, str, str] | None = None  # (score, domain, verdict)
    for url in filechecks.source_urls(path):
        parsed = parse_url(url)
        reasons, _ = scanner.assess_url(parsed)
        score = total_score(reasons)
        if worst is None or score > worst[0]:
            worst = (score, parsed.registered_domain or parsed.host, verdict_for(score))
    if not worst or worst[0] == 0:
        return None
    score, domain, verdict = worst
    words = scoring.LINK_VERDICT_WORDS[verdict]
    return make_reason(
        "file_source_url",
        LAYER,
        points=score,
        domain=domain,
        link_verdict=words[0],
        link_verdict_hi=words[1],
        score=score,
    )


def inspect(path: Path, stop_event: threading.Event | None = None) -> FileReport | None:
    """Steps 1, 3 and 4. Returns None if the file is ignored or gone.

    Raises hasher.Stopped if the app quits while hashing.
    """
    if should_ignore(path):
        return None
    try:
        size = path.stat().st_size
        if size == 0:
            return None  # 0-byte files are ignored (often a placeholder before the download)
        head = filechecks.read_magic(path)
    except OSError:
        return None  # deleted (e.g. by Windows Defender) or unreadable: skip quietly

    report = FileReport(path=path, size=size)
    ext = filechecks.extension(path.name)
    is_program = filechecks.magic_says_program(head) or ext in filechecks.PROGRAM_EXTENSIONS

    # Step 3: always, any size
    report.reasons += filechecks.check_name(path.name)
    report.reasons += filechecks.check_type(path.name, head)
    source = _source_reason(path)
    if source:
        report.reasons.append(source)
    if filechecks.magic_says_program(head) or ext in filechecks.SIGNABLE_EXTENSIONS:
        report.reasons += filechecks.check_signature(path)

    # Step 4: hashing
    huge = size > scoring.HASH_LIMIT_BYTES
    try:
        if huge and ext in filechecks.MEDIA_EXTENSIONS and not is_program:
            pass  # plain media over 5 GB: the only case that skips the full hash
        elif huge and ext == "zip":
            inner = hasher.zip_program_hashes(path, stop_event)
            report.lookup_hashes = [sha for _, sha in inner]
        else:
            report.sha256 = hasher.sha256_file(path, stop_event)
            if huge and is_program:
                size_gb = round(size / 1024**3, 1)
                report.reasons.append(make_reason("large_program", LAYER, size_gb=size_gb))
    except OSError:
        return None  # vanished while hashing

    if report.sha256:
        report.trusted = db.is_trusted_file(report.sha256)
        report.lookup_hashes = [report.sha256]

    # Step 5 is needed only for risky types, and only with a VirusTotal key
    risky = ext in filechecks.VIRUSTOTAL_EXTENSIONS or filechecks.magic_says_program(head)
    if report.trusted or not risky or not config.get_settings().virustotal_enabled:
        report.lookup_hashes = []
    return report


def _storage_id(report: FileReport) -> str:
    """Name for the quarantine copy: the SHA-256, or (huge zip, no full hash) an ID from
    the path and size."""
    if report.sha256:
        return report.sha256
    return hashlib.sha256(f"{report.path}|{report.size}".encode()).hexdigest()


def finish(report: FileReport, vt_results: list[dict | None]) -> dict:
    """Step 6: add VirusTotal points, decide, quarantine if dangerous, record in History."""
    if report.trusted:
        reasons = [make_reason("trusted_by_user", LAYER)]
    else:
        reasons = list(report.reasons)
        vt_reasons = [virustotal.reasons_from(result) for result in vt_results]
        reasons += max(vt_reasons, key=total_score, default=[])  # the worst inner file counts

    score = total_score(reasons)
    verdict = verdict_for(score)
    if not reasons:
        reasons.append(make_reason("no_warning_signs", "summary"))
    reasons.sort(key=lambda r: r.points, reverse=True)
    reason_dicts = [r.to_dict() for r in reasons]

    quarantined, quarantine_error = False, ""
    if verdict == "dangerous":
        try:
            quarantine.quarantine_file(report.path, _storage_id(report), score, reason_dicts)
            quarantined = True
        except OSError as error:
            quarantine_error = type(error).__name__
            log.warning("Could not quarantine a dangerous file (%s)", quarantine_error)

    en, hi = scoring.FILE_VERDICT_TEXTS[verdict]
    if verdict == "dangerous" and not quarantined:
        en = "This file looks harmful, but it could not be moved. Delete it and don't open it."
        hi = "यह फ़ाइल हानिकारक लगती है, पर इसे हटाया नहीं जा सका। इसे डिलीट करें और न खोलें।"

    db.add_history("file", str(report.path), verdict, score, reason_dicts)
    return {
        "path": str(report.path),
        "name": report.path.name,
        "sha256": report.sha256,
        "score": score,
        "verdict": verdict,
        "reasons": reason_dicts,
        "quarantined": quarantined,
        "quarantine_error": quarantine_error,
        "explanation": {"en": en, "hi": hi},
    }


def check_file(path: Path) -> dict | None:
    """The whole policy in one call, on the calling thread (used by tests).
    VirusTotal is asked directly here, without the 4-a-minute queue."""
    report = inspect(path)
    if report is None:
        return None
    results = [db.get_file_result(sha) or virustotal.lookup(sha) for sha in report.lookup_hashes]
    return finish(report, results)


def _lower_thread_priority() -> None:
    """Below-normal priority for this thread, so hashing never makes the PC feel slow.
    (Never postponed, just polite.) Windows only; elsewhere this does nothing."""
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetThreadPriority(kernel32.GetCurrentThread(), -1)  # THREAD_PRIORITY_BELOW_NORMAL
    except (AttributeError, OSError):
        pass


class DownloadGuard:
    """Two hasher threads that take paths from a queue, plus the VirusTotal worker.

    `on_result(result)` is called on a background thread for every finished file; the app
    turns it into a toast and a UI refresh (through root.after).
    """

    def __init__(self, stop_event: threading.Event, on_result: Callable[[dict], None]):
        self._stop = stop_event
        self._on_result = on_result
        self._queue: queue.Queue = queue.Queue()
        self._recent: dict[tuple, float] = {}  # (path, size, mtime) -> when it was checked
        self._recent_lock = threading.Lock()
        self.vt = virustotal.VirusTotalWorker(stop_event)
        self._threads = [
            threading.Thread(target=self._hasher, name=f"hasher-{n}", daemon=True)
            for n in range(1, HASHER_THREADS + 1)
        ]

    def start(self) -> None:
        self.vt.start()
        for thread in self._threads:
            thread.start()

    def submit(self, path: Path) -> None:
        """Called by the watcher when a file is quiet and readable."""
        self._queue.put(path)

    def stop(self) -> None:
        for _ in self._threads:
            self._queue.put(None)  # one wake-up sentinel per thread
        for thread in self._threads:
            thread.join(timeout=5)
        self.vt.stop()

    def _seen_recently(self, path: Path) -> bool:
        try:
            info = path.stat()
        except OSError:
            return True  # gone: nothing to check
        key = (str(path), info.st_size, info.st_mtime_ns)
        now = time.monotonic()
        with self._recent_lock:
            fresh = {k: t for k, t in self._recent.items() if now - t < RECHECK_AFTER_SECONDS}
            self._recent = fresh
            if key in self._recent:
                return True
            self._recent[key] = now
        return False

    def _hasher(self) -> None:
        _lower_thread_priority()
        # iter(get, None): block until a path arrives; stop at the None sentinel. No polling.
        for path in iter(self._queue.get, None):
            if self._stop.is_set():
                return
            try:
                self._check(path)
            except hasher.Stopped:
                return
            except Exception:  # one bad file must never stop the guard
                log.exception("File check failed")

    def _check(self, path: Path) -> None:
        if self._seen_recently(path):
            return
        report = inspect(path, self._stop)
        if report is None:
            return
        results: list[dict | None] = []
        missing: list[str] = []
        for sha in report.lookup_hashes:
            cached = db.get_file_result(sha)
            if cached is None:
                missing.append(sha)
            else:
                results.append(cached)
        if not missing:
            self._finish(report, results)
            return

        # Finish when the last VirusTotal answer arrives (on the vt-worker thread).
        lock = threading.Lock()
        waiting = [len(missing)]

        def done(result: dict | None) -> None:
            with lock:
                results.append(result)
                waiting[0] -= 1
                last = waiting[0] == 0
            if last:
                self._finish(report, results)

        for sha in missing:
            self.vt.submit(sha, done)

    def _finish(self, report: FileReport, results: list[dict | None]) -> None:
        if self._stop.is_set():
            return
        self._on_result(finish(report, results))
