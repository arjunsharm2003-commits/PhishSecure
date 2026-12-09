"""VirusTotal hash lookups (public API v3). Only the SHA-256 fingerprint leaves the PC.

There is NO upload code here on purpose: uploading a file needs an explicit user click
(docs/security.md), which is not part of Phase 4.

The free API allows 4 requests a minute, so lookups go through one queue worker that
waits between requests. Answers are cached in SQLite (24 h if found, 1 h if not found).
"""

import collections
import logging
import queue
import threading
import time
from collections.abc import Callable

import httpx

from engine import config, db, scoring
from engine.download_guard.filechecks import LAYER
from engine.scoring import Reason, make_reason

log = logging.getLogger(__name__)

FILE_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
TIMEOUT_SECONDS = 10


def lookup(sha256: str) -> dict | None:
    """Ask VirusTotal about one hash.

    Returns {"status": "found", "malicious": n, "engines": m}, {"status": "not_found"},
    or None when the answer is unknown (no key, network error, quota reached).
    """
    key = config.get_settings().vt_api_key
    if not key:
        return None
    try:
        response = httpx.get(
            FILE_URL.format(sha256=sha256),
            headers={"x-apikey": key},  # the key is sent to VirusTotal only, never logged
            timeout=TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as error:
        log.info("VirusTotal lookup failed (%s)", type(error).__name__)
        return None
    if response.status_code == 404:
        result = {"status": "not_found"}
    elif response.status_code == 200:
        try:
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            result = {
                "status": "found",
                "malicious": int(stats.get("malicious", 0)),
                "engines": sum(int(v) for v in stats.values()),
            }
        except (ValueError, KeyError, TypeError):
            return None
    else:  # 401 wrong key, 429 quota, 5xx: unknown, try again next time
        log.info("VirusTotal answered HTTP %s", response.status_code)
        return None
    db.save_file_result(sha256, result)
    return result


def reasons_from(result: dict | None) -> list[Reason]:
    """Turn a VirusTotal answer into points. Unknown / not found -> no points."""
    if not result or result.get("status") != "found":
        return []
    malicious = result.get("malicious", 0)
    if malicious >= scoring.VT_MALICIOUS_AT:
        return [make_reason("vt_malicious", LAYER, count=malicious)]
    if malicious > 0:
        return [make_reason("vt_few_detections", LAYER, count=malicious)]
    return []


class VirusTotalWorker:
    """One background thread that does lookups at most 4 times a minute.

    It blocks on the queue (no polling) and waits with stop_event.wait(), so Quit
    interrupts the wait immediately.
    """

    def __init__(self, stop_event: threading.Event):
        self._stop = stop_event
        self._queue: queue.Queue = queue.Queue()
        self._sent: collections.deque[float] = collections.deque()  # times of recent requests
        self._thread = threading.Thread(target=self._run, name="vt-worker", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def submit(self, sha256: str, on_done: Callable[[dict | None], None]) -> None:
        """Look up a hash later; on_done(result) runs on the worker thread."""
        self._queue.put((sha256, on_done))

    def stop(self) -> None:
        self._queue.put(None)  # wakes the worker so it can see stop_event
        self._thread.join(timeout=5)

    def _wait_for_rate_limit(self) -> None:
        if len(self._sent) >= scoring.VT_REQUESTS_PER_MINUTE:
            wait = 60 - (time.monotonic() - self._sent[0])
            if wait > 0:
                self._stop.wait(wait)  # returns early when the app quits
            self._sent.popleft()

    def _run(self) -> None:
        # iter(get, None): block until a job arrives; stop at the None sentinel. No polling.
        for sha256, on_done in iter(self._queue.get, None):
            if self._stop.is_set():
                return
            result = db.get_file_result(sha256)  # the same file may be queued twice
            if result is None:
                self._wait_for_rate_limit()
                if self._stop.is_set():
                    return
                self._sent.append(time.monotonic())
                result = lookup(sha256)
            try:
                on_done(result)
            except Exception:  # one bad file must not stop the worker
                log.exception("Finishing a file check failed")
