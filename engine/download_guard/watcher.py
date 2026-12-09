"""Watch the Downloads folder (and the extra demo folder) for finished files.

Event-driven: Windows tells watchdog when something changes, nothing is polled.

"Wait until the file is finished": every event for a file (re)starts a 2-second timer for
that file. While a browser or copy is still writing, events keep coming and the timer keeps
restarting. When the file has been quiet for 2 s, we check its size is unchanged and that
it can be opened for reading, then hand it to the download guard.
"""

import logging
import threading
from collections.abc import Callable
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from engine import scoring
from engine.download_guard import filechecks

log = logging.getLogger(__name__)

MAX_LOCKED_RETRIES = 5  # a file still locked after this many quiet periods is skipped


class _SettleHandler(FileSystemEventHandler):
    """Turns watchdog events into "this file is finished" calls."""

    def __init__(self, on_ready: Callable[[Path], None], stop_event: threading.Event):
        self._on_ready = on_ready
        self._stop = stop_event
        self._timers: dict[str, threading.Timer] = {}
        self._lock = threading.Lock()

    # Watchdog calls these on its observer thread.
    def on_created(self, event: FileSystemEvent) -> None:
        self._schedule(event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._schedule(event)

    def on_moved(self, event: FileSystemEvent) -> None:
        # Browsers finish a download by renaming "x.crdownload" -> "x.pdf": check the new name.
        self._schedule(event, use_destination=True)

    def _schedule(
        self, event: FileSystemEvent, use_destination: bool = False, tries: int = 0
    ) -> None:
        if event.is_directory or self._stop.is_set():
            return
        path = str(event.dest_path if use_destination else event.src_path)
        if filechecks.is_ignored_name(Path(path).name):
            return  # unfinished download: wait for the rename event
        self._start_timer(path, tries)

    def _start_timer(self, path: str, tries: int) -> None:
        size = _size(path)
        timer = threading.Timer(scoring.FILE_SETTLE_SECONDS, self._settled, (path, size, tries))
        timer.daemon = True
        with self._lock:
            old = self._timers.get(path)
            if old:
                old.cancel()  # a new event: the file is not quiet yet
            self._timers[path] = timer
        timer.start()

    def _settled(self, path: str, size_before: int | None, tries: int) -> None:
        with self._lock:
            self._timers.pop(path, None)
        if self._stop.is_set():
            return
        size_now = _size(path)
        if size_now is None:
            return  # deleted or moved away meanwhile
        if size_now != size_before or not _can_open(path):
            if tries < MAX_LOCKED_RETRIES:
                self._start_timer(path, tries + 1)  # still being written / still locked
            else:
                log.info("A file stayed locked; skipped")
            return
        self._on_ready(Path(path))

    def cancel_all(self) -> None:
        with self._lock:
            for timer in self._timers.values():
                timer.cancel()
            self._timers.clear()


def _size(path: str) -> int | None:
    try:
        return Path(path).stat().st_size
    except OSError:
        return None


def _can_open(path: str) -> bool:
    try:
        with open(path, "rb"):
            return True
    except OSError:
        return False


class FolderWatcher:
    """Owns the watchdog Observer thread. Folders can be changed while it runs."""

    def __init__(self, on_ready: Callable[[Path], None], stop_event: threading.Event):
        self._handler = _SettleHandler(on_ready, stop_event)
        self._observer = Observer()
        self._observer.daemon = True
        self.folders: list[Path] = []

    def start(self, folders: list[Path]) -> None:
        self.set_folders(folders)
        self._observer.start()

    def set_folders(self, folders: list[Path]) -> None:
        """Watch exactly these folders (not their subfolders)."""
        self._observer.unschedule_all()
        unique: dict[str, Path] = {}
        for folder in folders:
            unique.setdefault(str(folder.resolve()).lower(), folder)
        self.folders = []
        for folder in unique.values():
            try:
                self._observer.schedule(self._handler, str(folder), recursive=False)
                self.folders.append(folder)
            except OSError as error:
                log.warning("Can't watch a folder (%s)", type(error).__name__)

    def stop(self) -> None:
        self._observer.stop()
        self._observer.join(timeout=5)
        self._handler.cancel_all()
