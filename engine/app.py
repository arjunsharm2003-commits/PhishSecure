"""The desktop app: wires the Tk window, tray icon, local API and download guard together.

Threads (docs/tech-stack.md, "Threading model"):
  main          Tk / CustomTkinter. ONLY this thread touches widgets.
  api           uvicorn serving engine.api:app on 127.0.0.1:8000
  pystray       tray icon + menu (run_detached)
  watchdog      folder events -> 2 s "quiet" timers -> download guard queue
  hasher-1/2    file checks + SHA-256, below-normal priority
  vt-worker     VirusTotal hash lookups, at most 4 a minute
  dns-switch    "Protect my whole PC": waits for the UAC prompt + elevated helper
Other threads hand work to the Tk thread with ui_call(fn, ...), which uses root.after(0, ...).

Shutdown (tray -> Quit, or Ctrl+C in the console): first the user's own DNS settings are
put back if "Protect my whole PC" is on (one UAC prompt), then stop_event is set, the
watcher, hashers, VirusTotal worker, API and tray are stopped in that order, and Tk exits last.
"""

import logging
import socket
import sys
import threading
import tkinter
from collections.abc import Callable
from tkinter import messagebox

import customtkinter as ctk
import uvicorn

from engine import config, dns_switch
from engine.download_guard.guard import DownloadGuard
from engine.download_guard.watcher import FolderWatcher
from engine.ui import notify
from engine.ui.tray import TrayIcon
from engine.ui.window import AppWindow

log = logging.getLogger(__name__)

PORT_IN_USE_EN = (
    f"PhishSecure can't start: port {config.API_PORT} is already in use.\n\n"
    "Close the other PhishSecure or uvicorn window (press Ctrl+C in it), "
    "then start PhishSecure again."
)
PORT_IN_USE_HI = (
    f"PhishSecure शुरू नहीं हो सका: पोर्ट {config.API_PORT} पहले से इस्तेमाल में है। "
    "दूसरी PhishSecure या uvicorn विंडो बंद करें (उसमें Ctrl+C दबाएँ), फिर दोबारा शुरू करें।"
)


def api_port_free(host: str = config.API_HOST, port: int = config.API_PORT) -> bool:
    """True if nothing else is listening on host:port.

    SO_EXCLUSIVEADDRUSE (Windows) makes the test bind fail even if the other program
    used SO_REUSEADDR. The socket is closed straight away; uvicorn binds it next.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            probe.bind((host, port))
        except OSError:
            return False
    return True


class PhishSecureApp:
    def __init__(self, start_hidden: bool = False):
        self.stop_event = threading.Event()
        self._closing = False
        self._start_hidden = start_hidden

        ctk.set_appearance_mode("dark")
        self.root = ctk.CTk()
        self.root.withdraw()  # hidden until everything is ready (or until opened from the tray)

        self.server: uvicorn.Server | None = None
        self.api_thread: threading.Thread | None = None
        self.guard = DownloadGuard(self.stop_event, self._on_file_result)
        self.watcher = FolderWatcher(self.guard.submit, self.stop_event)
        self.dns = dns_switch.DnsSwitch(
            on_change=lambda status: self.ui_call(self._dns_changed, status),
            notify=notify.notify,
        )
        self.tray = TrayIcon(
            on_open=lambda: self.ui_call(self.open_window),
            on_quit=lambda: self.ui_call(self.shutdown),
            on_toggle_protect=lambda: self.ui_call(self.toggle_protection),
            on_pause=lambda: self.dns.pause(),
            is_protected=lambda: self.dns.status.on,
            can_pause=lambda: self.dns.status.on and not self.dns.status.busy,
        )
        self.window: AppWindow | None = None

    # --- Thread-safe helpers ---------------------------------------------------
    def ui_call(self, fn: Callable, *args) -> None:
        """Run fn(*args) on the Tk thread. Safe to call from any thread.
        Does nothing once shutdown has started (the window may already be gone)."""
        if self._closing:
            return
        try:
            self.root.after(0, fn, *args)
        except (RuntimeError, tkinter.TclError):
            pass  # Tk is shutting down

    def run_in_background(self, work: Callable[[], object], on_done: Callable) -> None:
        """Run slow work (network) off the Tk thread; on_done(result or exception) runs on it."""

        def runner() -> None:
            try:
                result = work()
            except Exception as error:  # shown as "check failed" in the window
                log.exception("Background task failed")
                result = error
            self.ui_call(on_done, result)

        threading.Thread(target=runner, name="ui-task", daemon=True).start()

    # --- Start -----------------------------------------------------------------
    def run(self) -> int:
        """Start everything and run the Tk main loop. Returns the process exit code."""
        if not api_port_free():
            self._show_port_error()
            self.root.destroy()
            return 1

        self._start_api()
        self.guard.start()
        self.watcher.start(config.watch_folders())
        self.tray.start()

        self.window = AppWindow(self.root, self)
        self.window.show_watched(self.watcher.folders)
        self._update_status()
        self.dns.start()  # reads the current DNS state + watches for new connections
        if not self._start_hidden:
            self.open_window()

        try:
            self.root.mainloop()
        except KeyboardInterrupt:  # Ctrl+C in the console window
            self.shutdown()
        return 0

    def _start_api(self) -> None:
        uvicorn_config = uvicorn.Config(
            "engine.api:app", host=config.API_HOST, port=config.API_PORT, log_level="info"
        )
        self.server = uvicorn.Server(uvicorn_config)
        self.api_thread = threading.Thread(target=self._run_api, name="api", daemon=True)
        self.api_thread.start()

    def _run_api(self) -> None:
        """Runs on the api thread. uvicorn doesn't install signal handlers off the main thread."""
        try:
            self.server.run()
        except BaseException:  # uvicorn calls sys.exit(1) if it can't bind the port
            log.exception("The local API stopped")
        if not self.stop_event.is_set():
            # Backstop for the port check: another program grabbed port 8000 first.
            self.ui_call(self._api_failed)

    def _api_failed(self) -> None:
        if self.window:
            self.window.show_api_status(False)
        self._show_port_error()
        self.shutdown()

    def _show_port_error(self) -> None:
        messagebox.showerror("PhishSecure", f"{PORT_IN_USE_EN}\n\n{PORT_IN_USE_HI}")

    def _update_status(self) -> None:
        count = len(self.watcher.folders)
        text = f"Protection on · watching {count} folder(s)"
        status = self.dns.status
        if status.paused_until:
            text += " · whole PC paused"
        elif status.on:
            text += " · whole PC on"
        self.tray.set_status(text)
        if self.window:
            self.window.show_api_status(True)

    # --- Events from other threads ---------------------------------------------
    def _on_file_result(self, result: dict) -> None:
        """Runs on a hasher or vt-worker thread: toast now, UI update on the Tk thread."""
        notify.notify_file_result(result)
        if self.window:
            self.ui_call(self.window.data_changed)

    def _dns_changed(self, status: dns_switch.ProtectStatus) -> None:
        """Runs on the Tk thread whenever the whole-PC switch changed or was re-read."""
        if self.window:
            self.window.show_protect_status(status)
        self._update_status()

    # --- Actions (Tk thread) ---------------------------------------------------
    def toggle_protection(self) -> None:
        """Tray menu / Settings switch. Paused counts as "on" (the user wants it back)."""
        status = self.dns.status
        if status.busy:
            return
        if status.paused_until:
            self.dns.resume()
        elif status.on:
            self.dns.turn_off()
        else:
            self.dns.turn_on()

    def open_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        if self.window:
            self.window.data_changed()

    def set_extra_folder(self, folder_text: str) -> list:
        """Settings -> Save: store the extra folder and watch it from now on (no restart)."""
        config.save_app_setting("extra_watch_folder", folder_text)
        self.watcher.set_folders(config.watch_folders())
        self._update_status()
        return self.watcher.folders

    def shutdown(self) -> None:
        """Stop every thread in order, then leave the Tk main loop. Safe to call twice."""
        if self._closing:
            return
        log.info("Shutting down")
        self._restore_dns_before_quit()
        self._closing = True
        self.stop_event.set()  # hashers, timers and the VirusTotal wait see this at once
        self.watcher.stop()  # no new files
        self.guard.stop()  # hashers + VirusTotal worker
        if self.server is not None:
            self.server.should_exit = True  # uvicorn finishes open requests and returns
        if self.api_thread is not None:
            self.api_thread.join(timeout=5)
        self.tray.stop()
        self.root.quit()
        self.root.destroy()

    def _restore_dns_before_quit(self) -> None:
        """If "Protect my whole PC" is on, put the user's own DNS back (one UAC prompt).
        If the user says No (or it fails), explain how to restore it later."""
        self.tray.set_status("Restoring your DNS settings…")
        result = self.dns.restore_on_quit()
        if result in (dns_switch.CANCELLED, dns_switch.FAILED):
            messagebox.showwarning(
                "PhishSecure",
                "Your DNS is still set to Cloudflare 1.1.1.2. Start PhishSecure again and "
                "switch 'Protect my whole PC' off, or see 'Restore DNS by hand' in README.md."
                "\n\nआपका DNS अभी भी Cloudflare 1.1.1.2 पर है। PhishSecure फिर से खोलकर "
                "'Protect my whole PC' बंद करें, या README.md देखें।",
            )


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    start_hidden = "--tray" in sys.argv  # e.g. for starting with Windows later
    sys.exit(PhishSecureApp(start_hidden=start_hidden).run())
