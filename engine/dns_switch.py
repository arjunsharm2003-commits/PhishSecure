"""The "Protect my whole PC" switch, app side (runs WITHOUT admin rights).

Turning the switch on or off changes Windows settings, which needs admin rights. So
this file never changes DNS itself: it starts engine/dns_helper_elevated.py through a
Windows UAC prompt ("Do you want to allow this app to make changes?") and waits for it.

    on     helper "on":  back up the DNS settings, set Cloudflare 1.1.1.2 (+ IPv6)
    off    helper "off": restore the backup exactly (automatic DNS stays automatic)
    pause  "off" now, and a one-shot timer turns protection back on after 10 minutes
           (for hotel / railway Wi-Fi login pages that don't work with filtered DNS)
    quit   if protection is on, "off" first, so the user's own DNS is always restored

After turning on, a verification lookup asks Windows (not Cloudflare directly) for
Cloudflare's malware test name. Through 1.1.1.2 it answers 0.0.0.0; any other answer
means something else answers DNS for this PC, usually a VPN, and the user is warned.

Event-driven only: the UAC wait blocks a background thread on the process handle
(WaitForSingleObject, no polling), Pause is a threading.Timer, and a new network
connection is noticed through Windows' NotifyIpInterfaceChange callback.
"""

import ctypes
import logging
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from engine import config
from engine import dns_helper_elevated as helper

log = logging.getLogger(__name__)

PAUSE_SECONDS = 10 * 60
UAC_WAIT_SECONDS = 180  # how long we wait for the user to answer UAC + the helper to finish
VERIFY_NAME = "malware.testcategory.com"  # Cloudflare's test name: 0.0.0.0 through 1.1.1.2
VERIFY_TIMEOUT_SECONDS = 5
CHANGE_SETTLE_SECONDS = 3.0  # network changes come in bursts: check once it is quiet
HELPER_PATH = Path(helper.__file__).resolve()

# Results of one helper run.
OK, CANCELLED, FAILED = "ok", "cancelled", "failed"
ERROR_CANCELLED = 1223  # Windows: the user clicked "No" on the UAC prompt


# =====================================================================
# 1. Starting the helper through UAC
# =====================================================================
def helper_command() -> tuple[str, str]:
    """(program, parameters) for the elevated run. Only our own fixed paths go in here.

    pythonw.exe = no console window. -I = isolated mode, -B = don't write .pyc files.
    """
    python = Path(sys.executable)
    pythonw = python.with_name("pythonw.exe")
    program = str(pythonw if pythonw.exists() else python)
    return program, subprocess.list2cmdline(["-I", "-B", str(HELPER_PATH)])


def run_elevated(action: str) -> str:
    """Run the helper as admin and wait for it. Returns OK, CANCELLED or FAILED.

    Blocks the CALLING thread (never call it on the Tk thread, except at quit).
    ShellExecuteExW with the "runas" verb shows the UAC prompt; SEE_MASK_NOCLOSEPROCESS
    gives us the process handle, and WaitForSingleObject sleeps until it exits.
    """
    if action not in ("on", "off"):
        raise ValueError("action must be 'on' or 'off'")
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", ctypes.c_ulong),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    see_mask_nocloseprocess, see_mask_flag_no_ui, sw_hide = 0x40, 0x400, 0
    shell32, kernel32 = ctypes.windll.shell32, ctypes.windll.kernel32
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    program, parameters = helper_command()
    # The two arguments are fixed words / our own data folder, quoted by list2cmdline.
    parameters += " " + subprocess.list2cmdline([action, str(config.data_dir())])
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = see_mask_nocloseprocess | see_mask_flag_no_ui
    info.lpVerb = "runas"
    info.lpFile = program
    info.lpParameters = parameters
    info.lpDirectory = str(config.PROJECT_ROOT)
    info.nShow = sw_hide

    ctypes.windll.ole32.CoInitializeEx(None, 0x2 | 0x4)  # ShellExecuteEx wants COM on its thread
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        error = ctypes.GetLastError()
        if error == ERROR_CANCELLED:
            return CANCELLED
        log.warning("Could not start the DNS helper (Windows error %s)", error)
        return FAILED
    try:
        if kernel32.WaitForSingleObject(info.hProcess, UAC_WAIT_SECONDS * 1000) != 0:
            log.warning("The DNS helper did not finish in time")
            return FAILED
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        return OK if code.value == helper.EXIT_OK else FAILED
    finally:
        kernel32.CloseHandle(info.hProcess)


# =====================================================================
# 2. What is the state right now? (read-only, no admin)
# =====================================================================
@dataclass
class ProtectStatus:
    on: bool = False  # a backup exists = we changed DNS and haven't put it back yet
    paused_until: float | None = None  # set while "Pause 10 minutes" is running
    busy: bool = False  # waiting for UAC / the helper
    protected: list[str] = field(default_factory=list)  # connections using Cloudflare now
    unprotected: list[str] = field(default_factory=list)  # connected but not using it
    vpns: list[str] = field(default_factory=list)  # connected VPNs (they keep their own DNS)
    verified: str | None = None  # "filtered" | "not_filtered" | "unknown" | None (not checked)
    last_result: str | None = None  # OK / CANCELLED / FAILED of the last switch


def verify_filtering(name: str = VERIFY_NAME, timeout: float = VERIFY_TIMEOUT_SECONDS) -> str:
    """Ask WINDOWS (getaddrinfo) for Cloudflare's malware test name.

    "filtered"      the answer is 0.0.0.0: this PC really resolves through 1.1.1.2
    "not_filtered"  a real address: something else (often a VPN) answers DNS
    "unknown"       no answer in time / no network (never treated as an error)
    getaddrinfo has no timeout, so it runs on a short-lived thread that we wait for.
    """
    answer: dict[str, object] = {}

    def lookup() -> None:
        try:
            infos = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
            answer["ips"] = {info[4][0] for info in infos}
        except OSError:
            answer["ips"] = None

    worker = threading.Thread(target=lookup, name="dns-verify", daemon=True)
    worker.start()
    worker.join(timeout)
    ips = answer.get("ips")
    if not ips:
        return "unknown"
    return "filtered" if ips == {"0.0.0.0"} else "not_filtered"


def read_status(adapters: list[dict] | None = None) -> ProtectStatus:
    """Backup file + each connected connection's current DNS servers."""
    status = ProtectStatus(on=helper.read_backup(config.data_dir()) is not None)
    try:
        adapters = helper.list_adapters() if adapters is None else adapters
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        return status  # PowerShell didn't answer: show only what the backup file says
    status.vpns = [a["name"] for a in adapters if a["up"] and helper.has_word(a, helper.VPN_WORDS)]
    for adapter in helper.target_adapters(adapters):
        bucket = (
            status.protected if helper.is_cloudflare(adapter["servers"]) else status.unprotected
        )
        bucket.append(adapter["name"])
    return status


# =====================================================================
# 3. New network connections (event-driven)
# =====================================================================
class InterfaceWatcher:
    """Calls on_change() (after a quiet moment) when Windows adds or changes a network
    connection. Uses NotifyIpInterfaceChange: Windows calls us; we never poll."""

    def __init__(self, on_change: Callable[[], None]):
        self._on_change = on_change
        self._handle = None
        self._callback = None  # must stay referenced while Windows may call it
        self._timer: threading.Timer | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if sys.platform != "win32" or self._handle is not None:
            return
        from ctypes import wintypes

        callback_type = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)
        self._callback = callback_type(self._windows_event)
        handle = wintypes.HANDLE()
        iphlpapi = ctypes.windll.iphlpapi
        af_unspec = 0  # IPv4 and IPv6
        result = iphlpapi.NotifyIpInterfaceChange(
            af_unspec, self._callback, None, False, ctypes.byref(handle)
        )
        if result != 0:
            log.warning("Can't watch for new network connections (error %s)", result)
            self._callback = None
            return
        self._handle = handle

    def _windows_event(self, _context, _row, _notification_type) -> None:
        """Runs on a Windows thread. Restart the quiet timer; do the work when it fires."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(CHANGE_SETTLE_SECONDS, self._on_change)
            self._timer.daemon = True
            self._timer.start()

    def stop(self) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
        if self._handle is not None:
            ctypes.windll.iphlpapi.CancelMibChangeNotify2(self._handle)
            self._handle = None
            self._callback = None


# =====================================================================
# 4. The switch the window and the tray use
# =====================================================================
class DnsSwitch:
    """Turns protection on / off / paused. Every slow step runs on a background thread,
    and on_change(status) is called afterwards (the app forwards it to the Tk thread).

    notify(title, en, hi) shows a toast. run_elevated, read_status and verify can be
    swapped in tests, so no test ever shows a UAC prompt or changes DNS.
    """

    def __init__(
        self,
        on_change: Callable[[ProtectStatus], None],
        notify: Callable[[str, str, str], None],
        run_elevated: Callable[[str], str] | None = None,
        read_status: Callable[[], ProtectStatus] | None = None,
        verify: Callable[[], str] | None = None,
    ):
        self._on_change = on_change
        self._notify = notify
        # None = use this module's real function, looked up at CALL time (so the tests'
        # safety stubs in conftest.py also cover a DnsSwitch made without arguments).
        self._run_elevated = run_elevated or (lambda action: globals()["run_elevated"](action))
        self._read_status = read_status or (lambda: globals()["read_status"]())
        self._verify = verify or (lambda: globals()["verify_filtering"]())
        self._lock = threading.Lock()  # one helper run at a time
        self._pause_timer: threading.Timer | None = None
        self._asked_for: set[str] = set()  # new connections already offered (no prompt loops)
        self.status = ProtectStatus()
        self.watcher = InterfaceWatcher(self._network_changed)

    # --- public actions (any thread; they return at once) ----------------------
    def refresh(self) -> None:
        self._in_background(self._refresh)

    def turn_on(self) -> None:
        self._in_background(self._switch, "on")

    def turn_off(self) -> None:
        self._cancel_pause()
        self._in_background(self._switch, "off")

    def pause(self) -> None:
        """Off now; back on after PAUSE_SECONDS. Only when protection is on."""
        if self.status.on and not self.status.busy:
            self._in_background(self._pause)

    def resume(self) -> None:
        """The "Turn back on now" button while paused."""
        self._cancel_pause()
        self._in_background(self._switch, "on")

    def start(self) -> None:
        self.watcher.start()
        self.refresh()

    def restore_on_quit(self) -> str | None:
        """Called by the app's shutdown (Tk thread, blocking). Puts the user's own DNS back.
        Returns None if nothing needed restoring, else OK / CANCELLED / FAILED."""
        self.watcher.stop()
        self._cancel_pause()  # while paused, DNS is already the user's own
        if helper.read_backup(config.data_dir()) is None:
            return None
        with self._lock:
            return self._run_elevated("off")

    # --- the work (background threads) ------------------------------------------
    def _in_background(self, work: Callable, *args) -> None:
        threading.Thread(target=work, args=args, name="dns-switch", daemon=True).start()

    def _publish(self, status: ProtectStatus) -> None:
        if status.paused_until is None:
            status.paused_until = self.status.paused_until  # a pause outlives a re-read
        self.status = status
        self._on_change(status)

    def _refresh(self) -> None:
        status = self._read_status()
        status.verified = self.status.verified if status.on else None
        status.last_result = self.status.last_result
        self._publish(status)

    def _switch(self, action: str) -> str:
        if action == "off" and helper.read_backup(config.data_dir()) is None:
            self._refresh()  # nothing of ours to undo: no UAC prompt needed
            return OK
        if not self._lock.acquire(blocking=False):
            return FAILED  # another switch is already waiting for UAC
        try:
            busy = ProtectStatus(**{**self.status.__dict__, "busy": True})
            self._publish(busy)
            result = self._run_elevated(action)
        finally:
            self._lock.release()
        status = self._read_status()
        status.last_result = result
        if action == "on" and result == OK and status.on:
            status.verified = self._verify()
            if status.verified == "not_filtered" or status.vpns:
                self._notify(*VPN_WARNING)
        self._publish(status)
        return result

    def _pause(self) -> None:
        if self._switch("off") != OK:
            return
        until = time.time() + PAUSE_SECONDS
        self._pause_timer = threading.Timer(PAUSE_SECONDS, self._pause_over)
        self._pause_timer.daemon = True
        self._pause_timer.start()
        self.status.paused_until = until
        self._on_change(self.status)

    def _pause_over(self) -> None:
        self._pause_timer = None
        self.status.paused_until = None
        self._notify(*PAUSE_OVER)
        self._switch("on")

    def _cancel_pause(self) -> None:
        if self._pause_timer is not None:
            self._pause_timer.cancel()
            self._pause_timer = None
        self.status.paused_until = None

    def _network_changed(self) -> None:
        """A connection was added or changed. If protection is on and a connected,
        non-VPN connection isn't using Cloudflare yet, protect it (one UAC prompt,
        announced by a toast first). Each new connection is offered once per session."""
        if not self.status.on or self.status.paused_until or self.status.busy:
            return
        status = self._read_status()
        new = [name for name in status.unprotected if name not in self._asked_for]
        if status.on and new:
            self._asked_for.update(new)
            title, line_en, line_hi = NEW_CONNECTION
            self._notify(title, line_en.format(name=new[0]), line_hi)
            self._switch("on")
        else:
            self._publish(status)


# --- Plain-language texts (English, Hindi) for toasts and the Settings tab ---------
VPN_WARNING = (
    "PhishSecure: a VPN may be bypassing protection",
    "Your DNS answers are not coming from Cloudflare's filter, usually because a VPN is "
    "on. The browser extension still checks every website.",
    "DNS जवाब Cloudflare फ़िल्टर से नहीं आ रहे, शायद VPN चालू है। ब्राउज़र एक्सटेंशन फिर भी हर वेबसाइट जाँचता है।",
)
PAUSE_OVER = (
    "PhishSecure: pause is over",
    "Protection is turning back on. Click Yes on the Windows prompt.",
    "सुरक्षा फिर से चालू हो रही है। Windows के संदेश पर Yes दबाएँ।",
)
NEW_CONNECTION = (
    "PhishSecure: new network connection",
    "'{name}' is not protected yet. Click Yes on the Windows prompt to protect it.",
    "नया नेटवर्क अभी सुरक्षित नहीं है। सुरक्षित करने के लिए Windows के संदेश पर Yes दबाएँ।",
)


def describe(status: ProtectStatus) -> tuple[str, str]:
    """The Settings tab's status text: (English lines, Hindi lines). Plain language."""
    en: list[str] = []
    hi: list[str] = []
    if status.busy:
        en.append("Waiting for Windows permission… (look for the Windows prompt)")
        hi.append("Windows की अनुमति का इंतज़ार… (Windows का संदेश देखें)")
    elif status.paused_until:
        until = time.strftime("%H:%M", time.localtime(status.paused_until))
        en.append(f"Paused until {until}. It turns back on by itself.")
        hi.append(f"{until} तक रुका हुआ है, फिर अपने-आप चालू होगा।")
    elif status.on:
        names = ", ".join(status.protected) or "no connection yet"
        en.append(f"On. Using Cloudflare 1.1.1.2: {names}.")
        hi.append("चालू है। Cloudflare 1.1.1.2 इस्तेमाल हो रहा है।")
        if status.unprotected:
            en.append(f"Not protected yet: {', '.join(status.unprotected)}.")
            hi.append("कुछ नेटवर्क अभी सुरक्षित नहीं हैं।")
        if status.verified == "filtered":
            en.append("Checked: the malware filter is working.")
            hi.append("जाँच हो गई: मैलवेयर फ़िल्टर काम कर रहा है।")
        elif status.verified == "not_filtered":
            en.append(VPN_WARNING[1])
            hi.append(VPN_WARNING[2])
    else:
        en.append("Off. Windows uses your own DNS settings.")
        hi.append("बंद है। Windows आपकी अपनी DNS सेटिंग इस्तेमाल कर रहा है।")
    if status.vpns:
        en.append(
            f"VPN connected: {', '.join(status.vpns)}. A VPN uses its own DNS, so this "
            "switch may not cover traffic through it."
        )
        hi.append("VPN चालू है। VPN अपना DNS इस्तेमाल करता है, इसलिए यह स्विच उस पर लागू नहीं हो सकता।")
    if status.last_result == CANCELLED and not status.busy:
        en.append("You clicked No on the Windows prompt, so nothing was changed.")
        hi.append("आपने Windows संदेश पर No दबाया, इसलिए कुछ नहीं बदला।")
    elif status.last_result == FAILED and not status.busy:
        en.append("Windows could not change every setting. Try again, or see the README.")
        hi.append("Windows सारी सेटिंग नहीं बदल सका। फिर कोशिश करें या README देखें।")
    return "\n".join(en), "\n".join(hi)
