"""Serve the FICTIONAL "Bharat Demo Bank" phishing demo page on this PC only.

    python -m tools.demo_site            # start the demo web server (Ctrl+C to stop)
    python -m tools.demo_site --chrome   # ...and open a separate demo Chrome window

The extension skips 127.0.0.1 / localhost on purpose (that is the engine itself), so
the page has to be opened under a normal-looking site name. Two made-up names are
pointed at this server (both use endings reserved for testing, so they can never be
real websites on the internet):

    http://bdb-netbanking-kyc.test/verify-account/login   the "phishing" copy
    http://netbanking.bharatdemobank.example/             the "official" copy

How the names reach this server: with --chrome, a separate Chrome profile is started
with Chrome's own --host-resolver-rules switch (only that Chrome window is affected; no
system settings, no admin rights). The server itself only listens on 127.0.0.1.

The page never sends anything: its form posts to a reserved .example name, and demo.js
cancels the submit anyway.
"""

import argparse
import http.server
import os
import subprocess
from pathlib import Path

from engine import config

PAGE_DIR = config.PROJECT_ROOT / "demo" / "bharat_demo_bank"
PHISHING_HOST = "bdb-netbanking-kyc.test"
OFFICIAL_HOST = "netbanking.bharatdemobank.example"  # data/official_domains.json
PHISHING_URL = f"http://{PHISHING_HOST}/verify-account/login"
OFFICIAL_URL = f"http://{OFFICIAL_HOST}/"
DEFAULT_PORT = 8080

# Only these three files are ever served; every other path gets the login page.
FILES = {
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/demo.js": ("demo.js", "text/javascript; charset=utf-8"),
}
PAGE = ("index.html", "text/html; charset=utf-8")


class DemoHandler(http.server.BaseHTTPRequestHandler):
    """GET only. Reads files from PAGE_DIR by a fixed name (never from the request path)."""

    def do_GET(self) -> None:  # noqa: N802 (name required by http.server)
        path = self.path.split("?", 1)[0]
        name, content_type = FILES.get(path, PAGE)
        body = (PAGE_DIR / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        print(f"  demo page: {self.command} {self.headers.get('Host', '')}{self.path}")


def find_chrome() -> Path | None:
    """The usual places Chrome is installed on Windows."""
    for base in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        folder = os.getenv(base)
        if folder:
            candidate = Path(folder) / "Google" / "Chrome" / "Application" / "chrome.exe"
            if candidate.exists():
                return candidate
    return None


def open_demo_chrome(port: int) -> None:
    """Start a SEPARATE Chrome profile in which the two demo names point to this server.

    The profile is kept in %LOCALAPPDATA%\\PhishSecure\\demo-chrome-profile, so the
    extension only has to be loaded and paired in it once.
    """
    chrome = find_chrome()
    if chrome is None:
        print("Chrome not found. Use the hosts-file method in README.md instead.")
        return
    profile = config.data_dir() / "demo-chrome-profile"
    rules = f"MAP {PHISHING_HOST} 127.0.0.1:{port}, MAP {OFFICIAL_HOST} 127.0.0.1:{port}"
    # A fixed argument list, no shell: nothing from outside is put into a command line.
    subprocess.Popen(
        [
            str(chrome),
            f"--user-data-dir={profile}",
            f"--host-resolver-rules={rules}",
            "--no-first-run",
            PHISHING_URL,
        ]
    )
    print(f"Opened a demo Chrome window (profile: {profile}).")
    print("First time only: load extension/ unpacked in chrome://extensions and pair it.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the fictional Bharat Demo Bank page.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--chrome", action="store_true", help="open a demo Chrome window")
    args = parser.parse_args()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler)
    print(f"Bharat Demo Bank (FICTIONAL) demo page on 127.0.0.1:{args.port}")
    print(f"  phishing copy: {PHISHING_URL}")
    print(f"  official copy: {OFFICIAL_URL}")
    if args.chrome:
        open_demo_chrome(args.port)
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()  # waits for requests (no polling loop of our own)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
