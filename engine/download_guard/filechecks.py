"""Layer 6 local file checks. They run on every file, of any size, before hashing.

  - hidden right-to-left character in the name (makes "exe.pdf" look like "pdf.exe")
  - double extension, e.g. invoice.pdf.exe
  - real type from the first bytes ("magic bytes") vs the extension in the name
  - Mark-of-the-Web: which web address the file was downloaded from
  - Authenticode signature, for programs only

Every scanned file is treated as hostile: it is only ever READ, never run or opened
with its default program. File type lists for the whole policy live here; the points
live in engine/scoring.py.
"""

import logging
import os
import subprocess
from pathlib import Path

import filetype

from engine.scoring import Reason, make_reason

log = logging.getLogger(__name__)
LAYER = "L6 download guard"

# --- File type lists (docs/tech-stack.md, "File policy") --------------------
# Unfinished downloads: ignored until the browser renames them.
IGNORED_EXTENSIONS = {"crdownload", "part", "partial", "tmp", "download"}
# Programs and scripts Windows can run with a double-click.
PROGRAM_EXTENSIONS = {
    "exe", "msi", "dll", "scr", "bat", "cmd", "com", "ps1", "js", "jse", "vbs", "vbe",
    "wsf", "hta", "lnk", "jar", "apk", "pif", "cpl",
}  # fmt: skip
# Harmless-looking types that scammers put in front of a program extension.
DECOY_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "mp3", "mp4", "avi", "mkv", "mov", "wav",
    "zip", "rar", "7z",
}  # fmt: skip
# Looked up on VirusTotal (by hash). "com" added in Phase 4 (founder-approved).
VIRUSTOTAL_EXTENSIONS = {
    "exe", "msi", "dll", "scr", "bat", "cmd", "com", "ps1", "js", "vbs", "lnk", "jar", "apk",
    "zip", "rar", "7z", "iso", "docm", "xlsm", "pdf",
}  # fmt: skip
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "iso", "img"}
# Plain media: the only kind that skips the full hash above 5 GB.
MEDIA_EXTENSIONS = {
    "mp4", "mkv", "avi", "mov", "wmv", "webm", "m4v", "mp3", "wav", "flac", "m4a", "aac",
    "jpg", "jpeg", "png", "gif", "bmp", "webp",
}  # fmt: skip
# Types Authenticode signatures apply to.
SIGNABLE_EXTENSIONS = {"exe", "dll", "msi", "scr", "sys", "cpl", "ps1"}

# Characters that reverse the text direction: "invoice‮fdp.exe" shows as "invoiceexe.pdf".
RIGHT_TO_LEFT_CHARACTERS = {"‮", "⁧"}


def extension(name: str) -> str:
    """Last extension, lower case, without the dot ("" if none)."""
    return Path(name.strip()).suffix.lower().lstrip(".").strip()


def is_ignored_name(name: str) -> bool:
    """Unfinished downloads and Windows' own folder files are not checked."""
    return extension(name) in IGNORED_EXTENSIONS or name.lower() == "desktop.ini"


def check_name(name: str) -> list[Reason]:
    """Name tricks: right-to-left character and double extension."""
    reasons = []
    if any(character in name for character in RIGHT_TO_LEFT_CHARACTERS):
        reasons.append(make_reason("rtlo_name", LAYER))
    decoy, real = double_extension(name)
    if decoy:
        reasons.append(make_reason("double_extension", LAYER, decoy=decoy, real=real))
    return reasons


def double_extension(name: str) -> tuple[str, str]:
    """("pdf", "exe") for "invoice.pdf.exe" (spaces before the last dot are ignored),
    or ("", "") when the name is not a decoy + program pair."""
    parts = name.strip().split(".")
    if len(parts) < 3:
        return "", ""
    decoy, real = parts[-2].strip().lower(), parts[-1].strip().lower()
    if decoy in DECOY_EXTENSIONS and real in PROGRAM_EXTENSIONS:
        return decoy, real
    return "", ""


def read_magic(path: Path) -> bytes:
    """The first 8 KB of the file (enough for every type signature)."""
    with open(path, "rb") as handle:
        return handle.read(8192)


def magic_says_program(head: bytes) -> bool:
    """Windows programs start with "MZ"; Linux/Android programs with "\\x7fELF"."""
    return head.startswith(b"MZ") or head.startswith(b"\x7fELF")


def real_type(head: bytes) -> str:
    """Short type name from the magic bytes, e.g. "exe", "pdf", "zip" ("" if unknown)."""
    if head.startswith(b"MZ"):
        return "exe"
    kind = filetype.guess(head)
    return kind.extension if kind else ""


def check_type(name: str, head: bytes) -> list[Reason]:
    """The name claims a document/picture, but the contents are a program."""
    if not magic_says_program(head):
        return []
    decoy, _ = double_extension(name)
    claimed = decoy or extension(name)  # for invoice.pdf.exe the user sees "pdf"
    if claimed and claimed not in PROGRAM_EXTENSIONS:
        return [make_reason("type_mismatch", LAYER, claimed=claimed)]
    return []


# --- Mark-of-the-Web ---------------------------------------------------------
def parse_zone_identifier(text: str) -> list[str]:
    """Web addresses from a Zone.Identifier stream (HostUrl first, then ReferrerUrl)."""
    found = {}
    for line in text.splitlines():
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key in ("HostUrl", "ReferrerUrl") and value.lower().startswith(("http://", "https://")):
            found[key] = value
    return [found[key] for key in ("HostUrl", "ReferrerUrl") if key in found]


def source_urls(path: Path) -> list[str]:
    """Read the hidden "path:Zone.Identifier" stream that browsers add to downloads.

    Missing stream (file copied, not downloaded) -> [].
    """
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as stream:
            return parse_zone_identifier(stream.read(4096))
    except OSError:
        return []


# --- Authenticode signature --------------------------------------------------
# A FIXED command: the file path is passed only through an environment variable, so a
# file name can never become part of the PowerShell code.
_SIGNATURE_COMMAND = "(Get-AuthenticodeSignature -LiteralPath $env:PHISHSECURE_FILE).Status"
_SECRET_ENV_KEYS = {"GEMINI_API_KEY", "SAFE_BROWSING_KEY", "VT_API_KEY"}
SIGNATURE_TIMEOUT_SECONDS = 15


def signature_status(path: Path) -> str:
    """ "Valid", "NotSigned", "HashMismatch", "NotTrusted", ... or "unknown" on any failure."""
    env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV_KEYS}  # keys stay here
    env["PHISHSECURE_FILE"] = str(path)
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _SIGNATURE_COMMAND],
            env=env,
            capture_output=True,
            text=True,
            timeout=SIGNATURE_TIMEOUT_SECONDS,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),  # no console flash
        )
    except (OSError, subprocess.SubprocessError) as error:
        log.info("Signature check failed (%s)", type(error).__name__)
        return "unknown"
    status = completed.stdout.strip()
    return status if completed.returncode == 0 and status else "unknown"


def check_signature(path: Path) -> list[Reason]:
    status = signature_status(path)
    if status == "NotSigned":
        return [make_reason("unsigned_program", LAYER)]
    if status in ("HashMismatch", "NotTrusted"):
        return [make_reason("bad_signature", LAYER, status=status)]
    return []  # Valid, unknown, or a type PowerShell can't check: no points
