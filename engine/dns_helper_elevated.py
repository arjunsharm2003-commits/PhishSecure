"""The ELEVATED helper for "Protect my whole PC" (the only PhishSecure code that runs as admin).

The app (engine/dns_switch.py) starts this file through a Windows UAC prompt:

    pythonw.exe -I -B <this file> on|off <data folder>

    on   back up each connection's DNS settings (protect_backup.json), then set it to
         Cloudflare 1.1.1.2 / 1.0.0.2 / 2606:4700:4700::1112 / ::1002, clear the DNS cache
    off  put back exactly what the backup says, clear the DNS cache, delete the backup

Security rules (docs/security.md):
  - Only FIXED PowerShell commands (the *_COMMAND constants below). Nothing is ever
    pasted into a command. The two values a command needs (connection number, server
    list) go in through environment variables, after Python has checked them: the
    number must be a whole number and every server a valid IP address.
  - The helper finds the connections ITSELF; it takes no adapter list from the app.
    The only inputs are the word "on"/"off" and the data folder.
  - PowerShell is started by its full path (not found through PATH), and Python with
    -I (isolated: ignores PYTHON* variables and the user's site-packages).
  - Windows DNS-over-HTTPS (DoH) is NOT turned on: Windows may switch to Cloudflare's
    unfiltered DoH address, which would quietly remove the malware filter.
  - Standard library only, so the elevated process loads nothing from outside Python.

The non-elevated app imports this module too, for the read-only parts (listing
connections, reading the backup), so both always agree.
"""

import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# --- Fixed settings -------------------------------------------------------------
# Cloudflare "1.1.1.1 for Families: malware blocking" (docs/tech-stack.md). The ONE
# DNS provider of this project. IPv4 first, then IPv6.
CLOUDFLARE_IPV4 = ("1.1.1.2", "1.0.0.2")
CLOUDFLARE_IPV6 = ("2606:4700:4700::1112", "2606:4700:4700::1002")
CLOUDFLARE_SERVERS = CLOUDFLARE_IPV4 + CLOUDFLARE_IPV6

BACKUP_FILE = "protect_backup.json"  # the user's original DNS settings
RESULT_FILE = "protect_result.json"  # what the last helper run did (read by the app)
MAX_SERVERS = 8  # more DNS servers than this on one connection is not a real setting
POWERSHELL_TIMEOUT_SECONDS = 30

# Exit codes the app understands.
EXIT_OK = 0
EXIT_BAD_ARGUMENTS = 2
EXIT_FAILED = 3  # one or more connections could not be changed (details in RESULT_FILE)

# Words in a connection's name/description. VPNs keep their own DNS (we never touch
# them, and the app warns the user); virtual machine adapters are not the PC's own
# internet connection, so they are left alone too.
VPN_WORDS = (
    "vpn", "tap-windows", "wireguard", "wintun", "openvpn", "anyconnect", "fortinet",
    "forticlient", "juniper", "pulse secure", "pangp", "globalprotect", "tailscale",
    "zerotier", "nordlynx", "proton", "expressvpn", "surfshark", "warp",
)  # fmt: skip
VIRTUAL_WORDS = ("virtualbox", "vmware", "loopback", "default switch", "wsl")

_GUID = re.compile(
    r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$"
)

# --- The only PowerShell commands this helper (or the app) ever runs -------------
_UTF8 = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; "

# Every network connection Windows knows (read-only; works without admin).
LIST_COMMAND = _UTF8 + (
    "$rows = foreach ($a in Get-NetAdapter) { "
    "$dns = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue; "
    "[pscustomobject]@{ index = [int]$a.ifIndex; name = [string]$a.Name; "
    "description = [string]$a.InterfaceDescription; guid = [string]$a.InterfaceGuid; "
    "up = ($a.Status -eq 'Up'); "
    "servers = @($dns | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ }) } }; "
    "ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress"
)
# Set fixed DNS servers on one connection. Values come from the environment only.
SET_COMMAND = _UTF8 + (
    "Set-DnsClientServerAddress -InterfaceIndex ([int]$env:PHISHSECURE_IF_INDEX) "
    "-ServerAddresses ($env:PHISHSECURE_SERVERS -split ',')"
)
# Back to "get DNS automatically" (DHCP) on one connection.
RESET_COMMAND = _UTF8 + (
    "Set-DnsClientServerAddress -InterfaceIndex ([int]$env:PHISHSECURE_IF_INDEX) "
    "-ResetServerAddresses"
)
CLEAR_CACHE_COMMAND = _UTF8 + "Clear-DnsClientCache"


# --- Small checked helpers ---------------------------------------------------------
def powershell_path() -> str:
    """Full path of Windows PowerShell, so a powershell.exe planted in PATH is never used."""
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    return str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def run_powershell(command: str, values: dict[str, str] | None = None) -> str:
    """Run one of the fixed *_COMMAND strings. `values` become environment variables
    (PHISHSECURE_IF_INDEX, PHISHSECURE_SERVERS). Returns stdout; raises on failure."""
    env = dict(os.environ)
    env.update(values or {})
    completed = subprocess.run(
        [powershell_path(), "-NoProfile", "-NonInteractive", "-Command", command],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=POWERSHELL_TIMEOUT_SECONDS,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),  # no console flash
    )
    if completed.returncode != 0:
        raise RuntimeError(f"PowerShell exit code {completed.returncode}")
    return completed.stdout


def checked_index(value) -> int:
    """A connection number must be a whole number between 1 and 1,000,000."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 1_000_000:
        raise ValueError("bad interface index")
    return value


def checked_servers(servers) -> list[str]:
    """Every DNS server must be a real IPv4/IPv6 address (anything else is refused)."""
    if not isinstance(servers, list | tuple) or len(servers) > MAX_SERVERS:
        raise ValueError("bad server list")
    return [str(ipaddress.ip_address(str(s).strip())) for s in servers]


def is_cloudflare(servers: list[str]) -> bool:
    """True if a connection's DNS is our Cloudflare filter (and nothing else)."""
    return bool(servers) and set(servers) <= set(CLOUDFLARE_SERVERS)


def has_word(adapter: dict, words: tuple[str, ...]) -> bool:
    text = f"{adapter.get('name', '')} {adapter.get('description', '')}".lower()
    return any(word in text for word in words)


# --- Reading the current settings (no admin needed) ---------------------------------
def _registry_name_servers(family_key: str, guid: str) -> list[str]:
    """The servers TYPED IN by the user (static) for one connection, or [] if Windows
    gets them automatically (DHCP). Get-DnsClientServerAddress can't tell these apart,
    so we read the registry value Windows itself uses."""
    if not _GUID.match(guid):
        return []
    import winreg  # Windows only; imported here so the tests can run anywhere

    path = rf"SYSTEM\CurrentControlSet\Services\{family_key}\Parameters\Interfaces\{guid}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _ = winreg.QueryValueEx(key, "NameServer")
    except OSError:
        return []
    return parse_name_server_value(value)


def parse_name_server_value(value) -> list[str]:
    """Registry text like "8.8.8.8,8.8.4.4" or "8.8.8.8 8.8.4.4" -> checked list."""
    parts = [p for p in re.split(r"[,\s]+", str(value or "")) if p]
    try:
        return checked_servers(parts)
    except ValueError:
        return []


def static_servers(guid: str) -> dict[str, list[str]]:
    return {
        "ipv4": _registry_name_servers("Tcpip", guid),
        "ipv6": _registry_name_servers("Tcpip6", guid),
    }


def list_adapters() -> list[dict]:
    """Every connection: {index, name, description, guid, up, servers}. Read-only."""
    data = json.loads(run_powershell(LIST_COMMAND) or "[]")
    adapters = []
    for row in data if isinstance(data, list) else []:
        try:
            adapters.append(
                {
                    "index": checked_index(row.get("index")),
                    "name": str(row.get("name", ""))[:200],
                    "description": str(row.get("description", ""))[:200],
                    "guid": str(row.get("guid", "")),
                    "up": bool(row.get("up")),
                    "servers": checked_servers(row.get("servers") or []),
                }
            )
        except (ValueError, AttributeError):
            continue  # a row we don't understand is skipped, never trusted
    return adapters


def target_adapters(adapters: list[dict]) -> list[dict]:
    """The connections the switch changes: connected, not a VPN, not a virtual machine's."""
    return [
        a
        for a in adapters
        if a["up"] and _GUID.match(a["guid"]) and not has_word(a, VPN_WORDS + VIRTUAL_WORDS)
    ]


# --- Backup file -------------------------------------------------------------------
def read_backup(data_dir: Path) -> dict | None:
    """The saved original settings, or None if there is no (readable) backup."""
    try:
        data = json.loads((data_dir / BACKUP_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("adapters"), dict):
        return None
    return data


def add_to_backup(backup: dict | None, adapters: list[dict], read_static=static_servers) -> dict:
    """Record the original settings of connections NOT already in the backup.

    A connection that is already in the backup is never recorded again: its settings are
    now Cloudflare, and saving those would lose the user's real original settings.
    """
    backup = backup or {"version": 1, "created": time.time(), "adapters": {}}
    for adapter in adapters:
        if adapter["guid"] in backup["adapters"]:
            continue
        saved = read_static(adapter["guid"])
        backup["adapters"][adapter["guid"]] = {
            "name": adapter["name"],
            "ipv4": saved["ipv4"],  # [] = automatic (DHCP)
            "ipv6": saved["ipv6"],
        }
    return backup


def write_json(path: Path, data: dict) -> None:
    """Write to a temporary file first, then swap it in, so a crash never leaves half a file."""
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temporary, path)


# --- The two actions ------------------------------------------------------------------
def set_cloudflare(index: int) -> list[str]:
    """Set Cloudflare on one connection. If IPv6 is switched off on it (Windows refuses
    the IPv6 addresses), set the IPv4 pair only. Returns the servers that were set."""
    for servers in (CLOUDFLARE_SERVERS, CLOUDFLARE_IPV4):
        try:
            run_powershell(
                SET_COMMAND,
                {"PHISHSECURE_IF_INDEX": str(index), "PHISHSECURE_SERVERS": ",".join(servers)},
            )
            return list(servers)
        except (RuntimeError, OSError, subprocess.SubprocessError):
            continue
    raise RuntimeError("could not set DNS")


def restore_adapter(index: int, saved: dict) -> None:
    """Put one connection back: first "automatic", then the user's own servers if any."""
    values = {"PHISHSECURE_IF_INDEX": str(checked_index(index))}
    run_powershell(RESET_COMMAND, values)
    servers = checked_servers(saved.get("ipv4", [])) + checked_servers(saved.get("ipv6", []))
    if servers:
        run_powershell(SET_COMMAND, {**values, "PHISHSECURE_SERVERS": ",".join(servers)})


def clear_cache() -> None:
    """Forget old DNS answers. A failure here doesn't undo the change, so it is ignored."""
    try:
        run_powershell(CLEAR_CACHE_COMMAND)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        pass


def turn_on(data_dir: Path) -> dict:
    adapters = list_adapters()
    targets = target_adapters(adapters)
    if not targets:
        # Nothing connected (or only a VPN): change nothing and write no backup.
        return {"action": "on", "changed": [], "failed": [], "note": "no_connection"}
    # Save the backup BEFORE changing anything, so the originals are never lost.
    backup = add_to_backup(read_backup(data_dir), targets, static_servers)
    write_json(data_dir / BACKUP_FILE, backup)
    done, failed = [], []
    for adapter in targets:
        try:
            set_cloudflare(adapter["index"])
            done.append(adapter["name"])
        except (RuntimeError, ValueError):
            failed.append(adapter["name"])
    clear_cache()
    return {"action": "on", "changed": done, "failed": failed}


def turn_off(data_dir: Path) -> dict:
    backup = read_backup(data_dir)
    if backup is None:
        return {"action": "off", "changed": [], "failed": [], "note": "no_backup"}
    # The backup is keyed by the connection's GUID: its number (index) can change
    # after a restart, so we look up today's number.
    current = {a["guid"]: a for a in list_adapters()}
    done, failed, missing = [], [], []
    for guid, saved in backup["adapters"].items():
        adapter = current.get(guid)
        if adapter is None:
            missing.append(saved.get("name", guid))  # e.g. a USB adapter that is unplugged
            continue
        try:
            restore_adapter(adapter["index"], saved)
            done.append(adapter["name"])
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            failed.append(adapter["name"])
    clear_cache()
    if failed:
        # Keep the backup: the user (or the app) can try again, nothing is lost.
        return {"action": "off", "changed": done, "failed": failed, "missing": missing}
    (data_dir / BACKUP_FILE).unlink(missing_ok=True)
    return {"action": "off", "changed": done, "failed": [], "missing": missing}


def main(argv: list[str]) -> int:
    """Entry point when started through UAC. argv = [action, data folder]."""
    if len(argv) != 2 or argv[0] not in ("on", "off"):
        return EXIT_BAD_ARGUMENTS
    data_dir = Path(argv[1])
    if not data_dir.is_absolute() or not data_dir.is_dir():
        return EXIT_BAD_ARGUMENTS
    try:
        result = turn_on(data_dir) if argv[0] == "on" else turn_off(data_dir)
    except Exception as error:  # record what kind of error, then report failure
        result = {"action": argv[0], "changed": [], "failed": ["*"], "error": type(error).__name__}
    result["time"] = time.time()
    try:
        write_json(data_dir / RESULT_FILE, result)
    except OSError:
        pass
    return EXIT_FAILED if result["failed"] else EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
