"""Phase 7b: "Protect my whole PC" (engine/dns_helper_elevated.py + engine/dns_switch.py).

Nothing here changes this PC's DNS, shows a UAC prompt or runs PowerShell: conftest.py
makes the real run_elevated / run_powershell fail, and every test passes fakes.
"""

import json
import socket

import pytest

from engine import config, dns_switch
from engine import dns_helper_elevated as helper

REAL_RUN_ELEVATED = dns_switch.run_elevated  # saved before conftest swaps it out
WIFI_GUID = "{11111111-2222-3333-4444-555555555555}"
LAN_GUID = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
VPN_GUID = "{99999999-8888-7777-6666-555555555555}"


def adapter(index, name, guid, up=True, servers=("192.168.0.1",), description="Wireless"):
    return {
        "index": index,
        "name": name,
        "description": description,
        "guid": guid,
        "up": up,
        "servers": list(servers),
    }


class FakeWindows:
    """Stands in for PowerShell: answers the LIST command, records every other command
    with the environment values it was given, and can refuse some of them."""

    def __init__(self, adapters, refuse_ipv6=False, refuse_index=None):
        self.adapters = adapters
        self.calls = []  # (command name, values)
        self.refuse_ipv6 = refuse_ipv6
        self.refuse_index = refuse_index

    def __call__(self, command, values=None):
        values = dict(values or {})
        name = {
            helper.LIST_COMMAND: "list",
            helper.SET_COMMAND: "set",
            helper.RESET_COMMAND: "reset",
            helper.CLEAR_CACHE_COMMAND: "clear",
        }[command]  # any other command would be a bug: KeyError fails the test
        if name == "list":
            return json.dumps(self.adapters)
        self.calls.append((name, values))
        if self.refuse_index is not None and values.get("PHISHSECURE_IF_INDEX") == str(
            self.refuse_index
        ):
            raise RuntimeError("refused")
        if name == "set" and self.refuse_ipv6 and ":" in values["PHISHSECURE_SERVERS"]:
            raise RuntimeError("IPv6 is off on this connection")
        return ""


@pytest.fixture
def data_dir():
    return config.data_dir()  # the per-test temporary folder from conftest


def use_windows(monkeypatch, fake, static=None):
    monkeypatch.setattr(helper, "run_powershell", fake)
    static = static or {}
    monkeypatch.setattr(
        helper, "static_servers", lambda guid: static.get(guid, {"ipv4": [], "ipv6": []})
    )


# --- Fixed commands and checked values ----------------------------------------------
def test_powershell_commands_are_fixed_and_take_values_from_the_environment():
    for command in (helper.SET_COMMAND, helper.RESET_COMMAND, helper.CLEAR_CACHE_COMMAND):
        assert "{" not in command.replace("@{", "")  # no str.format placeholders
        assert "%s" not in command
    assert "$env:PHISHSECURE_IF_INDEX" in helper.SET_COMMAND
    assert "$env:PHISHSECURE_SERVERS" in helper.SET_COMMAND
    assert "Doh" not in "".join([helper.SET_COMMAND, helper.RESET_COMMAND, helper.LIST_COMMAND])


def test_powershell_is_started_by_its_full_path(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert helper.powershell_path() == (
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )


def test_only_real_ip_addresses_and_whole_numbers_are_accepted():
    assert helper.checked_servers(["1.1.1.2", "2606:4700:4700::1112"]) == [
        "1.1.1.2",
        "2606:4700:4700::1112",
    ]
    for bad in (["1.1.1.2; Remove-Item C:\\"], ["dns.example"], "1.1.1.2", ["1.1.1.1"] * 9):
        with pytest.raises(ValueError):
            helper.checked_servers(bad)
    for bad in ("12", True, 0, -3, 2.5, None):
        with pytest.raises(ValueError):
            helper.checked_index(bad)


def test_registry_server_text_is_parsed_and_checked():
    assert helper.parse_name_server_value("8.8.8.8,8.8.4.4") == ["8.8.8.8", "8.8.4.4"]
    assert helper.parse_name_server_value("9.9.9.9 149.112.112.112") == [
        "9.9.9.9",
        "149.112.112.112",
    ]
    assert helper.parse_name_server_value("") == []  # automatic (DHCP)
    assert helper.parse_name_server_value("not-an-ip") == []


def test_only_connected_real_connections_are_changed():
    adapters = [
        adapter(12, "Wi-Fi", WIFI_GUID),
        adapter(21, "Ethernet", LAN_GUID, up=False),
        adapter(6, "Surfshark", VPN_GUID, description="OpenVPN Data Channel Offload"),
        adapter(4, "Ethernet 3", LAN_GUID, description="VirtualBox Host-Only Ethernet Adapter"),
        adapter(7, "Odd", "not-a-guid"),
    ]
    assert [a["name"] for a in helper.target_adapters(adapters)] == ["Wi-Fi"]


# --- Helper "on" ----------------------------------------------------------------------
def test_on_backs_up_first_then_sets_cloudflare_on_each_connection(monkeypatch, data_dir):
    fake = FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID), adapter(15, "Ethernet", LAN_GUID)])
    use_windows(monkeypatch, fake, {LAN_GUID: {"ipv4": ["9.9.9.9"], "ipv6": []}})

    result = helper.turn_on(data_dir)

    assert result["changed"] == ["Wi-Fi", "Ethernet"] and result["failed"] == []
    backup = helper.read_backup(data_dir)
    assert backup["adapters"][WIFI_GUID] == {"name": "Wi-Fi", "ipv4": [], "ipv6": []}
    assert backup["adapters"][LAN_GUID]["ipv4"] == ["9.9.9.9"]
    servers = ",".join(helper.CLOUDFLARE_SERVERS)
    assert fake.calls == [
        ("set", {"PHISHSECURE_IF_INDEX": "12", "PHISHSECURE_SERVERS": servers}),
        ("set", {"PHISHSECURE_IF_INDEX": "15", "PHISHSECURE_SERVERS": servers}),
        ("clear", {}),
    ]


def test_on_twice_never_overwrites_the_original_backup(monkeypatch, data_dir):
    use_windows(monkeypatch, FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)]))
    helper.turn_on(data_dir)
    # Now Windows reports Cloudflare as "typed in" for that connection.
    cloudflare = {"ipv4": list(helper.CLOUDFLARE_IPV4), "ipv6": list(helper.CLOUDFLARE_IPV6)}
    use_windows(
        monkeypatch, FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)]), {WIFI_GUID: cloudflare}
    )
    helper.turn_on(data_dir)
    assert helper.read_backup(data_dir)["adapters"][WIFI_GUID]["ipv4"] == []  # still DHCP


def test_on_falls_back_to_ipv4_when_ipv6_is_off(monkeypatch, data_dir):
    fake = FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)], refuse_ipv6=True)
    use_windows(monkeypatch, fake)
    assert helper.turn_on(data_dir)["changed"] == ["Wi-Fi"]
    assert fake.calls[-2] == (
        "set",
        {"PHISHSECURE_IF_INDEX": "12", "PHISHSECURE_SERVERS": "1.1.1.2,1.0.0.2"},
    )


def test_on_with_no_connection_changes_nothing(monkeypatch, data_dir):
    fake = FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID, up=False)])
    use_windows(monkeypatch, fake)
    assert helper.turn_on(data_dir)["note"] == "no_connection"
    assert fake.calls == [] and helper.read_backup(data_dir) is None


# --- Helper "off" -----------------------------------------------------------------------
def write_backup(data_dir, adapters):
    helper.write_json(data_dir / helper.BACKUP_FILE, {"version": 1, "adapters": adapters})


def test_off_restores_automatic_and_typed_in_settings_exactly(monkeypatch, data_dir):
    write_backup(
        data_dir,
        {
            WIFI_GUID: {"name": "Wi-Fi", "ipv4": [], "ipv6": []},
            LAN_GUID: {"name": "Ethernet", "ipv4": ["9.9.9.9"], "ipv6": ["2620:fe::fe"]},
        },
    )
    # After a restart the connection numbers changed: they are found again by GUID.
    fake = FakeWindows([adapter(31, "Wi-Fi", WIFI_GUID), adapter(32, "Ethernet", LAN_GUID)])
    use_windows(monkeypatch, fake)

    result = helper.turn_off(data_dir)

    assert result["changed"] == ["Wi-Fi", "Ethernet"] and result["failed"] == []
    assert fake.calls == [
        ("reset", {"PHISHSECURE_IF_INDEX": "31"}),  # automatic again: nothing else
        ("reset", {"PHISHSECURE_IF_INDEX": "32"}),
        ("set", {"PHISHSECURE_IF_INDEX": "32", "PHISHSECURE_SERVERS": "9.9.9.9,2620:fe::fe"}),
        ("clear", {}),
    ]
    assert helper.read_backup(data_dir) is None  # done: backup removed


def test_off_keeps_the_backup_if_a_connection_could_not_be_restored(monkeypatch, data_dir):
    write_backup(data_dir, {WIFI_GUID: {"name": "Wi-Fi", "ipv4": [], "ipv6": []}})
    use_windows(monkeypatch, FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)], refuse_index=12))
    assert helper.turn_off(data_dir)["failed"] == ["Wi-Fi"]
    assert helper.read_backup(data_dir) is not None  # can try again; nothing lost


def test_off_skips_an_unplugged_connection_and_reports_it(monkeypatch, data_dir):
    write_backup(data_dir, {LAN_GUID: {"name": "USB Ethernet", "ipv4": [], "ipv6": []}})
    use_windows(monkeypatch, FakeWindows([]))
    assert helper.turn_off(data_dir)["missing"] == ["USB Ethernet"]


def test_off_refuses_a_tampered_backup(monkeypatch, data_dir):
    bad = {WIFI_GUID: {"name": "Wi-Fi", "ipv4": ["1.2.3.4 -Confirm"], "ipv6": []}}
    write_backup(data_dir, bad)
    fake = FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)])
    use_windows(monkeypatch, fake)
    assert helper.turn_off(data_dir)["failed"] == ["Wi-Fi"]
    assert all(name != "set" for name, _ in fake.calls)  # the bad text never reached Windows


def test_off_without_a_backup_does_nothing(monkeypatch, data_dir):
    fake = FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)])
    use_windows(monkeypatch, fake)
    assert helper.turn_off(data_dir)["note"] == "no_backup"
    assert fake.calls == []


# --- Helper entry point -------------------------------------------------------------------
def test_main_accepts_only_on_or_off_and_an_existing_absolute_folder(data_dir):
    assert helper.main([]) == helper.EXIT_BAD_ARGUMENTS
    assert helper.main(["delete", str(data_dir)]) == helper.EXIT_BAD_ARGUMENTS
    assert helper.main(["on", "relative\\folder"]) == helper.EXIT_BAD_ARGUMENTS
    assert helper.main(["on", str(data_dir / "missing")]) == helper.EXIT_BAD_ARGUMENTS


def test_main_writes_the_result_for_the_app(monkeypatch, data_dir):
    use_windows(monkeypatch, FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)]))
    assert helper.main(["on", str(data_dir)]) == helper.EXIT_OK
    result = json.loads((data_dir / helper.RESULT_FILE).read_text(encoding="utf-8"))
    assert result["action"] == "on" and result["changed"] == ["Wi-Fi"]
    use_windows(monkeypatch, FakeWindows([adapter(12, "Wi-Fi", WIFI_GUID)], refuse_index=12))
    assert helper.main(["off", str(data_dir)]) == helper.EXIT_FAILED


# --- App side: starting the helper ------------------------------------------------------------
def test_helper_runs_isolated_without_a_console():
    program, parameters = dns_switch.helper_command()
    assert program.endswith(("pythonw.exe", "python.exe"))
    assert parameters.startswith("-I -B ")
    assert "dns_helper_elevated.py" in parameters


def test_run_elevated_accepts_only_on_or_off():
    with pytest.raises(ValueError):
        REAL_RUN_ELEVATED("reset; whoami")


def test_verification_lookup(monkeypatch):
    def answer(ip):
        return lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

    monkeypatch.setattr(socket, "getaddrinfo", answer("0.0.0.0"))
    assert dns_switch.verify_filtering() == "filtered"
    monkeypatch.setattr(socket, "getaddrinfo", answer("203.0.113.9"))
    assert dns_switch.verify_filtering() == "not_filtered"

    def no_network(*args):
        raise OSError("no network")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    assert dns_switch.verify_filtering() == "unknown"


def test_status_shows_protected_unprotected_and_vpns(data_dir):
    cloudflare = list(helper.CLOUDFLARE_SERVERS)
    status = dns_switch.read_status(
        [
            adapter(12, "Wi-Fi", WIFI_GUID, servers=cloudflare),
            adapter(15, "Ethernet", LAN_GUID),
            adapter(6, "Surfshark", VPN_GUID, description="WireGuard Tunnel"),
        ]
    )
    assert status.protected == ["Wi-Fi"]
    assert status.unprotected == ["Ethernet"]
    assert status.vpns == ["Surfshark"]
    assert status.on is False  # no backup file


# --- App side: the switch -------------------------------------------------------------------
class Recorder:
    """Fake helper runs + toasts. `answer` is what the next UAC prompt "returns"."""

    def __init__(self, data_dir, answer=dns_switch.OK, verified="filtered", vpns=()):
        self.data_dir, self.answer, self.verified, self.vpns = data_dir, answer, verified, vpns
        self.runs, self.toasts, self.published = [], [], []

    def run_elevated(self, action):
        self.runs.append(action)
        if self.answer == dns_switch.OK:  # behave like the real helper's backup file
            if action == "on":
                write_backup(self.data_dir, {WIFI_GUID: {"name": "Wi-Fi", "ipv4": [], "ipv6": []}})
            else:
                (self.data_dir / helper.BACKUP_FILE).unlink(missing_ok=True)
        return self.answer

    def read_status(self):
        on = helper.read_backup(self.data_dir) is not None
        return dns_switch.ProtectStatus(
            on=on, protected=["Wi-Fi"] if on else [], vpns=list(self.vpns)
        )

    def switch(self):
        return dns_switch.DnsSwitch(
            on_change=self.published.append,
            notify=lambda title, en, hi: self.toasts.append(title),
            run_elevated=self.run_elevated,
            read_status=self.read_status,
            verify=lambda: self.verified,
        )


def test_turning_on_checks_the_filter(data_dir):
    fake = Recorder(data_dir)
    switch = fake.switch()
    assert switch._switch("on") == dns_switch.OK
    assert fake.runs == ["on"]
    assert fake.published[0].busy is True  # "Waiting for Windows permission…"
    assert switch.status.on and switch.status.verified == "filtered"
    assert fake.toasts == []
    assert "malware filter is working" in dns_switch.describe(switch.status)[0]


def test_vpn_or_unfiltered_answers_give_a_warning(data_dir):
    fake = Recorder(data_dir, verified="not_filtered", vpns=["Surfshark"])
    switch = fake.switch()
    switch._switch("on")
    assert fake.toasts == [dns_switch.VPN_WARNING[0]]
    en, hi = dns_switch.describe(switch.status)
    assert "VPN connected: Surfshark" in en and "VPN" in hi


def test_clicking_no_on_uac_changes_nothing(data_dir):
    fake = Recorder(data_dir, answer=dns_switch.CANCELLED)
    switch = fake.switch()
    switch._switch("on")
    assert switch.status.on is False
    assert "clicked No" in dns_switch.describe(switch.status)[0]


def test_switching_off_with_nothing_to_undo_needs_no_uac(data_dir):
    fake = Recorder(data_dir)
    assert fake.switch()._switch("off") == dns_switch.OK
    assert fake.runs == []


def test_quit_restores_the_users_dns(data_dir):
    fake = Recorder(data_dir)
    switch = fake.switch()
    assert switch.restore_on_quit() is None  # off: nothing to do, no prompt
    switch._switch("on")
    assert switch.restore_on_quit() == dns_switch.OK
    assert fake.runs == ["on", "off"]
    assert helper.read_backup(data_dir) is None


def test_pause_turns_off_then_back_on(monkeypatch, data_dir):
    fake = Recorder(data_dir)
    switch = fake.switch()
    switch._switch("on")
    switch._pause()
    assert fake.runs == ["on", "off"]
    assert switch.status.paused_until is not None
    assert "Paused until" in dns_switch.describe(switch.status)[0]
    switch._pause_timer.cancel()  # don't wait 10 minutes: run the timer's job now
    switch._pause_over()
    assert fake.runs == ["on", "off", "on"]
    assert switch.status.on and switch.status.paused_until is None
    assert dns_switch.PAUSE_OVER[0] in fake.toasts


def test_quit_while_paused_cancels_the_timer_without_a_prompt(data_dir):
    fake = Recorder(data_dir)
    switch = fake.switch()
    switch._switch("on")
    switch._pause()
    assert switch.restore_on_quit() is None  # DNS is already the user's own
    assert switch._pause_timer is None
    assert fake.runs == ["on", "off"]


def test_new_connection_is_protected_once(data_dir):
    fake = Recorder(data_dir)
    switch = fake.switch()
    switch._switch("on")
    switch._read_status = lambda: dns_switch.ProtectStatus(
        on=True, protected=["Wi-Fi"], unprotected=["USB Ethernet"]
    )
    switch._network_changed()
    switch._network_changed()  # the same connection again: no second prompt
    assert fake.runs == ["on", "on"]
    assert fake.toasts == [dns_switch.NEW_CONNECTION[0]]


def test_network_changes_are_ignored_while_off(data_dir):
    fake = Recorder(data_dir)
    fake.switch()._network_changed()
    assert fake.runs == []


def test_real_switch_without_fakes_can_never_reach_windows_in_tests(data_dir):
    write_backup(data_dir, {WIFI_GUID: {"name": "Wi-Fi", "ipv4": [], "ipv6": []}})
    switch = dns_switch.DnsSwitch(on_change=lambda s: None, notify=lambda *a: None)
    with pytest.raises(AssertionError, match="must not call the real run_elevated"):
        switch.restore_on_quit()
