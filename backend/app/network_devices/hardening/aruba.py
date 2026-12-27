"""
Rules for the HPE Aruba systems. Factory values and choice of the checks from
the CIS benchmark for AOS-CX, the ArubaOS-Switch 16 hardening guide, the
Aruba Instant CLI guide and the Comware command references.
"""
from __future__ import annotations

import re

from app.network_devices.hardening import common
from app.network_devices.hardening.model import PASSED, Answer, Rule, expected, failed, failed_if, unknown
from app.network_devices.hardening.reading import ArubaConfig as Config
from app.network_devices.masking import MASK_DEFAULT
from app.network_devices.versions import version_key

_OLD_TLS = r"(?:web-server )?ssl-protocol .*(?:\ball\b|tlsv1(?:\.1)?(?:\s|$))"
# From this release on, AOS-S leaves Telnet and HTTP off (its release notes).
_AOS_S_CLOSED = (16, 11, 7)


# ── AOS-CX ──────────────────────────────────────────────────────────────────

def _cx_snmp(config: Config, pattern: str) -> list[str]:
    # The agent answers on the VRFs it is given only.
    return [line.text for line in config.having(pattern)] if config.has(r"snmp-server vrf ") else []


def _cx_snmp_write(config: Config) -> Answer:
    if not config.has(r"snmp-server vrf "):
        return PASSED
    return failed_if(block for block, lines in config.blocks(r"snmp-server community ").items() if "access-level rw" in lines)


def _cx_snmp_v2(config: Config) -> Answer:
    return PASSED if config.has(r"snmp-server snmpv3-only") else failed_if(_cx_snmp(config, r"snmp-server community "))


def _cx_restricted(config: Config) -> Answer:
    services = config.having(r"(?:ssh|https)-?\s?server vrf ")
    if services and all(line.text.endswith(" vrf mgmt") for line in services):
        return PASSED  # on the management port only
    return expected(config.has("enable$", "ssh server allow-list") or config.has(r"apply access-list .*control-plane"))


# ── AOS-S ───────────────────────────────────────────────────────────────────

def _aos_s_service(on: str, off: str, command: str):
    def check(config: Config) -> Answer:
        if config.has(off):
            return PASSED
        if config.has(on):
            return failed()
        version = version_key(config.version)
        if version is not None and version < _AOS_S_CLOSED:
            return failed(["on by default in this version"])
        return unknown(f"the configuration does not say: check with '{command}'")

    return check


def _aos_s_idle(config: Config) -> Answer:
    seconds = common.number(config, r"console idle-timeout (\d+)$")
    minutes = common.number(config, r"console inactivity-timer (\d+)$")
    return common.idle(seconds / 60 if seconds is not None else minutes or 0)


def _aos_s_snmp(pattern: str):
    return lambda config: failed_if(line.text for line in config.having(r"snmp-server community .*" + pattern))


def _aos_s_snmp_v2(config: Config) -> Answer:
    return PASSED if config.has(r"snmpv3 only") else failed_if(line.text for line in config.having(r"snmp-server community "))


# ── Wi-Fi ───────────────────────────────────────────────────────────────────

def _networks(config: Config, wanted) -> Answer:
    def mode(lines: list[str]) -> str:
        return next((line.split(" ", 1)[1] for line in lines if line.startswith("opmode ")), "")

    return failed_if(name for name, lines in config.blocks(r"wlan ssid-profile ").items()
                     if "disable" not in lines and wanted(mode(lines)))


# ── Comware ─────────────────────────────────────────────────────────────────

_VTY = r"(?:user-interface|line|user-interface class|line class) vty"


def _comware_snmp_v2(config: Config) -> Answer:
    versions = config.having(r"snmp-agent sys-info version ")
    if versions and all(re.search(r"version v3$", line.text) for line in versions):
        return PASSED
    return failed_if(line.text for line in config.having(r"snmp-agent community "))


def _comware_idle(config: Config) -> Answer:
    return common.idle(common.number(config, r"idle-timeout (\d+)", _VTY))


_WIFI = (
    Rule("wifi_encryption", "Wi-Fi networks use current encryption", "A Wi-Fi network uses WEP or TKIP", "high",
         "These encryptions can be broken in minutes by anyone in range.",
         "Set the network to WPA3, or to WPA2 with AES: opmode wpa3-sae-aes, or opmode wpa2-psk-aes.",
         lambda config: _networks(config, lambda mode: re.search(r"\bwep\b|-wep|wep-|tkip", mode))),
    Rule("wifi_open", "Wi-Fi networks are encrypted", "A Wi-Fi network is open", "low",
         "Everything sent on it can be read by anyone in range. Expected for some guest networks: Enhanced Open then "
         "encrypts without a password.",
         "Set opmode enhanced-open for guests, WPA2 or WPA3 for the others.",
         lambda config: _networks(config, lambda mode: mode == "opensystem")),
)

AOS_CX_RULES = (
    common.telnet(common.absent(r"telnet server vrf "), "no telnet server vrf <vrf>"),
    common.restricted(_cx_restricted, "ssh server allow-list\n    ip <administration network>\n    enable\n"
                "(or an access list applied to the control plane, which also covers HTTPS)"),
    common.idle_timeout(lambda config: common.idle(common.number(config, r"timeout (\d+)$", "cli-session")), "cli-session\n    timeout 15"),
    common.password_policy(common.present("enable$", "password complexity"),
                     "password complexity\n    minimum-length 14\n    enable"),
    common.login_attempts(common.present(r"aaa authentication limit-login-attempts "),
                    "aaa authentication limit-login-attempts 5 lockout-time 300"),
    common.snmp_default(lambda config: failed_if(_cx_snmp(config, r"snmp-server community " + MASK_DEFAULT)),
                  "no snmp-server community <name>, then use SNMPv3."),
    common.snmp_write(_cx_snmp_write, "snmp-server community <name>\n    access-level ro"),
    common.snmp_v3(_cx_snmp_v2, common.SNMP_V3_FIX + "\nsnmp-server snmpv3-only"),
    Rule("ssh_algorithms", "SSH uses current algorithms", "SSH accepts old algorithms", "low",
         "SHA-1, MD5 and CBC encryption are withdrawn from current recommendations.",
         "Remove from 'ssh ciphers', 'ssh macs' and 'ssh key-exchange-algorithms' what contains cbc, md5 or sha1.",
         common.absent(r"ssh (?:ciphers|macs|key-exchange-algorithms) .*(?:-cbc|md5|sha1(?:[\s@-]|$))")),
    common.logs(common.present(r"logging " + common.HOST), "logging <address>"),
    common.time(common.present(r"ntp server |ntp dhcp-enable"), "ntp server <address>\nntp enable"),
    common.banner(common.present(r"banner motd"), "banner motd ^"),
)

AOS_S_RULES = (
    common.telnet(_aos_s_service(r"telnet-server", r"no telnet-server", "show telnet"), "no telnet-server"),
    common.http(_aos_s_service(r"web-management plaintext", r"no web-management(?: plaintext)?$", "show web-management"),
          "web-management ssl\nno web-management plaintext"),
    common.restricted(common.present(r"ip authorized-managers? |management-vlan "),
                "ip authorized-managers <address> <mask> access manager\n(or a management VLAN: management-vlan <id>)"),
    common.idle_timeout(_aos_s_idle, "console inactivity-timer 5"),
    common.password_policy(common.present(r"password (?:complexity|minimum-length|composition) "),
                     "password minimum-length 12\npassword complexity all"),
    common.snmp_default(_aos_s_snmp(MASK_DEFAULT), 'no snmp-server community "public", then use SNMPv3.'),
    common.snmp_write(_aos_s_snmp(r"\bunrestricted"), "snmp-server community <name> operator restricted"),
    common.snmp_v3(_aos_s_snmp_v2, "snmpv3 enable\nsnmpv3 only"),
    Rule("tftp", "TFTP is off", "The TFTP server is on", "low",
         "TFTP asks for no password and encrypts nothing.", "ip ssh filetransfer (this turns TFTP off)",
         common.present(r"no tftp server|ip ssh filetransfer")),
    common.logs(common.present(r"logging " + common.HOST), "logging <address>"),
    common.time(common.present(r"s?ntp (?:server|unicast)|timesync "), "timesync ntp\nntp server <address>\nntp enable"),
    common.banner(common.present(r"banner motd"), "banner motd ^"),
)

_CONTROLLER = (
    common.snmp_default(common.absent(r"snmp-server community \"?" + MASK_DEFAULT), "no snmp-server community <name>, then use SNMPv3."),
    common.snmp_v3(common.absent(r"snmp-server community "), common.SNMP_V3_FIX),
    common.idle_timeout(lambda config: common.idle(common.number(config, r"loginsession timeout (\d+)$")), "loginsession timeout 15"),
    *_WIFI,
)

ARUBAOS_RULES = (
    common.telnet(common.absent(r"telnet (?:cli|soe)"), "no telnet cli"),
    common.password_policy(common.present("enable$", "aaa password-policy mgmt"),
                     "aaa password-policy mgmt\n    password-min-length 14\n    enable"),
    common.tls(common.absent(_OLD_TLS), "web-server profile\n    ssl-protocol tlsv1.2"),
    common.logs(common.present(r"logging " + common.HOST), "logging <address>"),
    common.time(common.present(r"ntp server "), "ntp server <address>"),
    common.banner(common.present(r"banner motd"), "banner motd ^"),
    *_CONTROLLER,
)

ARUBA_INSTANT_RULES = (
    common.telnet(common.absent(r"telnet-server"), "no telnet-server"),
    common.restricted(common.present(r"restricted-mgmt-access "), "restricted-mgmt-access <network> <mask>"),
    common.password_storage(common.present(r"hash-mgmt-password"), "hash-mgmt-password"),
    common.tls(common.absent(_OLD_TLS), "web-server\n    ssl-protocol tlsv1.2"),
    common.logs(common.present(r"syslog-server (?!0\.0\.0\.0)"), "syslog-server <address>"),
    *_CONTROLLER,
)

COMWARE_RULES = (
    common.telnet(common.absent(r"telnet server enable"), "undo telnet server enable"),
    common.http(common.absent(r"ip http enable"), "undo ip http enable\nip https enable"),
    common.remote_authentication(common.absent(r"authentication-mode none", _VTY), "line vty 0 63\n authentication-mode scheme"),
    Rule("ftp", "The FTP server is off", "The FTP server is on", "medium",
         "FTP sends the password and the files in clear text.", "undo ftp server enable (use SFTP)", common.absent(r"ftp server enable")),
    common.restricted(lambda config: expected(config.has(r"(?:ipv6 )?acl .*inbound", _VTY) or config.has(r"ssh server (?:ipv6 )?acl ")),
                "ssh server acl <number of an access list with the administration network>"),
    common.idle_timeout(_comware_idle, "line vty 0 63\n idle-timeout 10"),
    common.password_policy(common.present(r"password-control enable"), "password-control enable\npassword-control length 14"),
    common.snmp_default(common.absent(r"snmp-agent community .*" + MASK_DEFAULT), "undo snmp-agent community <name>, then use SNMPv3."),
    common.snmp_write(common.absent(r"snmp-agent community write "), "undo snmp-agent community write <name>"),
    common.snmp_v3(_comware_snmp_v2, common.SNMP_V3_FIX + "\nsnmp-agent sys-info version v3"),
    common.logs(common.present(r"info-center loghost "), "info-center loghost <address>"),
    common.time(common.present(r"ntp-service (?:ipv6 )?unicast-server |sntp unicast-server "), "ntp-service unicast-server <address>"),
)
