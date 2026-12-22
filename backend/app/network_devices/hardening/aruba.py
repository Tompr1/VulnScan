"""
Rules for the HPE Aruba systems. Factory values and choice of the checks from
the CIS benchmark for AOS-CX, the ArubaOS-Switch 16 hardening guide, the
Aruba Instant CLI guide and the Comware command references.
"""
from __future__ import annotations

import re

from app.network_devices.hardening.model import PASSED, Answer, Rule, expected, failed, failed_if, unknown
from app.network_devices.hardening.reading import ArubaConfig as Config
from app.network_devices.masking import MASK_DEFAULT
from app.network_devices.versions import version_key

MAX_IDLE_MINUTES = 30
# An address or a full name, not a word of the command.
_HOST = r"(?=\S*[.:])[\w.:-]+"
# From this release on, AOS-S leaves Telnet and HTTP off (its release notes).
_AOS_S_CLOSED = (16, 11, 7)


def _absent(pattern: str, block: str = ""):
    """Passed when no line says it."""
    return lambda config: failed_if(line.text for line in config.having(pattern, block))


def _present(pattern: str, block: str = ""):
    """Passed when a line says it."""
    return lambda config: expected(config.has(pattern, block))


def _idle(minutes: float | None) -> Answer:
    if minutes is None or 0 < minutes <= MAX_IDLE_MINUTES:
        return PASSED
    return failed(["never closed" if minutes == 0 else f"{minutes:g} minutes"])


def _number(config: Config, pattern: str, block: str = "") -> int | None:
    values = [int(m[1]) for line in config.having(pattern, block) if (m := re.match(pattern, line.text, re.IGNORECASE))]
    return values[-1] if values else None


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
    seconds = _number(config, r"console idle-timeout (\d+)$")
    minutes = _number(config, r"console inactivity-timer (\d+)$")
    return _idle(seconds / 60 if seconds is not None else minutes or 0)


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
    return _idle(_number(config, r"idle-timeout (\d+)", _VTY))


# ── What the systems have in common ─────────────────────────────────────────

def _telnet(check, fix: str) -> Rule:
    return Rule("telnet", "Telnet administration is off", "Telnet administration is enabled", "high",
                "Telnet sends the administrator's password in clear text: whoever listens on the network can sign in to "
                "the device.", fix, check)


def _http(check, fix: str) -> Rule:
    return Rule("http", "Administration is never in clear text", "HTTP administration is enabled", "medium",
                "HTTP sends the administrator's password in clear text.", fix, check)


def _restricted(check, fix: str) -> Rule:
    return Rule("trusted_hosts", "Administration is limited to known addresses", "Any address can reach the administration",
                "medium", "A stolen or guessed password works from anywhere the device can be reached.", fix, check)


def _idle_timeout(check, fix: str) -> Rule:
    return Rule("idle_timeout", f"Idle sessions close within {MAX_IDLE_MINUTES} minutes",
                "Idle administrator sessions stay open too long", "medium",
                "A session left open can be used by whoever passes by the computer.", fix, check)


def _password_policy(check, fix: str) -> Rule:
    return Rule("password_policy", "A password policy applies", "No password policy", "medium",
                "Nothing prevents short or simple administrator passwords.", fix, check)


def _snmp_default(check, fix: str) -> Rule:
    return Rule("snmp_default", "No default SNMP community", "An SNMP community is still 'public' or 'private'", "high",
                "These names are the first ones tried: anyone on the network can read how the device is set up.", fix, check)


def _snmp_write(check, fix: str) -> Rule:
    return Rule("snmp_write", "SNMP cannot change the device", "An SNMP community can change the configuration", "high",
                "The community travels in clear text: whoever reads it on the network can reconfigure the device.", fix, check)


def _snmp_v3(check, fix: str) -> Rule:
    return Rule("snmp_v3", "SNMP only in version 3", "SNMP v1 or v2c is in use", "medium",
                "SNMP v1 and v2c send the community in clear text and encrypt nothing.", fix, check)


def _logs(check, fix: str) -> Rule:
    return Rule("remote_logs", "Logs are sent to another machine", "Logs stay on the device only", "medium",
                "Local logs are short, and an intruder erases them with the rest.", fix, check)


def _time(check, fix: str) -> Rule:
    return Rule("time", "The clock is synchronized", "The clock is not synchronized", "low",
                "Logs with a wrong time cannot be matched with those of other devices.", fix, check)


def _banner(fix: str) -> Rule:
    return Rule("banner", "A warning shows before the sign-in", "No warning before the sign-in", "low",
                "A legal warning helps to act against an intruder.", fix, _present(r"banner motd"))


def _tls(fix: str) -> Rule:
    return Rule("tls", "Web administration in TLS 1.2 or later", "The web administration accepts old TLS versions", "medium",
                "TLS 1.0 and 1.1 have known weaknesses and are withdrawn.", fix,
                _absent(r"(?:web-server )?ssl-protocol .*(?:\ball\b|tlsv1(?:\.1)?(?:\s|$))"))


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
_SNMP_V3_FIX = "Create an SNMPv3 user with authentication and encryption, then remove the communities."

AOS_CX_RULES = (
    _telnet(_absent(r"telnet server vrf "), "no telnet server vrf <vrf>"),
    _restricted(_cx_restricted, "ssh server allow-list\n    ip <administration network>\n    enable\n"
                "(or an access list applied to the control plane, which also covers HTTPS)"),
    _idle_timeout(lambda config: _idle(_number(config, r"timeout (\d+)$", "cli-session")), "cli-session\n    timeout 15"),
    _password_policy(_present("enable$", "password complexity"),
                     "password complexity\n    minimum-length 14\n    enable"),
    Rule("login_attempts", "Accounts lock after failed sign-ins", "Sign-in attempts are not limited", "low",
         "Without a lock, passwords can be tried one after the other.",
         "aaa authentication limit-login-attempts 5 lockout-time 300", _present(r"aaa authentication limit-login-attempts ")),
    _snmp_default(lambda config: failed_if(_cx_snmp(config, r"snmp-server community " + MASK_DEFAULT)),
                  "no snmp-server community <name>, then use SNMPv3."),
    _snmp_write(_cx_snmp_write, "snmp-server community <name>\n    access-level ro"),
    _snmp_v3(_cx_snmp_v2, _SNMP_V3_FIX + "\nsnmp-server snmpv3-only"),
    Rule("ssh_algorithms", "SSH uses current algorithms", "SSH accepts old algorithms", "low",
         "SHA-1, MD5 and CBC encryption are withdrawn from current recommendations.",
         "Remove from 'ssh ciphers', 'ssh macs' and 'ssh key-exchange-algorithms' what contains cbc, md5 or sha1.",
         _absent(r"ssh (?:ciphers|macs|key-exchange-algorithms) .*(?:-cbc|md5|sha1(?:[\s@-]|$))")),
    _logs(_present(r"logging " + _HOST), "logging <address>"),
    _time(_present(r"ntp server |ntp dhcp-enable"), "ntp server <address>\nntp enable"),
    _banner("banner motd ^"),
)

AOS_S_RULES = (
    _telnet(_aos_s_service(r"telnet-server", r"no telnet-server", "show telnet"), "no telnet-server"),
    _http(_aos_s_service(r"web-management plaintext", r"no web-management(?: plaintext)?$", "show web-management"),
          "web-management ssl\nno web-management plaintext"),
    _restricted(_present(r"ip authorized-managers? |management-vlan "),
                "ip authorized-managers <address> <mask> access manager\n(or a management VLAN: management-vlan <id>)"),
    _idle_timeout(_aos_s_idle, "console inactivity-timer 5"),
    _password_policy(_present(r"password (?:complexity|minimum-length|composition) "),
                     "password minimum-length 12\npassword complexity all"),
    _snmp_default(_aos_s_snmp(MASK_DEFAULT), 'no snmp-server community "public", then use SNMPv3.'),
    _snmp_write(_aos_s_snmp(r"\bunrestricted"), "snmp-server community <name> operator restricted"),
    _snmp_v3(_aos_s_snmp_v2, "snmpv3 enable\nsnmpv3 only"),
    Rule("tftp", "TFTP is off", "The TFTP server is on", "low",
         "TFTP asks for no password and encrypts nothing.", "ip ssh filetransfer (this turns TFTP off)",
         _present(r"no tftp server|ip ssh filetransfer")),
    _logs(_present(r"logging " + _HOST), "logging <address>"),
    _time(_present(r"s?ntp (?:server|unicast)|timesync "), "timesync ntp\nntp server <address>\nntp enable"),
    _banner("banner motd ^"),
)

_CONTROLLER = (
    _snmp_default(_absent(r"snmp-server community \"?" + MASK_DEFAULT), "no snmp-server community <name>, then use SNMPv3."),
    _snmp_v3(_absent(r"snmp-server community "), _SNMP_V3_FIX),
    _idle_timeout(lambda config: _idle(_number(config, r"loginsession timeout (\d+)$")), "loginsession timeout 15"),
    *_WIFI,
)

ARUBAOS_RULES = (
    _telnet(_absent(r"telnet (?:cli|soe)"), "no telnet cli"),
    _password_policy(_present("enable$", "aaa password-policy mgmt"),
                     "aaa password-policy mgmt\n    password-min-length 14\n    enable"),
    _tls("web-server profile\n    ssl-protocol tlsv1.2"),
    _logs(_present(r"logging " + _HOST), "logging <address>"),
    _time(_present(r"ntp server "), "ntp server <address>"),
    _banner("banner motd ^"),
    *_CONTROLLER,
)

ARUBA_INSTANT_RULES = (
    _telnet(_absent(r"telnet-server"), "no telnet-server"),
    _restricted(_present(r"restricted-mgmt-access "), "restricted-mgmt-access <network> <mask>"),
    Rule("password_storage", "Administrator passwords are hashed", "Administrator passwords are stored in a reversible form",
         "medium", "Whoever gets a copy of the configuration can find the passwords again.", "hash-mgmt-password",
         _present(r"hash-mgmt-password")),
    _tls("web-server\n    ssl-protocol tlsv1.2"),
    _logs(_present(r"syslog-server (?!0\.0\.0\.0)"), "syslog-server <address>"),
    *_CONTROLLER,
)

COMWARE_RULES = (
    _telnet(_absent(r"telnet server enable"), "undo telnet server enable"),
    _http(_absent(r"ip http enable"), "undo ip http enable\nip https enable"),
    Rule("remote_authentication", "Remote sessions ask for a password", "Remote sessions open without a password", "critical",
         "Whoever reaches the device controls it.", "line vty 0 63\n authentication-mode scheme",
         _absent(r"authentication-mode none", _VTY)),
    Rule("ftp", "The FTP server is off", "The FTP server is on", "medium",
         "FTP sends the password and the files in clear text.", "undo ftp server enable (use SFTP)", _absent(r"ftp server enable")),
    _restricted(lambda config: expected(config.has(r"(?:ipv6 )?acl .*inbound", _VTY) or config.has(r"ssh server (?:ipv6 )?acl ")),
                "ssh server acl <number of an access list with the administration network>"),
    _idle_timeout(_comware_idle, "line vty 0 63\n idle-timeout 10"),
    _password_policy(_present(r"password-control enable"), "password-control enable\npassword-control length 14"),
    _snmp_default(_absent(r"snmp-agent community .*" + MASK_DEFAULT), "undo snmp-agent community <name>, then use SNMPv3."),
    _snmp_write(_absent(r"snmp-agent community write "), "undo snmp-agent community write <name>"),
    _snmp_v3(_comware_snmp_v2, _SNMP_V3_FIX + "\nsnmp-agent sys-info version v3"),
    _logs(_present(r"info-center loghost "), "info-center loghost <address>"),
    _time(_present(r"ntp-service (?:ipv6 )?unicast-server |sntp unicast-server "), "ntp-service unicast-server <address>"),
)
