"""
The rules several vendors have in common, and what checks them: what is
expected and why is the same, the settings and the commands are not. A rule
keeps one id everywhere.
"""
from __future__ import annotations

import re

from app.network_devices.hardening.model import PASSED, Answer, Rule, expected, failed, failed_if
from app.network_devices.hardening.reading import LineConfig

MAX_IDLE_MINUTES = 30
# An address or a full name, not a word of the command.
HOST = r"(?=\S*[.:])[\w.:-]+"
SNMP_V3_FIX = "Create an SNMPv3 user with authentication and encryption, then remove the communities."


def absent(pattern: str, block: str = ""):
    """Passed when no line says it."""
    return lambda config: failed_if(line.text for line in config.having(pattern, block))


def present(pattern: str, block: str = ""):
    """Passed when a line says it."""
    return lambda config: expected(config.has(pattern, block))


def idle(minutes: float | None) -> Answer:
    if minutes is None or 0 < minutes <= MAX_IDLE_MINUTES:
        return PASSED
    return failed(["never closed" if minutes == 0 else f"{minutes:g} minutes"])


def number(config: LineConfig, pattern: str, block: str = "") -> int | None:
    values = [int(m[1]) for line in config.having(pattern, block) if (m := re.match(pattern, line.text, re.IGNORECASE))]
    return values[-1] if values else None


# ── Rules ───────────────────────────────────────────────────────────────────

def telnet(check, fix: str) -> Rule:
    return Rule("telnet", "Telnet administration is off", "Telnet administration is enabled", "high",
                "Telnet sends the administrator's password in clear text: whoever listens on the network can sign in to "
                "the device.", fix, check)


def http(check, fix: str) -> Rule:
    return Rule("http", "Administration is never in clear text", "HTTP administration is enabled", "medium",
                "HTTP sends the administrator's password in clear text.", fix, check)


def restricted(check, fix: str) -> Rule:
    return Rule("trusted_hosts", "Administration is limited to known addresses", "Any address can reach the administration",
                "medium", "A stolen or guessed password works from anywhere the device can be reached.", fix, check)


def idle_timeout(check, fix: str) -> Rule:
    return Rule("idle_timeout", f"Idle sessions close within {MAX_IDLE_MINUTES} minutes",
                "Idle administrator sessions stay open too long", "medium",
                "A session left open can be used by whoever passes by the computer.", fix, check)


def password_policy(check, fix: str) -> Rule:
    return Rule("password_policy", "A password policy applies", "No password policy", "medium",
                "Nothing prevents short or simple administrator passwords.", fix, check)


def snmp_default(check, fix: str) -> Rule:
    return Rule("snmp_default", "No default SNMP community", "An SNMP community is still 'public' or 'private'", "high",
                "These names are the first ones tried: anyone on the network can read how the device is set up.", fix, check)


def snmp_write(check, fix: str) -> Rule:
    return Rule("snmp_write", "SNMP cannot change the device", "An SNMP community can change the configuration", "high",
                "The community travels in clear text: whoever reads it on the network can reconfigure the device.", fix, check)


def snmp_v3(check, fix: str) -> Rule:
    return Rule("snmp_v3", "SNMP only in version 3", "SNMP v1 or v2c is in use", "medium",
                "SNMP v1 and v2c send the community in clear text and encrypt nothing.", fix, check)


def logs(check, fix: str) -> Rule:
    return Rule("remote_logs", "Logs are sent to another machine", "Logs stay on the device only", "medium",
                "Local logs are short, and an intruder erases them with the rest.", fix, check)


def time(check, fix: str) -> Rule:
    return Rule("time", "The clock is synchronized", "The clock is not synchronized", "low",
                "Logs with a wrong time cannot be matched with those of other devices.", fix, check)


def banner(check, fix: str) -> Rule:
    return Rule("banner", "A warning shows before the sign-in", "No warning before the sign-in", "low",
                "A legal warning helps to act against an intruder.", fix, check)


def tls(check, fix: str) -> Rule:
    return Rule("tls", "Web administration in TLS 1.2 or later", "The web administration accepts old TLS versions", "medium",
                "TLS 1.0 and 1.1 have known weaknesses and are withdrawn.", fix, check)


def remote_authentication(check, fix: str) -> Rule:
    return Rule("remote_authentication", "Remote sessions ask for a password", "Remote sessions open without a password",
                "critical", "Whoever reaches the device controls it.", fix, check)


def login_attempts(check, fix: str) -> Rule:
    return Rule("login_attempts", "Accounts lock after failed sign-ins", "Sign-in attempts are not limited", "low",
                "Without a lock, passwords can be tried one after the other.", fix, check)


def password_storage(check, fix: str) -> Rule:
    return Rule("password_storage", "Administrator passwords are hashed",
                "Administrator passwords are stored in a reversible form", "medium",
                "Whoever gets a copy of the configuration can find the passwords again.", fix, check)


def vpn_ciphers(check, fix: str) -> Rule:
    return Rule("vpn_ciphers", "VPN tunnels use current encryption", "VPN tunnels accept weak encryption", "medium",
                "DES, 3DES, MD5 and the Diffie-Hellman groups 1, 2 and 5 can be broken, or soon will be.", fix, check)
