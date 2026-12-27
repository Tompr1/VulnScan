"""
Rules for Cisco IOS, IOS XE, NX-OS and ASA. Factory values from Cisco's command
references and security advisories, choice of the checks from the CIS
benchmarks for these systems. Where the factory value changed from one release
or model to another and the configuration is silent, the answer is "unknown".
"""
from __future__ import annotations

import re

from app.network_devices.hardening import common
from app.network_devices.hardening.common import absent, idle, number, present
from app.network_devices.hardening.model import PASSED, Answer, Rule, expected, failed, failed_if, unknown
from app.network_devices.hardening.reading import LineConfig as Config
from app.network_devices.masking import MASK_DEFAULT
from app.network_devices.versions import cisco_key

_COMMUNITY = r"snmp-server community (?:\d )?"
_NO_LINES = "the configuration shows no remote access line (line vty)"

_WEAK_CIPHER = re.compile(r"(?:encr|encryption|protocol esp encryption) .*\b(?:3?des|null)\b"
                          r"|(?:hash|integrity|prf|protocol esp integrity) .*\bmd5\b|group .*\b[125]\b")
_WEAK_TRANSFORM = re.compile(r"\besp-(?:3?des|null|md5(?:-hmac)?)\b")


def _weak_vpn(config: Config) -> list[str]:
    """Negotiation policies, and the transform sets a tunnel uses."""
    weak = [block for block, lines in config.blocks(r"crypto (?:isakmp policy|ikev1 policy|ikev2 (?:policy|proposal)) ").items()
            if any(_WEAK_CIPHER.match(line) for line in lines)]
    used = " ".join(line.text for line in config.lines if re.search(r"\bset (?:ikev[12] )?(?:transform-set|ipsec-proposal) ", line.text))
    names = set(used.split())
    for line in config.having(r"crypto ipsec (?:ikev1 )?transform-set "):
        name = line.text.split("transform-set ", 1)[1].split()[0]
        if name in names and _WEAK_TRANSFORM.search(line.text):
            weak.append(f"transform-set {name}")
    weak += [block for block, lines in config.blocks(r"crypto ipsec ikev2 ipsec-proposal ").items()
             if block.split()[-1] in names and any(_WEAK_CIPHER.match(line) for line in lines)]
    return weak


# ── IOS and IOS XE ──────────────────────────────────────────────────────────

def _vty(config: Config) -> dict[str, list[str]]:
    """The remote access lines, but those closed to every protocol."""
    return {block: lines for block, lines in config.blocks(r"line vty ").items() if "transport input none" not in lines}


def _ios_telnet(config: Config) -> Answer:
    lines = config.blocks(r"line vty ")
    allowed = {block: next((line for line in inner if line.startswith("transport input ")), None) for block, inner in lines.items()}
    open_ = [block for block, line in allowed.items() if line and re.search(r" (?:telnet|all)\b", line)]
    if open_:
        return failed(open_)
    if not lines or None in allowed.values():
        return unknown("the default depends on the model and release: check 'transport input' with 'show line vty 0'"
                       if lines else _NO_LINES)
    return PASSED


def _ios_http(config: Config) -> Answer:
    if config.has(r"ip http server"):
        return failed()
    return PASSED if config.has(r"no ip http server") else unknown("the configuration does not say: check with 'show ip http server status'")


def _ios_restricted(config: Config) -> Answer:
    if not config.has(r"line vty "):
        return unknown(_NO_LINES)
    open_ = [block for block, lines in _vty(config).items() if not any(re.match(r"(?:ipv6 )?access-class ", line) for line in lines)]
    if config.has(r"ip http (?:secure-)?server") and not config.has(r"ip http access-class "):
        open_.append("web administration")
    return failed_if(open_)


def _ios_idle(config: Config) -> Answer:
    if not config.has(r"line vty "):
        return unknown(_NO_LINES)
    places = []
    for block, lines in _vty(config).items():
        for line in lines:
            if line == "no exec-timeout":
                minutes = 0.0
            elif found := re.match(r"exec-timeout (\d+)(?: (\d+))?$", line):
                minutes = int(found[1]) + int(found[2] or 0) / 60
            else:
                continue  # 10 minutes when nothing is said
            places += [f"{block}: {place}" for place in idle(minutes).places]
    return failed_if(places)


def _ios_authentication(config: Config) -> Answer:
    if not config.has(r"line vty "):
        return unknown(_NO_LINES)
    lines = _vty(config)
    if not config.has(r"aaa new-model"):
        return failed_if(block for block, inner in lines.items() if "no login" in inner)
    # Method lists that let anyone in without asking anything.
    free = {line.text.split()[3] for line in config.having(r"aaa authentication login \S+ none$")}
    return failed_if(block for block, inner in lines.items()
                     if next((line.split()[2] for line in inner if line.startswith("login authentication ")), "default") in free)


def _ios_passwords(config: Config) -> Answer:
    # Type 4 is a hash, computed wrongly: Cisco withdrew it.
    accounts = config.having(r"username \S+ .*\b(?:password|secret 4) ")
    return failed_if([*(" ".join(line.text.split()[:2]) for line in accounts),
                      *("enable password" for _ in config.having(r"enable (?:password|secret 4) "))])


def _smart_install(config: Config) -> Answer:
    if config.has(r"no vstack"):
        return PASSED
    if config.has(r"vstack "):
        return failed()
    return unknown("it is on by default on some Catalyst switches and does not show: check with 'show vstack config'")


def _ios_ssh(config: Config) -> Answer:
    if config.has(r"ip ssh version 2"):
        return PASSED
    key = cisco_key(config.version)
    if key is not None and (17, 10) <= key:
        return PASSED  # version 1 is gone since IOS XE 17.10
    return failed()


_IOS_COMMON = (
    common.telnet(_ios_telnet, "line vty 0 15\n transport input ssh"),
    common.http(_ios_http, "no ip http server\n(and no ip http secure-server when nobody uses the web administration)"),
    common.remote_authentication(_ios_authentication, "aaa new-model\naaa authentication login default local"),
    common.restricted(_ios_restricted, "ip access-list standard ADMIN\n permit <administration network>\nline vty 0 15\n access-class ADMIN in\n"
                                       "ip http access-class ipv4 ADMIN\n(older releases: ip http access-class <number>)"),
    common.idle_timeout(_ios_idle, "line vty 0 15\n exec-timeout 10 0"),
    common.password_storage(_ios_passwords, "username <name> algorithm-type scrypt secret <password>\nenable algorithm-type scrypt "
                                            "secret <password>\nno enable password"),
    common.password_policy(present(r"security passwords min-length |aaa common-criteria policy "), "security passwords min-length 14"),
    Rule("password_encryption", "Stored keys do not show in clear text", "Stored keys show in clear text", "low",
         "Keys and line passwords can be read over the shoulder, or in a copy of the configuration.", "service password-encryption",
         present(r"service password-encryption")),
    common.login_attempts(present(r"login block-for |aaa local authentication attempts max-fail "), "login block-for 120 attempts 5 within 60"),
    Rule("ssh_version", "SSH only in version 2", "SSH version 1 is accepted", "medium",
         "Version 1 of SSH can be decrypted. Without a setting, the device accepts both.", "ip ssh version 2", _ios_ssh),
    common.snmp_default(absent(_COMMUNITY + MASK_DEFAULT), "no snmp-server community <name>, then use SNMPv3."),
    common.snmp_write(absent(_COMMUNITY + r"\S+ (?:view \S+ )?RW(?:\s|$)"), "snmp-server community <name> RO <access list>"),
    common.snmp_v3(absent(_COMMUNITY), common.SNMP_V3_FIX),
    common.vpn_ciphers(lambda config: failed_if(_weak_vpn(config)),
                       "On both ends of the tunnel: AES-256, SHA-256 or better, group 14 or higher (19, 20, 21)."),
    common.logs(present(r"logging (?:host \S|(?:ipv6 )?" + common.HOST + ")"), "logging host <address>"),
    common.time(present(r"s?ntp (?:server|peer) "), "ntp server <address>"),
    common.banner(present(r"banner (?:login|motd)"), "banner login ^C <text> ^C"),
)
_SMART_INSTALL = Rule(
    "smart_install", "Smart Install is off", "Smart Install is on", "high",
    "Smart Install asks for no password: whoever reaches port 4786 can copy or replace the configuration. It is attacked "
    "on the Internet.", "no vstack", _smart_install)
IOS_RULES = (*_IOS_COMMON, _SMART_INSTALL)


def _ios_xe_smart_install(config: Config) -> Answer:
    key = cisco_key(config.version)
    # The switches that have it stop before release 17.
    return PASSED if key is not None and key >= (17,) else _smart_install(config)


IOS_XE_RULES = (*_IOS_COMMON, Rule(
    _SMART_INSTALL.id, _SMART_INSTALL.name, _SMART_INSTALL.gap, _SMART_INSTALL.severity, _SMART_INSTALL.why, _SMART_INSTALL.fix,
    _ios_xe_smart_install))


# ── NX-OS ───────────────────────────────────────────────────────────────────

def _nxos_http(config: Config) -> Answer:
    if config.has(r"nxapi http port "):
        return failed()
    if config.has(r"feature nxapi") and not config.has(r"no nxapi http|nxapi https port "):
        return unknown("the ports of NX-API are not shown: check with 'show nxapi'")
    return PASSED


def _nxos_restricted(config: Config) -> Answer:
    return expected(config.has(r"(?:ip |ipv6 )?access-class ", r"line vty") or config.has(r"ip access-group ", r"interface mgmt0"))


def _nxos_idle(config: Config) -> Answer:
    # Never closed when nothing is said.
    return idle(number(config, r"exec-timeout (\d+)", r"line vty") or number(config, r"ssh idle-timeout (\d+)") or 0)


NXOS_RULES = (
    common.telnet(absent(r"feature telnet"), "no feature telnet"),
    common.http(_nxos_http, "no nxapi http\nnxapi https port 443"),
    common.restricted(_nxos_restricted, "ip access-list ADMIN\n  permit ip <administration network> any\nline vty\n  access-class ADMIN in"),
    common.idle_timeout(_nxos_idle, "line vty\n  exec-timeout 10"),
    common.password_policy(absent(r"no password strength-check"), "password strength-check"),
    common.login_attempts(present(r"login block-for |aaa authentication rejected "), "login block-for 120 attempts 5 within 60"),
    common.snmp_default(absent(_COMMUNITY + MASK_DEFAULT), "no snmp-server community <name>, then use SNMPv3."),
    common.snmp_write(absent(_COMMUNITY + r"\S+ (?:rw|group (?:network|vdc)-admin)(?:\s|$)"),
                      "snmp-server community <name> group network-operator"),
    common.snmp_v3(absent(_COMMUNITY), common.SNMP_V3_FIX),
    common.logs(present(r"logging server "), "logging server <address>"),
    common.time(present(r"ntp (?:server|peer) |feature ptp"), "ntp server <address>"),
)


# ── ASA ─────────────────────────────────────────────────────────────────────

_ANYWHERE = r"(?:0\.0\.0\.0 0\.0\.0\.0|::/0) "


def _asa_open(config: Config, only: set[str] | None = None) -> list[str]:
    """The administration services open to every address, on some interfaces."""
    return [line.text for line in config.having(rf"(?:ssh|http|telnet) {_ANYWHERE}\S")
            if only is None or line.text.split()[-1] in only]


def _asa_outside(config: Config) -> set[str]:
    """The interfaces the device trusts least: the Internet side."""
    found = set()
    for lines in config.blocks(r"interface ").values():
        name = next((line.split()[1] for line in lines if line.startswith("nameif ")), None)
        if name and "security-level 0" in lines:
            found.add(name)
    return found


def _asa_accounts(config: Config) -> Answer:
    services = ["ssh"] if config.has(r"ssh (?:\d+\.|\S*:)") else []
    services += ["http"] if config.has(r"http server enable") else []
    return failed_if(service for service in services if not config.has(rf"aaa authentication {service} console "))


def _asa_idle(config: Config) -> Answer:
    # 5 minutes over SSH and 20 on the web when nothing is said.
    minutes = {"SSH": number(config, r"ssh timeout (\d+)"), "Web": number(config, r"http server idle-timeout (\d+)")}
    return failed_if(f"{service}: {place}" for service, value in minutes.items() for place in idle(value).places)


def _asa_snmp_default(config: Config) -> Answer:
    if config.has(r"snmp-server .*" + MASK_DEFAULT):
        return failed()
    return unknown("the device hides the name of its communities") if config.has(r"snmp-server (?:community|host .* community) ") else PASSED


def _asa_tls(config: Config) -> Answer:
    if config.has(r"ssl server-version (?:any|sslv3|tlsv1(?:\.1)?(?:-only)?(?:\s|$))"):
        return failed()
    if config.has(r"ssl server-version tlsv1\.[23]"):
        return PASSED
    return unknown("the default depends on the release: check with 'show ssl'")


def _asa_aggressive(config: Config) -> Answer:
    # On when nothing is said.
    listening = config.has(r"crypto (?:ikev1|isakmp) enable ")
    return expected(not listening or config.has(r"crypto (?:ikev1|isakmp) am-disable"))


def _asa_policy_open(config: Config) -> Answer:
    outside, places = _asa_outside(config), []
    for line in config.having(r"access-group \S+ (?:in interface \S+|global)"):
        name, target = line.text.split()[1], line.text.split()[-1]
        if target != "global" and target not in outside:
            continue
        anyone = r"(?:any[46]?|0\.0\.0\.0 0\.0\.0\.0)"
        if any(not rule.text.endswith(" inactive")
               for rule in config.having(rf"access-list {re.escape(name)} (?:extended )?permit ip {anyone} {anyone}(?:\s|$)")):
            places.append(f"access-list {name}")
    return failed_if(places)


ASA_RULES = (
    common.telnet(absent(r"telnet (?!timeout )\S+ \S+"), "no telnet <address> <mask> <interface>"),
    Rule("wan_administration", "No administration from the Internet", "The device can be administered from the Internet", "high",
         "The sign-in page of a firewall is attacked all day long, and its flaws are used within days.",
         "no ssh 0.0.0.0 0.0.0.0 outside\nno http 0.0.0.0 0.0.0.0 outside\n(then allow the addresses needed, or go through the VPN)",
         lambda config: failed_if(_asa_open(config, _asa_outside(config)))),
    common.restricted(lambda config: failed_if(_asa_open(config)), "ssh <administration network> <mask> <interface>\n"
                                                                   "http <administration network> <mask> <interface>"),
    Rule("named_accounts", "Administrators sign in with their own account", "The administration opens without a named account", "medium",
         "With one password for everyone, nobody knows who did what, and it stays valid when someone leaves.",
         "aaa authentication ssh console LOCAL\naaa authentication http console LOCAL", _asa_accounts),
    common.idle_timeout(_asa_idle, "ssh timeout 10\nhttp server idle-timeout 10"),
    common.password_policy(present(r"password-policy minimum-length "), "password-policy minimum-length 14"),
    common.login_attempts(present(r"aaa local authentication attempts max-fail "), "aaa local authentication attempts max-fail 5"),
    common.snmp_default(_asa_snmp_default, "no snmp-server community, then use SNMPv3."),
    common.snmp_v3(absent(r"snmp-server host (?!.*\bversion 3\b)"), common.SNMP_V3_FIX),
    common.tls(_asa_tls, "ssl server-version tlsv1.2"),
    Rule("policy_open", "No policy opens everything from outside", "A policy lets every service in from the Internet", "high",
         "The access list applied to the Internet side allows any address to reach any other: the firewall no longer filters.",
         "Replace 'permit ip any any' with the addresses and services needed.", _asa_policy_open),
    common.vpn_ciphers(lambda config: failed_if(_weak_vpn(config) if config.has(r"crypto (?:ikev[12]|isakmp) enable ") else ()),
                       "On both ends of the tunnel: AES-256, SHA-256 or better, group 14 or higher (19, 20, 21)."),
    Rule("vpn_aggressive", "No VPN in aggressive mode", "A VPN accepts IKEv1 in aggressive mode", "medium",
         "This mode gives anyone who asks what is needed to guess the shared key offline.",
         "crypto ikev1 am-disable\n(remote access with the old IPsec client needs this mode: move it to IKEv2 first)", _asa_aggressive),
    common.logs(lambda config: expected(config.has(r"logging enable") and config.has(r"logging host ")),
                "logging enable\nlogging trap informational\nlogging host <interface> <address>"),
    common.time(present(r"ntp server "), "ntp server <address>"),
    common.banner(present(r"banner (?:login|motd|asdm)"), "banner login <text>"),
)
