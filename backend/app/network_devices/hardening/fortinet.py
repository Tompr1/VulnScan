"""
Rules for FortiOS and FortiSwitchOS. Factory values from the CLI references
of FortiOS (6.4 to 7.6) and FortiSwitchOS; choice of the checks after the CIS
benchmark for FortiGate.
"""
from __future__ import annotations

from collections.abc import Iterator

from app.network_devices.hardening.model import Answer, Rule, expected, failed_if, unknown
from app.network_devices.hardening.reading import Block, FortinetConfig as Config
from app.network_devices.masking import MASK_DEFAULT

MAX_IDLE_MINUTES = 15
MAX_ATTEMPTS = 5
_ADMINISTRATION = frozenset({"http", "https", "ssh", "telnet"})
_WAN_ZONES = frozenset({"virtual-wan-link", "underlay"})  # made by FortiOS for SD-WAN


def _interfaces(config: Config) -> Iterator[tuple[str, Block, set[str]]]:
    """Those in use, with the services they accept."""
    for name, interface in config.entries("system interface"):
        if interface.get("status") == "down":
            continue
        services = set(interface.all("allowaccess"))
        for block in interface.blocks:
            if block.name == "ipv6":
                services |= set(block.all("ip6-allowaccess"))
        yield name, interface, services


def _telnet(config: Config) -> Answer:
    if config.section("system global").get("admin-telnet") == "disable":
        return expected(True)
    return failed_if(f"interface {name}" for name, _, services in _interfaces(config) if "telnet" in services)


def _http(config: Config) -> Answer:
    return failed_if(f"interface {name}" for name, _, services in _interfaces(config) if "http" in services)


def _http_not_redirected(config: Config) -> Answer:
    # HTTP only leads to HTTPS, unless that was turned off.
    if config.section("system global").get("admin-https-redirect", "enable") == "enable":
        return expected(True)
    return _http(config)


def _has_trusted_hosts(admin: Block) -> bool:
    return any(value and value[0] not in ("0.0.0.0", "0.0.0.0/0", "::/0") for setting, value in admin.values.items()
               if setting.startswith(("trusthost", "ip6-trusthost")))


def _untrusted(config: Config) -> list[str]:
    return [f"account {name}" for name, admin in config.entries("system admin") if not _has_trusted_hosts(admin)]


def _trusted_hosts(config: Config) -> Answer:
    if not config.shows("system admin"):
        return unknown("the accounts are not shown")
    return failed_if(_untrusted(config))


def _wan(config: Config) -> set[str]:
    return {i.name for _, i in config.entries("system interface") if i.get("role") == "wan"}


def _wan_administration(config: Config) -> Answer:
    wan = _wan(config)
    if not wan:
        return unknown("no interface has the role WAN: which one leads to the Internet is not known")
    # An account limited to trusted hosts closes the service to everyone else.
    reachable = _ADMINISTRATION if _untrusted(config) or not config.shows("system admin") else frozenset()
    exposed = {name: sorted(services & (reachable | {"snmp"})) for name, i, services in _interfaces(config) if i.name in wan}
    return failed_if(f"interface {name}: {', '.join(services)}" for name, services in exposed.items() if services)


def _two_factor(config: Config) -> Answer:
    if not config.shows("system admin"):
        return unknown("the accounts are not shown")
    # Accounts of a remote server get their second factor there.
    return failed_if(f"account {name}" for name, admin in config.entries("system admin")
                     if admin.get("remote-auth") != "enable" and admin.get("two-factor", "disable") == "disable")


def _idle(config: Config) -> Answer:
    minutes = config.section("system global").number("admintimeout", 5)
    return expected(minutes <= MAX_IDLE_MINUTES, f"{minutes} minutes")


def _attempts(config: Config) -> Answer:
    attempts = config.section("system global").number("admin-lockout-threshold", 3)
    return expected(attempts <= MAX_ATTEMPTS, f"{attempts} attempts")


def _password_policy(config: Config) -> Answer:
    return expected(config.section("system password-policy").get("status") == "enable")


def _communities(config: Config) -> list[tuple[str, Block]]:
    """In use: the agent answers, and the community is not turned off."""
    if config.section("system snmp sysinfo").get("status") != "enable":
        return []
    return [(name, c) for name, c in config.entries("system snmp community") if c.get("status") != "disable"]


def _snmp_default(config: Config) -> Answer:
    return failed_if(f"community {name}" for name, c in _communities(config) if c.get("name") == MASK_DEFAULT)


def _snmp_v2(config: Config) -> Answer:
    return failed_if(f"community {name}" for name, c in _communities(config)
                     if c.get("query-v1-status") != "disable" or c.get("query-v2c-status") != "disable")


def _strong_crypto(config: Config) -> Answer:
    return expected(config.section("system global").get("strong-crypto", "enable") == "enable")


def _tls(config: Config) -> Answer:
    accepted = config.section("system global").all("admin-https-ssl-versions")
    return failed_if(v for v in accepted if v in ("sslv3", "tlsv1-0", "tlsv1-1"))


def _banner(config: Config) -> Answer:
    return expected(config.section("system global").get("pre-login-banner") == "enable")


def _ntp(config: Config) -> Answer:
    value = config.section("system ntp").get("ntpsync")
    if not value:
        return unknown("the factory value depends on the version: check with 'get system ntp'")
    return expected(value == "enable")


def _remote_logs(config: Config) -> Answer:
    if not config.shows("log "):
        return unknown("no log setting is shown: the account may lack the right to see them")
    remote = ("log syslogd", "log fortianalyzer", "log fortiguard setting", "log tacacs+accounting")
    return expected(any(block.get("status") == "enable" for block in config.starting(remote) if block.name.endswith("setting")))


def _policies(config: Config) -> list[tuple[str, Block]]:
    return [(f"policy {name}", p) for name, p in config.entries("firewall policy")
            if p.get("action") == "accept" and p.get("status") != "disable"]


def _has_all(policy: Block, setting: str) -> bool:
    return any(value.lower() == "all" for value in policy.all(setting))


def _policy_open(config: Config) -> Answer:
    if not config.shows("firewall policy"):
        return unknown("no policy is shown")
    outside = _wan(config) | _WAN_ZONES | {"any"}
    return failed_if(name for name, p in _policies(config) if outside & set(p.all("srcintf")) and _has_all(p, "srcaddr")
                     and _has_all(p, "service") and not p.all("groups") and not p.all("users"))


def _policy_services(config: Config) -> Answer:
    if not config.shows("firewall policy"):
        return unknown("no policy is shown")
    return failed_if(name for name, p in _policies(config) if _has_all(p, "service"))


def _policy_logs(config: Config) -> Answer:
    if not config.shows("firewall policy"):
        return unknown("no policy is shown")
    return failed_if(name for name, p in _policies(config) if p.get("logtraffic") == "disable")


def _policy_filtered(config: Config) -> Answer:
    wan = _wan(config) | _WAN_ZONES
    outgoing = [(name, p) for name, p in _policies(config) if wan & set(p.all("dstintf"))]
    if not outgoing:
        return unknown("no policy leads to an interface with the role WAN")
    return failed_if(name for name, p in outgoing if p.get("utm-status") != "enable")


def _tunnels(config: Config) -> Iterator[tuple[str, Block]]:
    for section in ("phase1-interface", "phase1", "phase2-interface", "phase2"):
        for name, tunnel in config.entries(f"vpn ipsec {section}"):
            yield f"{section.partition('-')[0]} {name}", tunnel


def _vpn_ciphers(config: Config) -> Answer:
    def weak(tunnel: Block) -> list[str]:
        found = [p for p in tunnel.all("proposal") if p.startswith(("des-", "3des-", "null-")) or p.endswith("-md5")]
        return found + [f"DH group {g}" for g in tunnel.all("dhgrp") if g in ("1", "2", "5")]

    return failed_if(f"{name}: {', '.join(found)}" for name, tunnel in _tunnels(config) if (found := weak(tunnel)))


def _vpn_aggressive(config: Config) -> Answer:
    return failed_if(name for name, t in _tunnels(config) if name.startswith("phase1") and t.get("mode") == "aggressive"
                     and t.get("ike-version", "1") == "1" and t.get("authmethod", "psk") == "psk")


def _ssl_vpn(config: Config) -> Answer:
    return failed_if(f"interface {name}" for _, settings in config.sections("vpn ssl settings")
                     if settings.get("status") != "disable" for name in settings.all("source-interface"))


_TELNET = Rule(
    "telnet", "Telnet administration is off", "Telnet administration is enabled", "high",
    "Telnet sends the administrator's password in clear text: whoever listens on the network can sign in to the device.",
    "Remove telnet from the services of the interface, and administer over SSH or HTTPS:\n"
    "config system interface\n    edit <interface>\n        unselect allowaccess telnet", _telnet)
_HTTP_FIX = ("Remove http from the services of the interface:\nconfig system interface\n    edit <interface>\n"
             "        unselect allowaccess http")
_COMMON = (
    Rule("trusted_hosts", "Administrators are limited to trusted hosts", "Administrators can sign in from any address", "medium",
         "Without trusted hosts, a stolen or guessed password works from anywhere the device can be reached.",
         "Give every account the addresses it works from:\nconfig system admin\n    edit <account>\n"
         "        set trusthost1 <network> <mask>", _trusted_hosts),
    Rule("idle_timeout", f"Idle sessions close within {MAX_IDLE_MINUTES} minutes", "Idle administrator sessions stay open too long",
         "medium", "A session left open can be used by whoever passes by the computer.",
         "config system global\n    set admintimeout 5", _idle),
    Rule("login_attempts", f"Accounts lock after {MAX_ATTEMPTS} failed sign-ins", "Too many sign-in attempts are allowed", "low",
         "The more attempts before the lock, the easier it is to guess a password.",
         "config system global\n    set admin-lockout-threshold 3\n    set admin-lockout-duration 900", _attempts),
    Rule("snmp_default", "No default SNMP community", "An SNMP community is still 'public' or 'private'", "high",
         "These names are the first ones tried: anyone on the network can read how the device is set up.",
         "Replace it, or better, use SNMPv3:\nconfig system snmp community\n    edit <id>\n        set name <long random name>",
         _snmp_default),
    Rule("snmp_v3", "SNMP only in version 3", "SNMP v1 or v2c is in use", "medium",
         "SNMP v1 and v2c send the community in clear text and encrypt nothing.",
         "Create an SNMPv3 user (config system snmp user, security-level auth-priv), then delete the communities.", _snmp_v2),
    Rule("remote_logs", "Logs are sent to another machine", "Logs stay on the device only", "medium",
         "Local logs are short, and an intruder erases them with the rest.",
         "config log syslogd setting\n    set status enable\n    set server <address>", _remote_logs),
    Rule("time", "The clock is synchronized", "The clock is not synchronized", "low",
         "Logs with a wrong time cannot be matched with those of other devices.",
         "config system ntp\n    set ntpsync enable", _ntp),
)

FORTISWITCH_RULES = (
    _TELNET,
    Rule("http", "Administration is never in clear text", "HTTP administration is enabled", "medium",
         "HTTP sends the administrator's password in clear text.", _HTTP_FIX, _http),
    *_COMMON,
)

FORTIOS_RULES = (
    _TELNET,
    Rule("http", "HTTP leads to HTTPS", "The web administration accepts HTTP", "medium",
         "HTTP sends the administrator's password in clear text.",
         "config system global\n    set admin-https-redirect enable\n\n" + _HTTP_FIX, _http_not_redirected),
    Rule("wan_administration", "No administration from the Internet", "The device can be administered from the Internet", "high",
         "The administration pages of firewalls are attacked within days of each new vulnerability. "
         "A local-in policy may restrict this access: it is not taken into account.",
         "Remove https, http, ssh, telnet and snmp from the interface that leads to the Internet, or limit every account to "
         "trusted hosts:\nconfig system interface\n    edit <interface>\n        set allowaccess ping", _wan_administration),
    Rule("two_factor", "Administrators use a second factor", "Local administrators sign in with a password alone", "medium",
         "One stolen password is enough to control the firewall.",
         "config system admin\n    edit <account>\n        set two-factor fortitoken", _two_factor),
    Rule("password_policy", "A password policy applies", "No password policy", "medium",
         "Nothing prevents short or simple administrator passwords.",
         "config system password-policy\n    set status enable\n    set minimum-length 14", _password_policy),
    Rule("strong_crypto", "Strong encryption only", "Weak encryption is accepted for administration", "medium",
         "Old ciphers can be broken by whoever records the traffic.", "config system global\n    set strong-crypto enable",
         _strong_crypto),
    Rule("tls", "Web administration in TLS 1.2 or later", "The web administration accepts old TLS versions", "medium",
         "TLS 1.0 and 1.1 have known weaknesses and are withdrawn.",
         "config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3", _tls),
    Rule("banner", "A warning shows before the sign-in", "No warning before the sign-in", "low",
         "A legal warning helps to act against an intruder.", "config system global\n    set pre-login-banner enable", _banner),
    Rule("policy_open", "No policy opens everything from outside", "A policy lets every service in from the Internet or from anywhere",
         "high", "From any address, to any service: the firewall filters nothing on this path.",
         "Limit the policy to the services and, when possible, the source addresses that need it.", _policy_open),
    Rule("policy_services", "Policies name their services", "Policies allow every service", "low",
         "With the service ALL, infected machines can use any protocol to spread or to send data out.",
         "Replace ALL with the services in use, seen in the traffic logs.", _policy_services),
    Rule("policy_logs", "Allowed traffic is logged", "Policies allow traffic without logging it", "medium",
         "What went through these policies cannot be found after an incident.",
         "config firewall policy\n    edit <id>\n        set logtraffic all", _policy_logs),
    Rule("policy_filtered", "Internet traffic is inspected", "Internet traffic goes through without a security profile", "medium",
         "Without antivirus, web filter or IPS on it, the firewall only checks addresses and ports.",
         "config firewall policy\n    edit <id>\n        set utm-status enable\n(then choose the profiles; they need a "
         "FortiGuard licence)", _policy_filtered),
    Rule("vpn_ciphers", "VPN tunnels use current encryption", "VPN tunnels accept weak encryption", "medium",
         "DES, 3DES, MD5 and the Diffie-Hellman groups 1, 2 and 5 are no longer safe.",
         "On both ends of the tunnel: set proposal aes256-sha256, set dhgrp 14 or higher (19, 20, 21).", _vpn_ciphers),
    Rule("vpn_aggressive", "No VPN in aggressive mode", "A VPN uses IKEv1 in aggressive mode with a shared key", "medium",
         "This mode gives anyone who asks what is needed to guess the shared key offline.",
         "On both ends of the tunnel: set ike-version 2, or set mode main.", _vpn_aggressive),
    Rule("ssl_vpn", "SSL VPN is not used", "SSL VPN is open", "medium",
         "FortiOS SSL VPN is among the most attacked services on the Internet, and Fortinet withdraws its tunnel mode "
         "(from FortiOS 7.6.3).",
         "Move remote access to IPsec, then turn it off:\nconfig vpn ssl settings\n    set status disable", _ssl_vpn),
    *_COMMON,
)
