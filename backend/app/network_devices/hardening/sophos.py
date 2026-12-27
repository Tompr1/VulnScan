"""
Rules for Sophos Firewall (its XML API) and Sophos Switch. Names of the
settings from Sophos's API reference and switch command guide, choice of the
checks from its hardening advice and the CIS benchmark for Sophos Firewall.

The API gives every setting, factory values included: what is absent is empty,
unless the account may not see it. The switch guide does not give the factory
values: a setting that does not show is "unknown".
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from app.network_devices.hardening import common
from app.network_devices.hardening.common import absent, idle, number
from app.network_devices.hardening.model import PASSED, Answer, Rule, expected, failed, failed_if, unknown
from app.network_devices.hardening.reading import LineConfig, Setting, SophosConfig as Config
from app.network_devices.masking import MASK_DEFAULT

_ENABLE = "Enable"


def _seen(*entities: str) -> Callable[[Callable[[Config], Answer]], Callable[[Config], Answer]]:
    """The check only answers when the account sees all of these."""
    def with_check(check: Callable[[Config], Answer]) -> Callable[[Config], Answer]:
        def answer(config: Config) -> Answer:
            hidden = [e for e in entities if config.is_hidden(e)]
            return unknown(f"the account may not see it ({', '.join(hidden)})") if hidden else check(config)
        return answer
    return with_check


def _says(entity: str, path: str, wanted: str = _ENABLE) -> Callable[[Config], Answer]:
    """Passed when the setting has this value; unknown when it is not given."""
    @_seen(entity)
    def check(config: Config) -> Answer:
        value = config.one(entity).get(path)
        return expected(value.lower() == wanted.lower()) if value else unknown("the firewall does not give this setting")
    return check


# ── Firewall ────────────────────────────────────────────────────────────────

def _wan(config: Config) -> set[str]:
    return {z.get("Name") for z in config.all("Zone") if z.get("Type").upper() == "WAN"} or {"WAN"}


def _any(values: list[str]) -> bool:
    return not values or any(v.lower() == "any" for v in values)


def _open_on_wan(config: Config, services: dict[str, str]) -> list[str]:
    """Zones that offer one of the services (its path -> its name), and the
    exceptions that open it to every address."""
    wan = _wan(config)
    places = [f"zone {z.get('Name')}: {name}" for z in config.all("Zone") if z.get("Name") in wan
              for path, name in services.items() if z.get(f"ApplianceAccess/{path}") == _ENABLE]
    for rule in config.all("LocalServiceACL"):
        if rule.get("Action").lower() == "accept" and rule.get("SourceZone") in wan | {"Any"} and _any(rule.values("Hosts/Host")):
            open_ = {s.upper() for s in rule.values("Services/Service")} & {n.upper() for n in services.values()}
            places += [f"exception {rule.get('RuleName')}: {name}" for name in sorted(open_)]
    return places


@_seen("Zone", "LocalServiceACL")
def _wan_administration(config: Config) -> Answer:
    if not config.all("Zone"):
        return unknown("no zone is shown")
    return failed_if(_open_on_wan(config, {"AdminServices/HTTPS": "HTTPS", "AdminServices/SSH": "SSH", "OtherServices/SNMP": "SNMP"}))


@_seen("Zone", "LocalServiceACL")
def _user_portal(config: Config) -> Answer:
    if not config.all("Zone"):
        return unknown("no zone is shown")
    return failed_if(_open_on_wan(config, {"OtherServices/UserPortal": "UserPortal"}))


@_seen("OTPSettings")
def _two_factor(config: Config) -> Answer:
    settings = config.one("OTPSettings")
    if not settings.get("otp"):
        return unknown("the firewall does not give this setting")
    on = ("1", "enable")
    return expected(settings.get("otp").lower() in on and settings.get("otpWebAdmin").lower() in on)


@_seen("AdminSettings")
def _idle(config: Config) -> Answer:
    value = config.one("AdminSettings").get("LoginSecurity/LogoutSession")
    if value.lower() == "disable":
        return idle(0)
    return idle(int(value)) if value.isdigit() else unknown("the firewall does not give this setting")


@_seen("AdminSettings")
def _passwords(config: Config) -> Answer:
    policy = config.one("AdminSettings")
    if not policy.get("PasswordComplexitySettings/PasswordComplexityCheck"):
        return unknown("the firewall does not give this setting")
    return expected(policy.get("PasswordComplexitySettings/PasswordComplexityCheck") == _ENABLE)


def _snmp(check: Callable[[Setting], bool]) -> Callable[[Config], Answer]:
    @_seen("SNMPAgentConfiguration", "SNMPCommunity")
    def answer(config: Config) -> Answer:
        if config.one("SNMPAgentConfiguration").get("Configuration") == "Disable":
            return PASSED
        return failed_if(f"community {i}" for i, c in enumerate(config.all("SNMPCommunity"), 1) if check(c))
    return answer


@_seen("SyslogServers")
def _logs(config: Config) -> Answer:
    if config.all("SyslogServers"):
        return PASSED
    return unknown("no syslog server is set, and the API does not say whether the logs go to Sophos Central")


@_seen("Time")
def _time(config: Config) -> Answer:
    time = config.one("Time")
    if not time.children:
        return unknown("the firewall does not give this setting")
    return expected(time.get("PredefinedNTPServer") == _ENABLE or bool(time.values("CustomNTPServer/NTPServer")))


@_seen("BackupRestore")
def _backup(config: Config) -> Answer:
    frequency = config.one("BackupRestore").get("ScheduleBackup/BackupFrequency")
    return expected(frequency.lower() != "never") if frequency else unknown("the firewall does not give this setting")


@_seen("DoSSettings")
def _floods(config: Config) -> Answer:
    settings = config.one("DoSSettings")
    if not settings.children:
        return unknown("the firewall does not give this setting")
    kinds = {"SYNFlood": "SYN flood", "UDPFlood": "UDP flood", "ICMPFlood": "ICMP flood"}
    return failed_if(name for kind, name in kinds.items() if settings.get(f"{kind}/Source/ApplyFlag") != _ENABLE)


def _rules(config: Config) -> Iterator[tuple[str, Setting]]:
    """The rules in use that let traffic through, web server ones left out."""
    for rule in config.all("FirewallRule"):
        for kind in ("NetworkPolicy", "UserPolicy"):
            policy = rule.child(kind)
            if policy is not None and rule.get("Status") != "Disable" and policy.get("Action") == "Accept":
                yield f"rule {rule.get('Name')}", policy


def _rule(check: Callable[[Config, Setting], bool]) -> Callable[[Config], Answer]:
    @_seen("FirewallRule", "Zone")
    def answer(config: Config) -> Answer:
        if not config.all("FirewallRule"):
            return unknown("no firewall rule is shown")
        return failed_if(name for name, policy in _rules(config) if check(config, policy))
    return answer


def _from_anywhere(config: Config, policy: Setting) -> bool:
    zones = policy.values("SourceZones/Zone")
    return ((_any(zones) or bool(_wan(config) & set(zones))) and _any(policy.values("SourceNetworks/Network"))
            and _any(policy.values("Services/Service")) and policy.get("MatchIdentity") != _ENABLE)


def _uninspected(config: Config, policy: Setting) -> bool:
    if not _wan(config) & set(policy.values("DestinationZones/Zone")):
        return False
    chosen = (policy.get(name).lower() for name in ("IntrusionPrevention", "WebFilter", "ApplicationControl"))
    return not any(c not in ("", "none", "allow all") for c in chosen) and policy.get("ScanVirus") != _ENABLE


@_seen("VPNIPSecConnection", "VPNProfile")
def _vpn_ciphers(config: Config) -> Answer:
    # The factory profiles hold weak ones for old equipment: only those in use count.
    used = _vpn_profiles(config)
    places = []
    for profile in config.all("VPNProfile"):
        if profile.get("Name") not in used:
            continue
        weak = {s.text for phase in ("Phase1", "Phase2") if (p := profile.child(phase)) for s in p.children
                if re.match(r"(?:Encryption|Authentication)Algorithm\d$", s.name) and re.fullmatch(r"3?DES|MD5|NULL", s.text, re.IGNORECASE)}
        weak |= {f"DH group {g.split('(')[0]}" for g in [*profile.values("Phase1/SupportedDHGroups/DHGroup"), profile.get("Phase2/PFSGroup")]
                 if re.match(r"[125]\(", g)}
        if weak:
            places.append(f"profile {profile.get('Name')}: {', '.join(sorted(weak))}")
    return failed_if(places)


@_seen("VPNIPSecConnection", "VPNProfile")
def _vpn_aggressive(config: Config) -> Answer:
    used = _vpn_profiles(config)
    return failed_if(f"profile {p.get('Name')}" for p in config.all("VPNProfile")
                     if p.get("Name") in used and p.get("AuthenticationMode") == "AggressiveMode")


def _vpn_profiles(config: Config) -> set[str]:
    connections = [c.child("Configuration") or c for c in config.all("VPNIPSecConnection")]
    return {c.get("Policy") for c in connections if c.get("Status") != "Deactive"}


SFOS_RULES = (
    Rule("wan_administration", "No administration from the Internet", "The firewall can be administered from the Internet", "high",
         "The administration pages of firewalls are attacked within days of each new vulnerability.",
         "Administration > Device access: clear HTTPS, SSH and SNMP for the WAN zone. For a remote site, add a local service "
         "ACL exception limited to known addresses, or administer it from Sophos Central.", _wan_administration),
    Rule("user_portal", "The user portal is closed to the Internet", "The user portal is open to the Internet", "medium",
         "Sophos advises against it: this portal had vulnerabilities used in attacks.",
         "Administration > Device access: clear User portal for the WAN zone. Users can reach it through the VPN.", _user_portal),
    Rule("two_factor", "Administrators use a second factor", "The web administration asks for a password alone", "medium",
         "One stolen password is enough to control the firewall.",
         "Authentication > Multi-factor authentication: turn it on, and require it for the web admin console.", _two_factor),
    Rule("hotfix", "Hotfixes install by themselves", "Automatic hotfixes are turned off", "high",
         "Sophos fixes the most serious vulnerabilities by hotfix, sometimes while they are being attacked: without them the "
         "firewall stays exposed until its next version.",
         "Backup & firmware > Firmware: turn on 'Allow automatic installation of hotfixes'.",
         _says("Hotfix", "AllowAutoInstallOfHotFixes")),
    Rule("pattern_updates", "Protection signatures update by themselves", "Signature updates are turned off", "medium",
         "Antivirus and intrusion prevention only recognise what their signatures describe.",
         "Backup & firmware > Pattern updates: turn on the automatic update.", _says("PatternDownload", "AutoUpdate", "On")),
    common.login_attempts(_says("AdminSettings", "LoginSecurity/BlockLogin"),
                          "Administration > Admin and user settings > Login security: block the sign-in after 5 failed attempts."),
    common.idle_timeout(_idle, "Administration > Admin and user settings > Login security: sign administrators out after 10 minutes."),
    common.password_policy(_passwords, "Administration > Admin and user settings: turn on the password complexity check."),
    common.banner(_says("AdminSettings", "LoginDisclaimer"),
                  "Administration > Admin and user settings: turn on the login disclaimer."),
    common.snmp_default(_snmp(lambda c: c.get("Name") == MASK_DEFAULT),
                        "Administration > SNMP: delete this community, and use SNMPv3."),
    common.snmp_v3(_snmp(lambda c: True), "Administration > SNMP: create an SNMPv3 user, then delete the communities."),
    common.logs(_logs, "System services > Log settings: add a syslog server, or send the logs to Sophos Central."),
    common.time(_time, "Administration > Time: synchronize with an NTP server."),
    Rule("backup", "The configuration is backed up", "No scheduled backup", "low",
         "Without a recent backup, replacing a failed firewall means setting it up again by hand.",
         "Backup & firmware > Backup & restore: schedule a backup sent off the firewall.", _backup),
    Rule("spoofing", "Forged source addresses are dropped", "Spoof prevention is turned off", "low",
         "A machine can pretend to have the address of another to go through the rules.",
         "Intrusion prevention > DoS & spoof protection: turn on spoof prevention, first checking that every internal network "
         "is known to the firewall.", _says("SpoofPrevention", "SpoofPrevention")),
    Rule("floods", "Floods are limited", "Protection against floods is not applied", "low",
         "A single machine can saturate the firewall.",
         "Intrusion prevention > DoS & spoof protection: apply the limits by source, adapted to the usual traffic.", _floods),
    Rule("policy_open", "No rule opens everything from outside", "A rule lets every service in from the Internet or from anywhere",
         "high", "From any address, to any service: the firewall filters nothing on this path.",
         "Limit the rule to the services and, when possible, the source addresses that need it.", _rule(_from_anywhere)),
    Rule("policy_services", "Rules name their services", "Rules allow every service", "low",
         "With the service Any, infected machines can use any protocol to spread or to send data out.",
         "Replace Any with the services in use, seen in the traffic logs.",
         _rule(lambda config, p: _any(p.values("Services/Service")))),
    Rule("policy_logs", "Allowed traffic is logged", "Rules allow traffic without logging it", "medium",
         "What went through these rules cannot be found after an incident.",
         "Rules and policies > Firewall rules: tick 'Log firewall traffic' in these rules.",
         _rule(lambda config, p: p.get("LogTraffic") != _ENABLE)),
    Rule("policy_filtered", "Internet traffic is inspected", "Internet traffic goes through without inspection", "medium",
         "Without web policy, malware scanning or IPS on it, the firewall only checks addresses and ports.",
         "Choose a web policy, malware scanning and an IPS policy in these rules (they need the matching licences).",
         _rule(_uninspected)),
    common.vpn_ciphers(_vpn_ciphers, "Profiles > IPsec profiles: AES-256, SHA2-256 and a DH group of 14 or more, on both ends."),
    Rule("vpn_aggressive", "No VPN in aggressive mode", "A VPN uses aggressive mode", "medium",
         "This mode gives anyone who asks what is needed to guess the shared key offline.",
         "Profiles > IPsec profiles: use IKEv2, or the main mode, on both ends.", _vpn_aggressive),
)


# ── Switch ──────────────────────────────────────────────────────────────────

def _said(off: str, on: str, command: str) -> Callable[[LineConfig], Answer]:
    """Passed or failed when a line says so; else its factory value is not documented."""
    def check(config: LineConfig) -> Answer:
        lines = [*config.having(off), *config.having(on)]
        if not lines:
            return unknown(f"the configuration does not say: check with '{command}'")
        return PASSED if config.has(off) and not config.has(on) else failed()
    return check


_V1_V2 = r"v(?:1|2c)\b"


def _switch_snmp(check: Callable[[LineConfig], Answer]) -> Callable[[LineConfig], Answer]:
    def answer(config: LineConfig) -> Answer:
        if config.has(r"disable snmpagent"):
            return PASSED
        if not config.has(r"snmp (?:community|user|group|access) "):
            return unknown("the configuration shows no SNMP setting: check them in the web administration")
        return check(config)
    return answer


def _switch_idle(config: LineConfig) -> Answer:
    minutes = {"command line": number(config, r"cli exec-timeout (\d+)"), "web": number(config, r"ip http session-idle-timeout (\d+)")}
    if set(minutes.values()) == {None}:
        return unknown("the configuration does not say: check with 'show ip http session-idle-timeout'")
    return failed_if(f"{name}: {place}" for name, value in minutes.items() for place in idle(value).places)


SWITCH_RULES = (
    common.telnet(_said(r"no ip telnet service", r"ip telnet service", "show telnet server"), "no ip telnet service"),
    common.http(_said(r"set ip http disable", r"set ip http enable", "show http server status"),
                "set ip http disable\nip http secure server"),
    common.idle_timeout(_switch_idle, "cli exec-timeout 10\nip http session-idle-timeout 10"),
    common.snmp_default(_switch_snmp(lambda c: failed_if(
        "a community" for line in c.having(r"snmp community ") if MASK_DEFAULT in line.text)), "no snmp community name <name>"),
    common.snmp_write(_switch_snmp(absent(rf"snmp access \S+ {_V1_V2}.* write (?!none\b)")),
                      "snmp access <group> v2c read <view> write none"),
    common.snmp_v3(_switch_snmp(absent(rf"snmp community |snmp group .* security-model {_V1_V2}")), common.SNMP_V3_FIX),
    common.logs(lambda c: expected(c.has(r"logging-server ")), "logging-server facility local0 severity informational ipv4 <address>"),
    common.time(_said(r"set sntp client enabled", r"set sntp client disabled", "show sntp status"),
                "set sntp client enabled\nset sntp unicast-server ipv4 <address>"),
)
