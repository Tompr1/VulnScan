"""
The commands a probe may send to a network device, per operating system. Pure
data: nothing here talks to a device.

    VERSION   the operating system, its build, its images
    HARDWARE  model, serial number, modules, licences, cluster members
    CONFIG    the whole configuration
    SECTION   one part of the configuration, for an account that may not read
              the whole of it (or a device too slow to give it)
    STATE     what the configuration does not say: services really listening,
              accounts, certificates, clock, signatures

This list is CLOSED. The probe takes its commands from here, never from the
platform, a person or a device: a compromised platform cannot make it change
a device. Every command only displays (see :func:`is_read_only`).

ANY output may hold passwords, keys or their hashes (a PPPoE password sits in
"show system interface"): all of it is to be masked on the probe, before it
leaves the client's network. No command is flagged as safe, a wrong flag would
be a leak.

``u(...)`` marks a command found in no reference (vendor guide or open source
tool) when this was written: to confirm on a real device. A device that does
not know a command answers with an error, which must never end the scan.

Left out on purpose:
- what turns secrets to clear text: ``encrypt disable`` and ``show license
  passphrase`` (ArubaOS), ``show running-config no-encrypt`` (Instant);
- ``show tech``, ``execute tac report``: minutes of load, and everything at once;
- ``diagnose debug``, packet captures, tests: they act on the device;
- ``config system console`` (FortiOS): the only way to turn the pager off
  there, but it changes the configuration. The probe answers the pager;
- ``more system:running-config`` (ASA): shows the keys that ``show
  running-config`` hides; ``enable``: it takes a password, and the probe signs in once;
- the Advanced Shell of a Sophos Firewall: a root shell. Of its menu, the probe only
  opens the Device Console (app.network_devices.shell).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from app.network_devices.domain import Vendor


class Platform(StrEnum):
    FORTIOS = "fortios"
    FORTISWITCH = "fortiswitch"
    AOS_CX = "aos_cx"
    AOS_S = "aos_s"
    ARUBAOS = "arubaos"
    ARUBA_INSTANT = "aruba_instant"
    COMWARE = "comware"
    CISCO_IOS = "cisco_ios"
    CISCO_IOS_XE = "cisco_ios_xe"
    CISCO_NXOS = "cisco_nxos"
    CISCO_ASA = "cisco_asa"
    SOPHOS_SFOS = "sophos_sfos"
    SOPHOS_SWITCH = "sophos_switch"

    @property
    def label(self) -> str:
        return {
            Platform.FORTIOS: "FortiOS (FortiGate)",
            Platform.FORTISWITCH: "FortiSwitchOS",
            Platform.AOS_CX: "AOS-CX",
            Platform.AOS_S: "AOS-S (ArubaOS-Switch, ProCurve)",
            Platform.ARUBAOS: "ArubaOS (wireless controllers)",
            Platform.ARUBA_INSTANT: "Aruba Instant (access points)",
            Platform.COMWARE: "HPE Comware",
            Platform.CISCO_IOS: "Cisco IOS",
            Platform.CISCO_IOS_XE: "Cisco IOS XE",
            Platform.CISCO_NXOS: "Cisco NX-OS (Nexus)",
            Platform.CISCO_ASA: "Cisco ASA",
            Platform.SOPHOS_SFOS: "Sophos Firewall (SFOS)",
            Platform.SOPHOS_SWITCH: "Sophos Switch",
        }[self]

    @property
    def vendor(self) -> Vendor:
        if self in (Platform.FORTIOS, Platform.FORTISWITCH):
            return Vendor.FORTINET
        if self in (Platform.SOPHOS_SFOS, Platform.SOPHOS_SWITCH):
            return Vendor.SOPHOS
        return Vendor.CISCO if self.value.startswith("cisco_") else Vendor.HPE_ARUBA


class Purpose(StrEnum):
    VERSION = "version"
    HARDWARE = "hardware"
    CONFIG = "config"
    SECTION = "section"
    STATE = "state"


@dataclass(frozen=True)
class Command:
    text: str
    purpose: Purpose
    # FortiOS with virtual domains: answers inside "config global". The others
    # belong to a domain and are skipped there: the whole configuration has them.
    global_scope: bool = False
    confirmed: bool = True


@dataclass(frozen=True)
class CommandSet:
    commands: tuple[Command, ...]
    # Sent first; they only affect the probe's own session.
    session: tuple[str, ...] = ()
    # What the device prints when it waits for a key, answered with a space.
    pager: str = r"-- ?more ?--"

    def of(self, purpose: Purpose) -> tuple[Command, ...]:
        """The commands of a purpose, the most useful first."""
        return tuple(c for c in self.commands if c.purpose is purpose)


def _group(purpose: Purpose, *entries: str | Command, global_scope: bool = False) -> tuple[Command, ...]:
    made = []
    for entry in entries:
        text, confirmed = (entry.text, entry.confirmed) if isinstance(entry, Command) else (entry, True)
        made.append(Command(text, purpose, global_scope, confirmed))
    return tuple(made)


def u(text: str) -> Command:
    """Unconfirmed: see the module's docstring."""
    return Command(text, Purpose.STATE, confirmed=False)


_V, _H, _C, _S, _T = Purpose.VERSION, Purpose.HARDWARE, Purpose.CONFIG, Purpose.SECTION, Purpose.STATE

# With virtual domains, the whole configuration is read outside any of them:
# it then holds the global part and every domain. Never "edit <name>": it
# CREATES the domain when the name is wrong.
FORTIOS_ENTER_GLOBAL = "config global"
FORTIOS_LEAVE_GLOBAL = "end"

_FORTIOS = CommandSet(
    pager=r"--More--",
    commands=(
        *_group(_V, "get system status"),
        *_group(_V, "diagnose autoupdate versions", global_scope=True),
        *_group(_H, "get hardware status", "get system ha status", "get system interface transceiver",
                "get system performance status", "get hardware memory", "get hardware npu np6 port-list",
                "diagnose hardware deviceinfo disk", "diagnose hardware sysinfo vm full", global_scope=True),
        *_group(_C, "show full-configuration", "show"),
        *_group(_S, "show system global", "show system interface", "show system dns", "show system ntp",
                "show system password-policy", "show system accprofile", "show system central-management",
                "show system fortiguard", u("show system auto-update schedule"), "show log setting",
                "show log syslogd setting", "show log fortianalyzer setting", "show log disk setting",
                global_scope=True),
        *_group(_S, "show system admin", "show system ha", "show system snmp community", "show system snmp user",
                "show system api-user", "show system automation-action", global_scope=True),
        *_group(_S, "show firewall policy", "show firewall local-in-policy", "show firewall address",
                "show firewall addrgrp", "show firewall vip", "show firewall ippool", "show firewall service custom",
                "show firewall service group", "show firewall ssl-ssh-profile", "show firewall DoS-policy",
                "show antivirus profile", "show ips sensor", "show webfilter profile", "show application list",
                "show dnsfilter profile", "show emailfilter profile", "show system zone", "show system dhcp server",
                "show system settings", "show system session-helper", "show system gre-tunnel", "show router static",
                "show router policy", "show user group", "show user setting", "show user fortitoken",
                "show vpn ssl settings", "show vpn ssl web portal", "show wireless-controller wtp",
                "show wireless-controller wtp-profile", "show switch-controller managed-switch"),
        *_group(_S, "show router bgp", "show router ospf", "show user local", "show user ldap", "show user radius",
                "show user tacacs+", "show user saml", "show user fsso", "show vpn ipsec phase1-interface",
                "show vpn ipsec phase2-interface", "show vpn certificate local", "show wireless-controller vap"),
        *_group(_T, "get system global", "get system admin status", "get system ntp", "diagnose sys ntp status",
                "get system fortiguard", "get system password-policy", "get webfilter status",
                "get log fortianalyzer setting", "get system interface physical",
                "diagnose sys ha checksum show", global_scope=True),
        *_group(_T, "get system interface", "get system arp", "get router info routing-table all",
                "get router info bgp summary", "get router info ospf neighbor", "get router info ospf status",
                u("get router info6 routing-table"), "get vpn ipsec tunnel summary", "get vpn ssl monitor",
                "get system session status", "get firewall proute", u("diagnose firewall iprope list 100004")),
    ),
)

_FORTISWITCH = CommandSet(
    pager=r"--More--",
    commands=(
        *_group(_V, "get system status"),
        *_group(_H, "get hardware status", "get system performance status", "diagnose switch physical-ports list",
                "diagnose switch poe status"),
        *_group(_C, "show full-configuration", "show"),
        *_group(_S, "show system global", "show system interface", "show system dns", "show system ntp",
                "show system password-policy", "show system accprofile", "show log syslogd setting",
                "show switch interface", "show switch physical-port", "show switch vlan", "show switch trunk",
                "show switch global", "show switch stp settings", "show switch stp instance", "show switch acl policy",
                "show switch storm-control", "show switch lldp settings", "show switch lldp profile",
                "show router static", "show user group"),
        *_group(_S, "show system admin", "show system snmp community", "show system snmp user", "show user local",
                "show user radius", "show user tacacs+"),
        *_group(_T, "get system global", "get system interface", "get system ntp", "get system arp",
                "get switch interface", "get switch physical-port", "get switch vlan", "get switch trunk",
                "get switch stp instance", "get switch dhcp-snooping database-summary", u("get switch lldp neighbors-summary"),
                "get router info routing-table all", "diagnose stp instance list", "diagnose switch 802-1x status",
                "diagnose bpdu-guard display status", "diagnose loop-guard instance status"),
    ),
)

_AOS_CX = CommandSet(
    session=("no page",),
    commands=(
        *_group(_V, "show version", "show images", "show system", "show boot-history"),
        *_group(_H, "show module", "show vsf detail", u("show vsx status"), "show environment",
                "show interface transceiver", u("show capacities"), "show usb"),
        *_group(_C, "show running-config", "show running-config all", u("show startup-config")),
        *_group(_S, "show running-config interface"),
        # Some read-only accounts are refused the whole configuration but not this part.
        *_group(_S, "show running-config system"),
        *_group(_T, "show user-list", "show user-group", "show aaa authentication", u("show aaa authorization"),
                u("show aaa accounting"), "show ssh server", u("show ssh server all-vrfs"), "show ssh authentication-method",
                "show https-server", u("show rest"), u("show telnet server"), "show tls", "show session-timeout",
                "show password-complexity", "show service export-password", "show crypto pki certificate",
                "show crypto pki application", u("show crypto pki ta-profile"), u("show snmp vrf"), u("show snmp views"),
                u("show logging-server"), "show ntp status", u("show ntp servers"), "show ntp associations",
                "show domain-name", "show bluetooth", "show dhcpv4-snooping", "show dhcpv6-snooping",
                "show nd-snooping", u("show arp inspection interface"), "show ipv4 source-binding",
                "show ipv6 source-binding", u("show port-access clients"), u("show port-access security violation"),
                u("show spanning-tree"), u("show loop-protect"), u("show access-list"), u("show interface brief"),
                "show interface mgmt", "show vlan", "show vrf", "show ip route all-vrfs", "show arp all-vrfs",
                u("show lldp neighbor-info detail"), "show bgp all-vrfs all summary", u("show aruba-central")),
        *_group(_T, u("show snmp community"), u("show snmpv3 users"), "show radius-server detail", "show tacacs-server detail"),
    ),
)

_AOS_S = CommandSet(
    session=("no page",),
    pager=r"-- ?MORE ?--",
    commands=(
        *_group(_V, "show version", "show flash", "show system information", "show system-information", "show system",
                "show boot-history"),
        *_group(_H, "show modules", "show vsf detail", u("show stacking"), "show redundancy", "show system power-supply",
                "show system fans", "show interfaces transceiver", u("show licenses")),
        *_group(_C, "show running-config", "show config"),
        *_group(_T, "show include-credentials", u("show encrypt-credentials"), "show authentication", u("show authorization"),
                u("show accounting"), "show ip ssh", "show telnet", "show web-management", u("show rest-interface"),
                u("show tls"), "show ip authorized-managers", "show password-configuration", u("show console"),
                "show crypto pki local-certificate", u("show crypto pki ta-profile"), u("show crypto host-public-key"),
                u("show snmpv3 enable"), u("show snmpv3 only"), u("show snmpv3 restricted-access"), u("show usb-port"),
                u("show autorun"), "show logging -r", "show debug", u("show sntp"), u("show timesync"), "show ntp status",
                "show ntp associations", "show time", "show uptime", u("show dhcp-snooping"), u("show arp-protect"),
                u("show ip source-lockdown"), "show port-security", u("show port-access authenticator"),
                u("show port-access mac-based"), u("show port-access summary"), u("show spanning-tree"), u("show loop-protect"),
                u("show access-list"), u("show access-list config"), "show vlans", "show trunks", "show interfaces brief",
                "show interfaces status", "show name", "show ip", u("show ipv6"), "show ip route", "show arp",
                "show lldp info local-device", "show lldp info remote-device detail", u("show cdp neighbors detail"),
                u("show aruba-central")),
        *_group(_T, "show snmp-server", "show snmpv3 user", u("show snmpv3 community"), u("show radius"), u("show tacacs")),
    ),
)

_ARUBAOS = CommandSet(
    session=("no paging",),
    commands=(
        *_group(_V, "show version", "show image version", "show boot", "show switchinfo"),
        *_group(_H, "show inventory", "show slots", "show license", "show switches", "show storage", "show hostname",
                "show master-redundancy", "show ap database long", "show ap image version", "show ap radio-database"),
        # On a Mobility Conductor, "running" is that node only; "effective" is what a node inherits.
        *_group(_C, "show running-config", "show configuration effective detail", "show configuration effective",
                "show configuration committed", u("show startup-config")),
        *_group(_S, "show configuration node-hierarchy", "show wlan ssid-profile", "show wlan virtual-ap",
                "show aaa profile", "show aaa authentication dot1x", u("show ap-group"), u("show ids profile"),
                u("show ip access-list brief"), "show rights", u("show netdestination")),
        *_group(_T, "show mgmt-user", u("show aaa authentication mgmt"), "show aaa password-policy mgmt",
                "show aaa authentication-server all", u("show ssh"), u("show telnet"), u("show web-server profile"),
                u("show loginsessions"), u("show crypto-local pki ServerCert"), u("show crypto-local pki TrustedCA"),
                u("show crypto isakmp policy"), u("show control-plane-security"), u("show firewall"), u("show firewall-cp"),
                u("show logging server"), u("show logging level verbose"), u("show ntp status"), u("show ntp servers"),
                "show clock", u("show cpboot"), "show vlan", u("show vlan status"), "show ip interface brief",
                "show ipv6 interface brief", "show ip route", "show arp", "show port status", u("show vrrp"),
                "show ap active", "show ap bss-table details"),
        *_group(_T, u("show snmp community"), u("show snmp user-table"), u("show snmp trap-hosts"),
                "show aaa authentication-server radius", u("show aaa authentication-server tacacs"),
                u("show aaa authentication-server ldap")),
    ),
)

_ARUBA_INSTANT = CommandSet(
    commands=(
        *_group(_V, "show version", "show image version", "show about", "show upgrade info"),
        *_group(_H, "show summary", "show aps", "show swarm state", "show activate status", "show ap-env", "show election statistics"),
        *_group(_C, "show running-config", "show configuration", "show backup-config"),
        *_group(_S, "show uncommitted-config"),
        *_group(_S, "show network", "show access-rule-all", "show wired-port-settings", "show radio config",
                "show arm config", "show ids-detection config", "show ids-protection config", "show ids",
                "show inbound-firewall-rules", "show firewall", "show alg", "show attack config",
                "show external-captive-portal", "show captive-portal", "show walled-garden", "show wispr config",
                "show time-profile", "show proxy config", "show calea config", "show airgroup status",
                "show ble-config"),
        *_group(_T, "show mgmt-user", "show radius-servers support", "show tacacs-servers", "show snmp-configuration",
                "show vpn config"),
        *_group(_T, "show cluster-security", "show console-settings", "show cert all", "show syslog-level",
                "show audit-trail", "show config-status", "show clock", "show radius status", "show auth-survivability",
                "show l3-mobility config", "show dhcps config", "show dhcp subnets", "show domain-names",
                "show ip interface brief", "show ip route", "show ipv6 interface brief", "show arp", "show port status",
                "show uplink config", "show uplink-vlan", "show wifi-uplink config", "show usb status",
                "show ap bss-table", "show vpn status", "show clients"),
    ),
)

_COMWARE = CommandSet(
    session=("screen-length disable",),
    pager=r"---- More ----",
    commands=(
        *_group(_V, "display version", "display boot-loader", "display install active", u("display patch information")),
        *_group(_H, "display device", "display device manuinfo", u("display irf"), u("display license"), u("display transceiver interface")),
        *_group(_C, "display current-configuration", u("display saved-configuration")),
        *_group(_S, u("display current-configuration configuration"), u("display current-configuration interface")),
        *_group(_T, u("display ssh server status"), u("display telnet server status"), u("display ip http"), u("display ip https"),
                u("display ftp-server"), u("display users"), u("display role"), u("display domain"), u("display password-control"),
                u("display pki certificate domain"), u("display snmp-agent sys-info"), u("display snmp-agent usm-user"),
                u("display info-center"), u("display ntp-service status"), "display clock", u("display acl all"),
                u("display dhcp snooping binding"), u("display port-security"), u("display dot1x"), u("display stp brief"),
                "display vlan all", "display vlan brief", "display interface brief", "display ip interface",
                "display ip vpn-instance", "display ip routing-table", "display arp",
                "display link-aggregation verbose", "display lldp neighbor-information list"),
        *_group(_T, u("display local-user"), u("display snmp-agent community"), u("display radius scheme"),
                u("display hwtacacs scheme")),
    ),
)

# IOS and IOS XE share their commands. "terminal length" is of the session only.
_CISCO_IOS = CommandSet(
    session=("terminal length 0",),
    commands=(
        *_group(_V, "show version", "show boot", u("show install summary")),
        *_group(_H, "show inventory", "show module", "show switch detail", "show license", "show platform", "show redundancy",
                "show switch virtual", "show file systems", "show environment power all"),
        *_group(_C, "show running-config", u("show startup-config")),
        *_group(_S, "show running-config interface", "show running-config partition access-list",
                "show running-config partition route-map"),
        *_group(_T, "show ip http server status", u("show ip ssh"), u("show line"), u("show vstack config"),
                u("show control-plane host open-ports"), "show users", u("show privilege"), u("show aaa servers"),
                u("show login"), "show crypto pki certificates", "show logging", "show clock", u("show ntp status"),
                u("show ntp associations"), "show archive", "show ip access-lists", "show ipv6 access-lists",
                "show ip dhcp snooping binding", u("show port-security"), "show dot1x all", "show authentication sessions",
                "show spanning-tree", "show vtp status", "show vlan", "show vrf", "show ip interface brief",
                "show ipv6 interface brief", "show interfaces status", "show ip route", "show ip arp",
                "show etherchannel summary", "show cdp neighbors detail", "show lldp neighbors detail",
                "show ip bgp summary", "show ip ospf neighbor", "show standby brief", "show ap summary"),
        *_group(_T, "show snmp community", "show snmp user", "show snmp group", "show tacacs", u("show radius server-group all")),
    ),
)

_CISCO_NXOS = CommandSet(
    session=("terminal length 0",),
    commands=(
        *_group(_V, "show version", u("show boot"), u("show install active")),
        *_group(_H, "show inventory", "show module", "show environment", "show hostname", "show license usage", "show vdc",
                "show fex", "show interface transceiver"),
        *_group(_C, "show running-config", u("show startup-config")),
        *_group(_S, u("show running-config aaa"), u("show running-config security"), u("show running-config snmp"),
                u("show running-config ntp"), u("show running-config interface")),
        *_group(_T, "show feature", u("show ssh server"), u("show telnet server"), u("show nxapi"), u("show user-account"),
                u("show role"), u("show users"), u("show password strength-check"), u("show logging server"), "show clock",
                u("show ntp peer-status"), u("show copp status"), "show access-lists", "show vlan", "show vrf", "show vpc",
                "show port-channel summary", "show spanning-tree root", "show interface status", "show interface brief",
                "show ip interface brief", "show ip route", "show ip arp", "show cdp neighbors detail",
                "show lldp neighbors detail", "show ip bgp summary", "show ip ospf neighbor", "show hsrp all"),
        *_group(_T, u("show snmp community"), u("show snmp user"), u("show snmp host"), u("show tacacs-server"), u("show radius-server")),
    ),
)

_CISCO_ASA = CommandSet(
    session=("terminal pager 0",),
    pager=r"<--- More --->",
    commands=(
        *_group(_V, "show version", u("show bootvar")),
        *_group(_H, "show inventory", "show module", "show failover", u("show mode"), u("show context"), "show license all"),
        *_group(_C, "show running-config"),
        *_group(_S, "show running-config access-group", "show running-config crypto ikev1", "show running-config crypto map",
                "show running-config tunnel-group", u("show running-config aaa"), u("show running-config ssl"),
                u("show running-config logging")),
        *_group(_T, u("show ssh"), u("show asp table socket"), u("show ssl"), u("show curpriv"), u("show aaa-server"),
                u("show crypto ca certificates"), u("show clock"), u("show ntp status"), "show logging", "show interface ip brief",
                u("show nameif"), "show route", u("show arp"), "show access-list", "show nat", "show crypto ikev1 sa detail",
                "show crypto ipsec sa", "show vpn-sessiondb", u("show threat-detection rate")),
    ),
)

# Its configuration is not shown here: see app.network_devices.api.
_SOPHOS_SFOS = CommandSet(
    commands=(
        *_group(_V, "system diagnostics show version-info"),
        *_group(_H, u("system ha show details"), u("system diagnostics show disk"), u("system diagnostics show memory")),
        *_group(_T, "system hotfix show", "system diagnostics show subsystem-info", u("system diagnostics show uptime")),
    ),
)

# From Sophos's command guide. Turning its pager off is a change of the
# configuration ("set cli pagination off"): the probe answers it.
_SOPHOS_SWITCH = CommandSet(
    pager=r"--MORE--",
    commands=(
        *_group(_V, "show system information"),
        *_group(_H, "show interface sfp-info", "show system utilization"),
        *_group(_C, "show current running-config"),
        *_group(_T, "show telnet server", "show http server status", "show ip http secure server status",
                "show ip http session-idle-timeout", "show ssh-configurations", "show logging-server", "show sntp status",
                "show sntp clock", "show clock", "show users", "show privilege", "show ip interface", "show interfaces"),
    ),
)

COMMAND_SETS: dict[Platform, CommandSet] = {
    Platform.FORTIOS: _FORTIOS,
    Platform.FORTISWITCH: _FORTISWITCH,
    Platform.AOS_CX: _AOS_CX,
    Platform.AOS_S: _AOS_S,
    Platform.ARUBAOS: _ARUBAOS,
    Platform.ARUBA_INSTANT: _ARUBA_INSTANT,
    Platform.COMWARE: _COMWARE,
    Platform.CISCO_IOS: _CISCO_IOS,
    Platform.CISCO_IOS_XE: _CISCO_IOS,
    Platform.CISCO_NXOS: _CISCO_NXOS,
    Platform.CISCO_ASA: _CISCO_ASA,
    Platform.SOPHOS_SFOS: _SOPHOS_SFOS,
    Platform.SOPHOS_SWITCH: _SOPHOS_SWITCH,
}

_DISPLAYS = {
    Vendor.FORTINET: re.compile(r"(get|show|diagnose)( [\w+-]+)*"),
    Vendor.HPE_ARUBA: re.compile(r"(show|display)( [\w-]+)+"),
    Vendor.CISCO: re.compile(r"show( [\w-]+)+"),
    Vendor.SOPHOS: re.compile(r"(system (diagnostics|ha|hotfix) )?show( [\w-]+)*"),
}
# "diagnose" also changes things: only what ends on a display is accepted.
_DIAGNOSE = re.compile(r"diagnose .*\b(list|status|versions|show|summary|disk|full)( \d+)?")
_FORBIDDEN = re.compile(r"\b(clear|reset|flush|delete|add|set|unset|test|sniffer|no-encrypt|passphrase|tech(-support)?)\b")


def is_read_only(platform: Platform, text: str) -> bool:
    """Whether a command only displays. One command per line, no separator,
    no pipe: what follows one could be anything."""
    if not _DISPLAYS[platform.vendor].fullmatch(text) or _FORBIDDEN.search(text) or text.startswith("diagnose debug"):
        return False
    return not text.startswith("diagnose") or bool(_DIAGNOSE.fullmatch(text))
