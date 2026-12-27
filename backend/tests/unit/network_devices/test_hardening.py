"""
Les trous d'une configuration et sa note. Pour chaque système, une
configuration où tout est à corriger et une où rien ne l'est : une règle qui
ne sait pas échouer, ou pas réussir, se voit tout de suite.
"""
import json
import time
from pathlib import Path

import pytest

from app.network_devices.commands import Platform
from app.network_devices.configuration import Configuration
from app.network_devices.hardening.assessment import RULES, assess
from app.network_devices.hardening.model import Assessment, Checked, Rule, Status, failed, grade, unknown, PASSED
from app.network_devices.hardening.reading import ArubaConfig, CiscoConfig, FortinetConfig
from app.network_devices.shell import plain

# Sans serveur syslog, les journaux vont peut-être à Sophos Central : on ne sait pas.
JAMAIS_EN_ECHEC = {Platform.SOPHOS_SFOS: ["remote_logs"]}
VERSIONS = {Platform.AOS_S: "WC.16.10.0011", Platform.CISCO_IOS_XE: "16.12.4"}

MAUVAISES = {
    Platform.FORTIOS: '''
config system global
    set admintimeout 480
    set admin-lockout-threshold 10
    set strong-crypto disable
    set admin-https-redirect disable
    set admin-https-ssl-versions tlsv1-1 tlsv1-2
end
config system interface
    edit "wan1"
        set allowaccess ping https http telnet
        set role wan
    next
end
config system admin
    edit "admin"
        set trusthost1 0.0.0.0 0.0.0.0
        set password ENC x
    next
end
config system snmp sysinfo
    set status enable
end
config system snmp community
    edit 1
        set name "public"
    next
end
config system ntp
    set ntpsync disable
end
config log memory setting
    set status enable
end
config log syslogd setting
    set status disable
end
config firewall policy
    edit 7
        set srcintf "wan1"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "serveur"
        set action accept
        set service "ALL"
        set logtraffic disable
    next
    edit 8
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set action accept
        set service "HTTPS"
    next
end
config vpn ipsec phase1-interface
    edit "siege"
        set mode aggressive
        set proposal 3des-sha1 aes256-sha256
        set dhgrp 5
    next
end
config vpn ssl settings
    set source-interface "wan1"
end
''',
    Platform.FORTISWITCH: '''
config system global
    set admintimeout 60
    set admin-lockout-threshold 9
end
config system interface
    edit "mgmt"
        set allowaccess http telnet
    next
end
config system admin
    edit "admin"
    next
end
config system snmp sysinfo
    set status enable
end
config system snmp community
    edit 1
        set name "private"
    next
end
config system ntp
    set ntpsync disable
end
config log memory setting
end
''',
    Platform.AOS_CX: '''
hostname sw
telnet server vrf mgmt
ssh server vrf default
ssh ciphers aes128-cbc aes256-ctr
snmp-server vrf default
snmp-server community public
    access-level rw
cli-session
    timeout 0
''',
    Platform.AOS_S: '''
hostname "sw"
snmp-server community "public" unrestricted
console idle-timeout 7200
vlan 1
   exit
''',
    Platform.ARUBAOS: '''
hostname "wlc"
telnet cli
loginsession timeout 0
snmp-server community "public"
web-server profile
    ssl-protocol tlsv1 tlsv1.1 tlsv1.2
!
wlan ssid-profile "vieux"
opmode wpa-psk-tkip
!
wlan ssid-profile "invites"
    opmode opensystem
!
''',
    Platform.ARUBA_INSTANT: '''
name vc
telnet-server
loginsession timeout 0
snmp-server community public
syslog-server 0.0.0.0
web-server
 ssl-protocol all
wlan ssid-profile vieux
 enable
 opmode static-wep
wlan ssid-profile invites
 enable
 opmode opensystem
''',
    Platform.COMWARE: '''
 sysname sw
 telnet server enable
 ip http enable
 ftp server enable
#
line vty 0 63
 authentication-mode none
 idle-timeout 0 0
#
 snmp-agent community read public
 snmp-agent community write autre
''',
    Platform.CISCO_IOS: '''
version 15.2
no service password-encryption
no aaa new-model
enable password 7 <masked>
username jean privilege 15 password 7 <masked>
crypto isakmp policy 10
 encr 3des
 group 2
ip http server
ip http secure-server
vstack director 10.0.0.1
snmp-server community <masked:default> RW
line con 0
line vty 0 4
 no login
 exec-timeout 0 0
 transport input all
line vty 5 15
 login local
 exec-timeout 60 0
 transport input telnet ssh
end
''',
    Platform.CISCO_IOS_XE: '''
version 15.2
no service password-encryption
no aaa new-model
enable password 7 <masked>
username jean privilege 15 password 7 <masked>
crypto isakmp policy 10
 encr 3des
 group 2
ip http server
ip http secure-server
vstack director 10.0.0.1
snmp-server community <masked:default> RW
line con 0
line vty 0 4
 no login
 exec-timeout 0 0
 transport input all
line vty 5 15
 login local
 exec-timeout 60 0
 transport input telnet ssh
end
''',
    Platform.CISCO_NXOS: '''
version 10.4(5) Bios:version 01.11
feature telnet
feature nxapi
nxapi http port 80
no password strength-check
snmp-server community <masked:default> group network-admin
line vty
''',
    Platform.CISCO_ASA: '''
ASA Version 9.12(4)67
interface GigabitEthernet0/0
 nameif outside
 security-level 0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
access-list ENTRANT extended permit ip any any
access-group ENTRANT in interface outside
crypto ipsec ikev1 transform-set VIEUX esp-3des esp-md5-hmac
crypto map M 1 set ikev1 transform-set VIEUX
crypto ikev1 enable outside
crypto ikev1 policy 10
 encryption 3des
 group 2
telnet 10.0.0.0 255.0.0.0 inside
http server enable
http server idle-timeout 600
http 0.0.0.0 0.0.0.0 outside
ssh 0.0.0.0 0.0.0.0 inside
ssh timeout 60
snmp-server host inside 10.0.0.5 community <masked:default> version 2c
ssl server-version tlsv1
logging enable
''',
    Platform.SOPHOS_SFOS: '''
AdminSettings
  LoginSecurity
    LogoutSession: Disable
    BlockLogin: Disable
  PasswordComplexitySettings
    PasswordComplexityCheck: Disable
  LoginDisclaimer: Disable
OTPSettings
  otp: 1
  otpWebAdmin: 0
Hotfix
  AllowAutoInstallOfHotFixes: Disable
PatternDownload
  AutoUpdate: Off
BackupRestore
  ScheduleBackup
    BackupFrequency: Never
Time
  PredefinedNTPServer: Disable
Zone
  Name: Internet
  Type: WAN
  ApplianceAccess
    AdminServices
      HTTPS: Enable
    OtherServices
      UserPortal: Enable
SNMPAgentConfiguration
  Configuration: Enable
SNMPCommunity
  Name: public
SpoofPrevention
  SpoofPrevention: Disable
DoSSettings
  SYNFlood
    Source
      ApplyFlag: Disable
VPNProfile
  Name: vieux
  AuthenticationMode: AggressiveMode
  Phase1
    EncryptionAlgorithm1: 3DES
    AuthenticationAlgorithm1: MD5
    SupportedDHGroups
      DHGroup: 2(DH1024)
VPNIPSecConnection
  Configuration
    Name: site
    Policy: vieux
    Status: Active
FirewallRule
  Name: tout
  Status: Enable
  NetworkPolicy
    Action: Accept
    LogTraffic: Disable
    DestinationZones
      Zone: Internet
''',
    Platform.SOPHOS_SWITCH: '''
ip telnet service
set ip http enable
cli exec-timeout 60
snmp community name public security noAuthUser
snmp access lecture v2c read tout write tout
set sntp client disabled
''',
}

BONNES = {
    Platform.FORTIOS: '''
config vdom
edit root
next
end
config global
config system global
    set pre-login-banner enable
end
config system interface
    edit "wan1"
        set allowaccess ping
        set role wan
    next
    edit "vieux"
        set status down
        set allowaccess telnet
    next
end
config system admin
    edit "admin"
        set trusthost1 10.0.0.0 255.255.255.0
        set two-factor fortitoken
    next
end
config system password-policy
    set status enable
end
config system ntp
    set ntpsync enable
end
config log syslogd2 setting
    set status enable
end
end
config vdom
edit root
config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "DNS"
        set utm-status enable
        set comments "sur deux
end
lignes"
    next
    edit 2
        set status disable
        set srcintf "any"
        set srcaddr "all"
        set service "ALL"
        set action accept
    next
end
config vpn ipsec phase1-interface
    edit "siege"
        set ike-version 2
        set proposal aes256-sha256
        set dhgrp 20
    next
end
end
''',
    Platform.FORTISWITCH: '''
config system global
    set hostname "sw"
end
config system interface
    edit "mgmt"
        set allowaccess https ssh
    next
end
config system admin
    edit "admin"
        set ip6-trusthost1 fd00::/8
    next
end
config system ntp
    set ntpsync enable
end
config log syslogd setting
    set status enable
end
''',
    Platform.AOS_CX: '''
hostname sw
banner motd ^
telnet server vrf mgmt
^
ssh server vrf default
ssh server allow-list
    ip 10.0.0.0/24
    enable
snmp-server vrf default
snmp-server snmpv3-only
password complexity
    minimum-length 14
    enable
aaa authentication limit-login-attempts 5 lockout-time 300
logging 10.0.0.9
ntp server ntp1.example.com
''',
    Platform.AOS_S: '''
hostname "sw"
no telnet-server
no web-management
web-management ssl
ip authorized-managers 10.0.0.0 255.255.255.0 access manager
console idle-timeout 300
password complexity all
snmpv3 only
snmp-server community "autre" operator
no tftp server
logging 10.0.0.9
sntp server priority 1 10.0.0.8
banner motd "Acces reserve"
''',
    Platform.ARUBAOS: '''
hostname "wlc"
banner motd ^
Acces reserve
^
loginsession timeout 15
aaa password-policy mgmt
    enable
!
web-server profile
    ssl-protocol tlsv1.2
!
wlan ssid-profile "siege"
    opmode wpa3-sae-aes
!
logging 10.0.0.9 severity warnings
ntp server 10.0.0.8
''',
    Platform.ARUBA_INSTANT: '''
name vc
hash-mgmt-password
restricted-mgmt-access 10.0.0.0 255.255.255.0
syslog-server 10.0.0.9
wlan ssid-profile vieux
 disable
 opmode static-wep
wlan ssid-profile siege
 enable
 opmode wpa2-psk-aes
''',
    Platform.COMWARE: '''
 sysname sw
 password-control enable
 undo telnet server enable
 ssh server acl 2000
 info-center loghost 10.0.0.9
 ntp-service unicast-server 10.0.0.8
 snmp-agent sys-info version v3
line vty 0 63
 authentication-mode scheme
''',
    Platform.CISCO_IOS: '''
version 17.12
service password-encryption
security passwords min-length 14
aaa new-model
aaa authentication login default local
enable secret 9 <masked>
username jean privilege 15 secret 9 <masked>
login block-for 120 attempts 5 within 60
crypto isakmp policy 10
 encr aes 256
 hash sha256
 group 14
no ip http server
ip http secure-server
ip http access-class ipv4 ADMIN
no vstack
ip ssh version 2
logging host 10.0.0.2
ntp server 10.0.0.1
banner login ^C
ip http server
Accès réservé ^C
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class ADMIN in vrf-also
 exec-timeout 10 0
 transport input ssh
line vty 5 15
 transport input none
end
''',
    Platform.CISCO_IOS_XE: '''
version 17.12
service password-encryption
security passwords min-length 14
aaa new-model
aaa authentication login default local
enable secret 9 <masked>
username jean privilege 15 secret 9 <masked>
login block-for 120 attempts 5 within 60
crypto isakmp policy 10
 encr aes 256
 hash sha256
 group 14
no ip http server
ip http secure-server
ip http access-class ipv4 ADMIN
no vstack
ip ssh version 2
logging host 10.0.0.2
ntp server 10.0.0.1
banner login ^C
ip http server
Accès réservé ^C
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class ADMIN in vrf-also
 exec-timeout 10 0
 transport input ssh
line vty 5 15
 transport input none
end
''',
    Platform.CISCO_NXOS: '''
version 10.4(5) Bios:version 01.11
no feature telnet
feature nxapi
nxapi https port 443
login block-for 120 attempts 5 within 60
snmp-server user sup network-operator auth sha <masked> priv <masked> localizedkey
logging server 10.0.0.2
ntp server 10.0.0.1 use-vrf management
line vty
  exec-timeout 10
  access-class ADMIN in
''',
    Platform.CISCO_ASA: '''
ASA Version 9.18(4)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
access-list ENTRANT extended permit tcp any host 10.0.0.8 eq https
access-list ENTRANT extended permit ip any any inactive
access-list SORTANT extended permit ip any any
access-group ENTRANT in interface outside
access-group SORTANT in interface inside
crypto ipsec ikev1 transform-set INUTILISE esp-3des esp-md5-hmac
crypto ikev1 am-disable
crypto ikev1 enable outside
crypto ikev1 policy 10
 encryption aes-256
 hash sha
 group 14
aaa authentication ssh console LOCAL
aaa authentication http console LOCAL
aaa local authentication attempts max-fail 5
http server enable
http 10.0.0.0 255.0.0.0 inside
ssh 10.0.0.0 255.0.0.0 inside
ssh timeout 10
password-policy minimum-length 14
snmp-server host inside 10.0.0.5 version 3 sup
ssl server-version tlsv1.2
logging enable
logging host inside 10.0.0.2
ntp server 10.0.0.1
banner login Acces reserve
banner login telnet 0.0.0.0 0.0.0.0 outside
''',
    Platform.SOPHOS_SFOS: '''
AdminSettings
  LoginSecurity
    LogoutSession: 10
    BlockLogin: Enable
  PasswordComplexitySettings
    PasswordComplexityCheck: Enable
  LoginDisclaimer: Enable
OTPSettings
  otp: 1
  otpWebAdmin: 1
Hotfix
  AllowAutoInstallOfHotFixes: Enable
PatternDownload
  AutoUpdate: On
BackupRestore
  ScheduleBackup
    BackupFrequency: Weekly
Time
  CustomNTPServer
    NTPServer: 10.0.0.1
Zone
  Name: LAN
  Type: LAN
  ApplianceAccess
    AdminServices
      HTTPS: Enable
Zone
  Name: WAN
  Type: WAN
LocalServiceACL
  RuleName: siege
  SourceZone: WAN
  Hosts
    Host: siege
  Services
    Service: HTTPS
  Action: accept
SNMPAgentConfiguration
  Configuration: Enable
SyslogServers
  Name: siem
SpoofPrevention
  SpoofPrevention: Enable
DoSSettings
  SYNFlood
    Source
      ApplyFlag: Enable
  UDPFlood
    Source
      ApplyFlag: Enable
  ICMPFlood
    Source
      ApplyFlag: Enable
VPNProfile
  Name: vieux, inutilise
  AuthenticationMode: AggressiveMode
  Phase1
    EncryptionAlgorithm1: DES
VPNProfile
  Name: fort
  AuthenticationMode: MainMode
  Phase1
    EncryptionAlgorithm1: AES256
    AuthenticationAlgorithm1: SHA2 256
    SupportedDHGroups
      DHGroup: 14(DH2048)
  Phase2
    PFSGroup: SameAsPhase1
VPNIPSecConnection
  Configuration
    Name: site
    Policy: fort
    Status: Active
FirewallRule
  Name: web
  Status: Enable
  NetworkPolicy
    Action: Accept
    LogTraffic: Enable
    IntrusionPrevention: LAN TO WAN
    SourceZones
      Zone: LAN
    DestinationZones
      Zone: WAN
    Services
      Service: HTTPS
FirewallRule
  Name: arretee
  Status: Disable
  NetworkPolicy
    Action: Accept
FirewallRule
  Name: refus
  Status: Enable
  NetworkPolicy
    Action: Drop
''',
    Platform.SOPHOS_SWITCH: '''
no ip telnet service
set ip http disable
ip http secure server
cli exec-timeout 10
ip http session-idle-timeout 10
snmp user sup auth sha <masked> priv AES_CFB128 <masked>
snmp access lecture v3 priv read tout write tout
logging-server facility local0 severity informational ipv4 10.0.0.2
set sntp client enabled
''',
}
def noter(texte, platform):
    lu = Configuration.of(plain(texte), platform)
    return assess(lu.text, platform, VERSIONS.get(platform, "10.13"))


def reponses(texte, platform):
    return {c.rule.id: c.answer.status.value for c in noter(texte, platform).checks}


@pytest.mark.parametrize("platform", Platform, ids=lambda p: p.value)
def test_chaque_regle_sait_echouer_et_reussir(platform):
    mauvaise, bonne = noter(MAUVAISES[platform], platform), noter(BONNES[platform], platform)

    assert [c.rule.id for c in mauvaise.checks if c.answer.status is not Status.FAILED] == JAMAIS_EN_ECHEC.get(platform, [])
    assert [(c.rule.id, c.answer) for c in bonne.checks if c.answer.status is not Status.PASSED] == []
    assert (bonne.score, grade(bonne.score)) == (100, "A") and grade(mauvaise.score) == "F"
    ids = [r.id for r in RULES[platform]]
    assert len(ids) == len(set(ids))


def test_les_lieux_sont_nommes():
    lieux = {c.rule.id: c.answer.places for c in noter(MAUVAISES[Platform.FORTIOS], Platform.FORTIOS).checks}

    assert lieux["wan_administration"] == ("interface wan1: http, https, telnet",)
    assert lieux["trusted_hosts"] == ("account admin",) and lieux["idle_timeout"] == ("480 minutes",)
    assert lieux["policy_open"] == lieux["policy_services"] == lieux["policy_logs"] == ("policy 7",)
    assert lieux["policy_filtered"] == ("policy 8",)
    assert lieux["vpn_ciphers"] == ("phase1 siege: 3des-sha1, DH group 5",)


@pytest.mark.parametrize("version, ligne, attendu", [
    ("WC.16.11.0006", "", "failed"), ("WC.16.11.0007", "", "unknown"), ("WC.16.11.0028", "", "unknown"),
    ("WC.16.11.0028", "telnet-server", "failed"), ("KB.16.02.0001", "no telnet-server", "passed"), ("illisible", "", "unknown"),
])
def test_telnet_sur_aos_s_depend_de_la_version(version, ligne, attendu):
    """Ouvert d'origine jusqu'à la 16.11.0006, fermé ensuite."""
    note = assess(f"hostname sw\n{ligne}\nvlan 1", Platform.AOS_S, version)
    assert next(c.answer.status.value for c in note.checks if c.rule.id == "telnet") == attendu


def test_ce_qu_un_compte_limite_ne_voit_pas_n_est_pas_un_manque():
    vus = reponses("config system global\n    set hostname \"fw\"\nend", Platform.FORTIOS)

    inconnus = {r for r, etat in vus.items() if etat == "unknown"}
    assert inconnus == {"wan_administration", "two_factor", "trusted_hosts", "remote_logs", "time",
                        "policy_open", "policy_services", "policy_logs", "policy_filtered"}


@pytest.mark.parametrize("platform, texte, regle, attendu", [
    # SNMP éteint : la communauté ne sert pas.
    (Platform.AOS_CX, "hostname a\nsnmp-server community public\n    access-level rw\nx", "snmp_default", "passed"),
    (Platform.FORTIOS, "config system snmp community\n edit 1\n  set name \"public\"\n next\nend", "snmp_default", "passed"),
    # Administration sur le port dédié seulement.
    (Platform.AOS_CX, "hostname a\nssh server vrf mgmt\nhttps-server vrf mgmt", "trusted_hosts", "passed"),
    (Platform.AOS_CX, "hostname a\nssh server vrf mgmt\nhttps-server vrf default", "trusted_hosts", "failed"),
    # Des hôtes de confiance partout ferment HTTPS aux autres, pas SNMP.
    (Platform.FORTIOS, 'config system interface\nedit "w"\nset role wan\nset allowaccess https\nnext\nend\nconfig system admin\n'
                       'edit "a"\nset trusthost1 10.0.0.0 255.0.0.0\nnext\nend', "wan_administration", "passed"),
    (Platform.FORTIOS, 'config system interface\nedit "w"\nset role wan\nset allowaccess https snmp\nnext\nend\nconfig system admin\n'
                       'edit "a"\nset trusthost1 10.0.0.0 255.0.0.0\nnext\nend', "wan_administration", "failed"),
    # Une règle limitée à des utilisateurs identifiés n'est pas ouverte à tous.
    (Platform.FORTIOS, 'config firewall policy\nedit 1\nset srcintf "any"\nset srcaddr "all"\nset service "ALL"\nset groups "vpn"\n'
                       'set action accept\nnext\nend', "policy_open", "passed"),
    (Platform.FORTIOS, 'config system interface\nedit "l"\nconfig ipv6\nset ip6-allowaccess telnet\nend\nnext\nend', "telnet", "failed"),
    (Platform.COMWARE, "sysname a\nline aux 0\n authentication-mode none\nline vty 0 4", "remote_authentication", "passed"),
    # Cisco : ce que la configuration tait n'est affirmé que si la valeur d'usine est connue.
    (Platform.CISCO_IOS, "version 15.2\nline vty 0 4\n login", "telnet", "unknown"),
    (Platform.CISCO_IOS, "version 15.2\nline vty 0 4\n login", "http", "unknown"),
    (Platform.CISCO_IOS, "version 15.2\nline vty 0 4\n login", "smart_install", "unknown"),
    (Platform.CISCO_IOS, "version 15.2\nline vty 0 4\n login", "idle_timeout", "passed"),
    (Platform.CISCO_IOS, "version 15.2\nline vty 0 4\n login", "ssh_version", "failed"),
    (Platform.CISCO_IOS, "version 15.2\nline vty 0 4\n no exec-timeout", "idle_timeout", "failed"),
    (Platform.CISCO_IOS, "version 15.2\nhostname a\nend", "trusted_hosts", "unknown"),
    (Platform.CISCO_IOS, "version 15.2\naaa new-model\naaa authentication login VTY none\nline vty 0 4\n login authentication VTY",
     "remote_authentication", "failed"),
    (Platform.CISCO_IOS, "version 15.2\naaa new-model\naaa authentication login CON none\nline vty 0 4", "remote_authentication", "passed"),
    (Platform.CISCO_IOS, "version 15.2\nsnmp-server community <masked> view v RW 5\nend", "snmp_write", "failed"),
    (Platform.CISCO_IOS, "version 15.2\nsnmp-server community <masked> RO RW-LISTE\nend", "snmp_write", "passed"),
    (Platform.CISCO_NXOS, "version 9.3(5)\nfeature nxapi\nline vty", "http", "unknown"),
    (Platform.CISCO_NXOS, "version 9.3(5)\ninterface mgmt0\n  ip access-group ADMIN in", "trusted_hosts", "passed"),
    (Platform.CISCO_ASA, "ASA Version 9.12\nhostname a\nnames", "tls", "unknown"),
    (Platform.CISCO_ASA, "ASA Version 9.12\nsnmp-server community <masked>\nnames", "snmp_default", "unknown"),
    (Platform.CISCO_ASA, "ASA Version 9.12\nhostname a\nnames", "vpn_aggressive", "passed"),
], ids=str)
def test_cas_particuliers(platform, texte, regle, attendu):
    assert reponses(texte, platform)[regle] == attendu


def test_deux_domaines_virtuels_sont_lus_separement():
    config = FortinetConfig('config vdom\nedit root\nconfig firewall policy\nedit 1\nnext\nend\nnext\nedit client\n'
                            'config firewall policy\nedit 1\nnext\nend\nend\nconfig global\nconfig system global\nset a 1\nend\nend')
    assert [nom for nom, _ in config.entries("firewall policy")] == ["1 (root)", "1 (client)"]
    assert config.section("system global").get("a") == "1"


def test_les_lignes_d_une_banniere_ne_sont_pas_des_reglages():
    config = ArubaConfig("banner motd ^\ntelnet server vrf default\n^\nhostname a", "10.13")
    assert not config.has("telnet server") and config.has("hostname a")
    config = CiscoConfig("banner login ^C\nip http server\n5^3\nip http server ^C\nhostname a", "17.9.4")
    assert not config.has("ip http") and config.has("hostname a")


@pytest.mark.parametrize("version, attendu", [("16.12.4", "unknown"), ("17.3.1", "passed")])
def test_smart_install_n_existe_plus_sur_ios_xe_17(version, attendu):
    note = assess("version 17.3\nhostname a", Platform.CISCO_IOS_XE, version)
    assert next(c.answer.status.value for c in note.checks if c.rule.id == "smart_install") == attendu


def test_les_lieux_d_un_cisco():
    ios = {c.rule.id: c.answer.places for c in noter(MAUVAISES[Platform.CISCO_IOS], Platform.CISCO_IOS).checks}
    asa = {c.rule.id: c.answer.places for c in noter(MAUVAISES[Platform.CISCO_ASA], Platform.CISCO_ASA).checks}

    assert ios["telnet"] == ("line vty 0 4", "line vty 5 15")
    assert ios["idle_timeout"] == ("line vty 0 4: never closed", "line vty 5 15: 60 minutes")
    assert ios["password_storage"] == ("username jean", "enable password")
    assert ios["trusted_hosts"] == ("line vty 0 4", "line vty 5 15", "web administration")
    assert asa["wan_administration"] == ("http 0.0.0.0 0.0.0.0 outside",) and len(asa["trusted_hosts"]) == 2
    assert asa["policy_open"] == ("access-list ENTRANT",)
    assert asa["vpn_ciphers"] == ("crypto ikev1 policy 10", "transform-set VIEUX")


def test_les_vraies_configurations_ont_les_trous_attendus():
    cas = {c["source"]: c for c in json.loads(
        (Path(__file__).parents[2] / "data" / "network_devices" / "configurations.json").read_text())}

    def trous(source):
        c = cas[source]
        return {r for r, etat in reponses(c["output"], Platform(c["platform"])).items() if etat == "failed"}

    assert trous("aoscx#R0X25A-6410_FL.10.10.1100") == {  # session de 1440 minutes, communauté en écriture
        "trusted_hosts", "idle_timeout", "password_policy", "login_attempts", "snmp_write", "snmp_v3", "ssh_algorithms", "banner"}
    assert trous("arubainstant#IAP515_8.10.0.6_VWLC") == {"trusted_hosts", "snmp_v3"}
    assert trous("fortigate#FortiGate-91G_7.4.7") == {"wan_administration", "two_factor", "password_policy", "banner"}
    assert trous("ios#C9200L-24P-4G_17.09.04a") == {
        "password_policy", "login_attempts", "snmp_default", "snmp_write", "snmp_v3", "remote_logs", "time"}
    assert trous("ios#asr920_16.8.1b") == {"trusted_hosts", "ssh_version"}
    assert trous("asa#5512_9.12-4-67_single-context") == {"idle_timeout", "password_policy", "login_attempts", "remote_logs"}
    assert "snmp_default" in trous("procurve#2930M-48G-PoE+_JL322A_WC.16.11.0028")


# ── La note ──────────────────────────────────────────────────────────────────

def note(*severites, inconnus=0, reussies=20):
    def regle(severite):
        return Rule("r", "", "", severite, "", "", check=None)
    return Assessment((*(Checked(regle(s), failed()) for s in severites),
                       *(Checked(regle("low"), unknown("?")) for _ in range(inconnus)),
                       *(Checked(regle("low"), PASSED) for _ in range(reussies)))).score


@pytest.mark.parametrize("severites, attendu", [
    ((), "A"), (("low",) * 3, "A"), (("medium",) * 2, "B"), (("medium",) * 4, "C"), (("high",), "C"), (("high", "high"), "C"),
    (("high", "high", "medium", "medium"), "E"), (("critical",), "E"), (("critical", "high"), "E"), (("high",) * 6, "F")])
def test_les_lettres(severites, attendu):
    """Un trou élevé ne laisse jamais mieux que C, un critique mieux que E."""
    assert grade(note(*severites)) == attendu


def test_pas_de_note_quand_presque_rien_n_a_pu_etre_verifie():
    assert note("medium", inconnus=10, reussies=8) is None
    assert note("medium", inconnus=9, reussies=8) == 92


def test_une_grande_configuration_reste_rapide():
    regles = "".join(f'    edit {i}\n        set srcintf "lan"\n        set srcaddr "n{i}"\n        set action accept\n'
                     f'        set service "HTTPS"\n    next\n' for i in range(30000))
    debut = time.monotonic()
    assess(f"config firewall policy\n{regles}end", Platform.FORTIOS, "7.4.8")
    assess("\n".join(f"interface 1/1/{i}\n    no shutdown" for i in range(40000)), Platform.AOS_CX, "10.13")
    assert time.monotonic() - debut < 15
