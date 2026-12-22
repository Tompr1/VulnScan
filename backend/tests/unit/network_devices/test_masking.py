"""
Aucun secret ne quitte la sonde. Deux sources : des configurations de vrais
équipements avec la liste de leurs secrets (tests/data/network_devices), et la
syntaxe de chaque système, où chaque secret contient le mot « fuite ».
"""
import json
from pathlib import Path

import pytest

from app.network_devices.commands import Platform
from app.network_devices.configuration import MAX_LENGTH, Configuration, NotAConfiguration
from app.network_devices.masking import mask
from app.network_devices.shell import plain

REELLES = json.loads((Path(__file__).parents[2] / "data" / "network_devices" / "configurations.json").read_text())
CLE_PRIVEE = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nfuite1\nfuite2==\n-----END ENCRYPTED PRIVATE KEY-----"


@pytest.mark.parametrize("cas", REELLES, ids=[c["source"] for c in REELLES])
def test_configurations_de_vrais_equipements(cas):
    platform = Platform(cas["platform"])
    lu = Configuration.of(plain(cas["output"]), platform)

    assert [s for s in cas["secrets"] if s.strip('"') in lu.text.replace("<masked:default>", "")] == []
    assert lu.masked > 0
    assert mask(lu.text, platform).text == lu.text  # remasquer ne change rien
    assert lu.checked(platform) is lu


SECRETS = {
    Platform.FORTIOS: f'''
config system admin
    edit "admin"
        set password ENC SH2fuite==
        set ssh-public-key1 "ssh-rsa AAAAfuite admin@pc"
        set gui-ignore-release-overview-version "7.4"
    next
end
config system snmp community
    edit 1
        set name "fuite-communaute"
    next
end
config system snmp user
    edit "sup"
        set auth-pwd ENC fuite
        set priv-pwd ENC fuite
    next
end
config vpn ipsec phase1-interface
    edit "siege"
        set psksecret ENC fuite+/==
        set ppk-secret "fuite en clair"
        set authpasswd fuite
        set psksecret "fuite sur
 deux lignes fuite"
        set keylife 28800
    next
end
config user local
    edit "jean"
        set passwd ENC fuite
        set passwd-time 2024-01-01 00:00:00
        set two-factor fortitoken
    next
end
config user radius
    edit "r1"
        set secret ENC fuite
        set secondary-secret ENC fuite
        set radius-coa-secret fuite
    next
end
config user tacacs+
    edit "t1"
        set key ENC fuite
    next
end
config wireless-controller vap
    edit "wifi"
        set passphrase ENC fuite
        set sae-password ENC fuite
        set security wpa2-only-personal
        set key "fuite"
    next
end
config router ospf
    config area
        edit 0.0.0.0
            config virtual-link
                edit "v"
                    set authentication-key "fuite"
                    config md5-keys
                        edit 1
                            set key-string "fuite"
                        next
                    end
                next
            end
        next
    end
end
config router bgp
    config neighbor
        edit "10.0.0.1"
            set password ENC fuite
            set send-community both
        next
    end
end
config system automation-action
    edit "teams"
        set action-type webhook
        set uri "example.webhook.office.com/webhookb2/fuite"
        set headers "Authorization: Bearer fuitefuite"
    next
    edit "api"
        config http-headers
            edit 1
                set value "fuite"
            next
        end
    next
end
config system sdn-connector
    edit "azure"
        set client-secret ENC fuite
        set access-key "fuite"
        set api-key ENC fuite
    next
end
config certificate local
    edit "cert"
        set private-key "{CLE_PRIVEE}"
    next
end
config system autoupdate tunneling
    set address "https://jean:fuite@proxy.example.com/x"
end
config firewall policy
    edit 1
        set comments "password: fuite le lundi"
        set uuid 3f1c9f04-1111-51ee-7a1b-0123456789ab
        set action accept
    next
end
#private-encryption-key=fuite
''',
    Platform.AOS_CX: '''
!Version ArubaOS-CX FL.10.13.1000
!export-password: fuite
hostname sw1
user admin group administrators password ciphertext AQBfuite
user admin authorized-key ecdsa-sha2-nistp256 AAAAfuite admin@pc
radius-server host 10.0.0.1 key ciphertext fuite vrf mgmt
radius-server key plaintext fuite
tacacs-server host 10.0.0.2 key fuite
snmp-server community fuite
snmp-server host 10.0.0.3 trap version v2c community fuite
snmpv3 user sup auth sha auth-pass ciphertext fuite priv aes priv-pass ciphertext fuite
snmpv3 user sup2 auth sha256 auth-pass plaintext fuite priv aes256 priv-pass plaintext fuite
ntp authentication-key 1 md5 fuite trusted
ssh server vrf mgmt
interface vlan 10
    ip ospf message-digest-key 1 md5 ciphertext fuite
    ip ospf authentication-key ciphertext fuite
    vrrp 1 address-family ipv4
        authentication md5 key ciphertext fuite
router bgp 65000
    neighbor 10.0.0.9 password ciphertext fuite
keychain ospf
    key 1
        key-string ciphertext fuite
aaa authentication port-access dot1x supplicant
    policy p
        eap-identity password ciphertext fuite
crypto pki ta-profile racine
https-server vrf mgmt
''',
    Platform.AOS_S: '''
; JL322A Configuration Editor; Created on release #WC.16.11.0028
hostname "sw1"
password manager user-name "admin" plaintext "fuite avec espace"
password manager user-name "admin" sha1
 "fuite"
password complexity all
password minimum-length 12
snmp-server community "fuite" unrestricted
snmp-server host 10.0.0.1 "fuite" informs trap-level all
snmpv3 user "sup" auth md5 "fuite" priv des "fuite"
radius-server host 10.0.0.2 key "fuite" acct-port 1813
radius-server host 10.0.0.2 dyn-authorization
radius-server key fuite
sntp authentication key-id 1 authentication-mode md5 key-value "fuite" trusted
aaa port-access supplicant 1 secret "fuite"
aaa authentication ssh login public-key
ip ssh
vlan 1
   ip rip authentication-key "fuite"
   ip ospf md5-auth-key-chain "chaine"
   exit
''',
    Platform.ARUBAOS: '''
version 8.10
hostname "wlc"
enable secret "fuite"
loginsession timeout 30
mgmt-user admin root fuite
crypto isakmp key "fuite" address 0.0.0.0 netmask 0.0.0.0
crypto isakmp policy 20
  authentication pre-share
localip 10.0.0.2 ipsec fuite
masterip 10.0.0.1 ipsec fuite
snmp-server community "fuite"
snmp-server host 10.0.0.4 version 2c fuite udp-port 162
snmp-server user "sup" auth-prot sha fuite priv-prot AES fuite
aaa authentication-server radius "r1"
   key "fuite"
aaa authentication-server ldap "l1"
   admin-passwd "fuite"
wlan ssid-profile "s"
   wpa-passphrase fuite
   wpa-hexkey fuite
   wepkey1 fuite
   opmode wpa2-psk-aes
vrrp 10
  authentication fuite
ap system-profile "default"
   bkup-passwords "fuite"
   ap-console-password "fuite"
mobility-manager 10.0.0.9 user admin fuite
''',
    Platform.ARUBA_INSTANT: '''
version 8.10.0.0-8.10.0
virtual-controller-key fuite
name vc
snmp-server community fuite
snmp-server user sup sha fuite aes fuite
snmp-server host 10.0.0.1 version 2c fuite inform
mgmt-user admin fuite
mgmt-user invite fuite guest-mgmt
hash-mgmt-user admin password hash fuite
hash-mgmt-user lecture password cleartext fuite usertype read-only
user jean fuite radius
opendns compte fuite
vpn ikepsk fuite username u password fuite
airwave-shared-key fuite
ams-key fuite
wlan ssid-profile s
 wpa-passphrase fuite
 wep-key fuite 1
 opmode wpa2-psk-aes
wlan auth-server r1
 key fuite
wlan ldap-server l1
 admin-password fuite
facebook 1234 fuite
pppoe-uplink-profile
 pppoe-passwd fuite
 pppoe-chapsecret fuite
''',
    Platform.COMWARE: '''
 sysname sw1
 super password level 3 cipher $c$3$fuite
local-user admin class manage
 password hash $h$6$fuite
 service-type ssh
user-interface vty 0 4
 authentication-mode scheme
 set authentication password cipher fuite
 set authentication password simple fuite
snmp-agent community read cipher fuite
snmp-agent community write fuite acl 2000
snmp-agent target-host trap address udp-domain 10.0.0.1 params securityname fuite v2c
snmp-agent usm-user v3 sup groupe cipher authentication-mode sha fuite privacy-mode aes128 fuite
radius scheme r
 key authentication cipher fuite
 key accounting simple fuite
interface Vlan-interface1
 ospf authentication-mode md5 1 cipher fuite
bgp 65000
 peer 10.0.0.1 password cipher fuite
ike keychain k
 pre-shared-key address 10.0.0.1 key cipher fuite
''',
}
SECRETS[Platform.FORTISWITCH] = SECRETS[Platform.FORTIOS]

# Ce que le diagnostic devra lire : jamais masqué.
CONSERVE = {
    Platform.FORTIOS: ["set keylife 28800", "set passwd-time 2024-01-01 00:00:00", "set two-factor fortitoken",
                       "set security wpa2-only-personal", "set send-community both", "set action accept",
                       "set uuid 3f1c9f04-1111-51ee-7a1b-0123456789ab", "set action-type webhook"],
    Platform.AOS_CX: ["hostname sw1", "ssh server vrf mgmt", "crypto pki ta-profile racine", "https-server vrf mgmt"],
    Platform.AOS_S: ["password complexity all", "password minimum-length 12", "aaa authentication ssh login public-key",
                     "radius-server host 10.0.0.2 dyn-authorization", "ip ssh"],
    Platform.ARUBAOS: ["opmode wpa2-psk-aes", "authentication pre-share", "loginsession timeout 30"],
    Platform.ARUBA_INSTANT: ["opmode wpa2-psk-aes", "name vc"],
    Platform.COMWARE: ["authentication-mode scheme", "service-type ssh", "local-user admin class manage"],
}


@pytest.mark.parametrize("platform", Platform, ids=lambda p: p.value)
def test_la_syntaxe_de_chaque_systeme(platform):
    masque = mask(SECRETS[platform], platform)

    assert [ligne for ligne in masque.text.split("\n") if "fuite" in ligne] == []
    lignes = {ligne.strip() for ligne in masque.text.split("\n")}
    assert [c for c in CONSERVE.get(platform, []) if c not in lignes] == []
    assert mask(masque.text, platform).text == masque.text


@pytest.mark.parametrize("platform, ligne, attendu", [
    (Platform.AOS_S, 'snmp-server community "public" operator', "snmp-server community <masked:default> operator"),
    (Platform.AOS_CX, "snmp-server community private", "snmp-server community <masked:default>"),
    (Platform.AOS_CX, "snmp-server community publique", "snmp-server community <masked>"),
    (Platform.FORTIOS, 'config system snmp community\n    edit 1\n        set name "public"',
     "config system snmp community\n    edit 1\n        set name <masked:default>"),
    (Platform.FORTIOS, "        set password public", "        set password <masked>"),
], ids=str)
def test_une_communaute_par_defaut_reste_reperable(platform, ligne, attendu):
    assert mask(ligne, platform).text == attendu


def test_une_cle_coupee_ou_un_guillemet_jamais_ferme_ne_laisse_rien():
    assert "fuite" not in mask("x\n-----BEGIN RSA PRIVATE KEY-----\nfuite\nfuite", Platform.AOS_CX).text
    assert "fuite" not in mask('config a\n    set password "fuite\nfuite\nfuite', Platform.FORTIOS).text


@pytest.mark.parametrize("forme", ["$6$sel$fuite/abc", "fuiteA1" * 6, "0123456789abcdef" * 2])
def test_un_condensat_est_reconnu_sans_mot_qui_l_annonce(forme):
    assert mask(f"commande inconnue {forme}", Platform.COMWARE).text == "commande inconnue <masked>"


def test_ce_qui_bouge_tout_seul_est_retire():
    lu = Configuration.of("#config-version=FGT91G-7.4.7-FW-build2731-250120:opmode=1:vdom=0:user=jean\n#conf_file_ver=44\n"
                          "config system global\n    set hostname \"fw\"\nend\n\n", Platform.FORTIOS)

    assert lu.text == ("#config-version=FGT91G-7.4.7-FW-build2731-250120:opmode=1:vdom=0\n"
                       "config system global\n    set hostname \"fw\"\nend")


@pytest.mark.parametrize("platform, reponse", [
    (Platform.FORTIOS, ""), (Platform.FORTIOS, "Unknown action 0\nCommand fail. Return code 1\n"),
    (Platform.FORTIOS, "a\nb\nc\nd\n"), (Platform.AOS_CX, "Invalid input: running-config\nfuite\nfuite\nfuite"),
    (Platform.ARUBAOS, "\n% Invalid input detected at '^' marker.\n\n\n"), (Platform.COMWARE, "Permission denied.\n"),
])
def test_un_refus_n_est_pas_une_configuration(platform, reponse):
    with pytest.raises(NotAConfiguration) as refus:
        Configuration.of(reponse, platform)
    assert "fuite" not in str(refus.value)


@pytest.mark.parametrize("donnees", [
    {}, {"text": "x"}, {"text": 3, "masked": 0}, {"text": " ", "masked": 0}, {"text": "x", "masked": -1},
    {"text": "x" * (MAX_LENGTH + 1), "masked": 0}, "texte"], ids=range(7))
def test_une_configuration_illisible_est_refusee(donnees):
    with pytest.raises((ValueError, KeyError, TypeError)):
        Configuration.from_dict(donnees)


def test_la_plateforme_masque_ce_qu_une_sonde_ancienne_aurait_laisse():
    recu = Configuration.from_dict({"text": "hostname sw\nsnmp-server community fuite\x00", "masked": 2})

    assert recu.checked(Platform.AOS_CX) == Configuration("hostname sw\nsnmp-server community <masked>", 3)
