"""
Sophos Firewall (API et SSH) et Sophos Switch. Les réponses suivent la
documentation de Sophos : aucune n'a été enregistrée sur un vrai équipement.
"""
import json
from datetime import date, datetime, timezone

import httpx
import paramiko
import pytest

from app.cve.cpe import Cpe, CpeMatch, VersionRange
from app.inventory.audit.base import ReferenceData
from app.inventory.audit.lifecycle import CatalogUnavailableError, SupportCycle
from app.inventory.audit.vendor_calendar import SOPHOS_FIREWALL, SOPHOS_SWITCH, SophosCalendar, SupportCatalogs
from app.network_devices.api import ENTITIES
from app.network_devices.assignment import DeviceCheckAssignment
from app.network_devices.audit import ReadDevice, audit
from app.network_devices.commands import Platform, is_read_only
from app.network_devices.domain import DeviceKind, HostKey, Outcome, Vendor, uses_api
from app.network_devices.hardening.assessment import assess
from app.network_devices.identity import DeviceIdentity, identify
from app.network_devices.ssh import run_check
from app.network_devices.versions import is_affected, possible_keys, sophos_names, version_key
from app.scanner.resources import ScanCredential
from tests.sophos_api import Certificat, SophosApi
from tests.ssh_server import Console, SshServer
from tests.unit.network_devices.test_audit import CATALOGUE, KEV

REGLAGES = {
    "AdminSettings": "<AdminSettings transactionid=''><HostnameSettings><HostName>fw-siege</HostName></HostnameSettings>"
                     "<LoginSecurity><LogoutSession>10</LogoutSession><BlockLogin>Enable</BlockLogin></LoginSecurity></AdminSettings>",
    "Time": "<Time><TimeZone>Europe/Paris</TimeZone><SetDateTime><Date>1</Date></SetDateTime></Time>",
    "Zone": "<Zone><Name>LAN</Name><Type>LAN</Type></Zone><Zone><Name>WAN</Name><Type>WAN</Type><ApplianceAccess>"
            "<AdminServices><HTTPS>Enable</HTTPS></AdminServices></ApplianceAccess></Zone>",
    "SNMPCommunity": "<SNMPCommunity><Name>fuite-1</Name><IPAddress>10.0.0.5</IPAddress></SNMPCommunity>"
                     "<SNMPCommunity><Name>public</Name></SNMPCommunity>",
    "VPNIPSecConnection": "<VPNIPSecConnection><Configuration><Name>site</Name><PresharedKey>fuite-2</PresharedKey>"
                          "</Configuration></VPNIPSecConnection>",
    "SyslogServers": '<SyslogServers><Status code="599">Not enough privilege</Status></SyslogServers>',
}


@pytest.fixture(scope="module")
def certificats(tmp_path_factory):
    dossier = tmp_path_factory.mktemp("tls")
    return Certificat(dossier), Certificat(dossier, "Autre")


def lire(port, approuve=None, secret="bon-mdp", genre="password", configuration=True):
    acces = ScanCredential(1, "fw", "lecture<&>", genre, secret, None)
    return run_check(DeviceCheckAssignment(1, 1, "127.0.0.1", port, "*", approuve, acces, Vendor.SOPHOS, configuration, api=True),
                     timeout=3)


# ── Par l'API ───────────────────────────────────────────────────────────────

def test_le_port_choisit_l_acces():
    assert uses_api(Vendor.SOPHOS, DeviceKind.FIREWALL, 4444)
    assert not uses_api(Vendor.SOPHOS, DeviceKind.FIREWALL, 22)
    assert not uses_api(Vendor.SOPHOS, DeviceKind.SWITCH, 4444) and not uses_api(Vendor.FORTINET, DeviceKind.FIREWALL, 4444)


def test_rien_n_est_envoye_avant_l_approbation_ni_a_un_autre_certificat(certificats):
    bon, autre = certificats
    with SophosApi(bon, REGLAGES) as fw:
        premier = lire(fw.port)
        change = lire(fw.port, autre.empreinte)

    assert (premier.outcome, premier.host_key) == (Outcome.HOST_KEY_UNKNOWN, bon.empreinte)
    assert (change.outcome, change.host_key) == (Outcome.HOST_KEY_CHANGED, bon.empreinte)
    assert fw.recues == []


def test_le_certificat_est_verifie_a_chaque_connexion(certificats):
    bon, autre = certificats
    with SophosApi(bon, REGLAGES, autre=autre, change_apres=4) as fw:
        rapport = lire(fw.port, bon.empreinte)

    assert (rapport.outcome, rapport.configuration) == (Outcome.HOST_KEY_CHANGED, None)
    assert len(fw.recues) == 3, "un regard, puis trois demandes"


def test_la_lecture_ne_demande_que_la_liste_et_ne_fait_que_lire(certificats):
    bon, _ = certificats
    with SophosApi(bon, REGLAGES) as fw:
        rapport = lire(fw.port, bon.empreinte)

    assert (rapport.outcome, rapport.configuration_problem) == (Outcome.CONNECTED, None)
    assert rapport.identity == DeviceIdentity(Platform.SOPHOS_SFOS, "22.0.x", hostname="fw-siege")
    assert [r["entite"] for r in fw.recues] == list(ENTITIES)
    assert {(r["chemin"], *r["actions"], r["utilisateur"], r["secret"]) for r in fw.recues} == {
        ("/webconsole/APIController", "Login", "Get", "lecture<&>", "bon-mdp")}
    texte = rapport.configuration.text
    assert "fuite" not in texte and "Name: <masked:default>" in texte and "PresharedKey: <masked>" in texte
    assert "    HostName: fw-siege" in texte and "SetDateTime" not in texte and "No. of records" not in texte
    assert "# Not read: SyslogServers (no right)" in texte


def test_sans_la_demander_la_configuration_n_est_pas_lue(certificats):
    with SophosApi(certificats[0], REGLAGES) as fw:
        assert lire(fw.port, certificats[0].empreinte, configuration=False).configuration is None
    assert [r["entite"] for r in fw.recues] == ["AdminSettings"]


def test_un_mot_de_passe_refuse_n_est_essaye_qu_une_fois(certificats):
    with SophosApi(certificats[0], REGLAGES) as fw:
        assert lire(fw.port, certificats[0].empreinte, secret="faux").outcome is Outcome.AUTH_FAILED
        assert len(fw.recues) == 1
        assert lire(fw.port, certificats[0].empreinte, genre="key").outcome is Outcome.CREDENTIAL_UNUSABLE
        assert len(fw.recues) == 1


@pytest.mark.parametrize("reponse, http, attendu, dit", [
    ('<Response APIVersion="2200.1"><Status code="532">x</Status></Response>', 200, Outcome.SESSION_REFUSED, "turned off"),
    ('<Response APIVersion="2200.1"><Status code="534">x</Status></Response>', 200, Outcome.SESSION_REFUSED, "probe's address"),
    ("", 403, Outcome.SESSION_REFUSED, "probe's address"),
    ('<Response APIVersion="2200.1"><Status code="535">x</Status></Response>', 200, Outcome.AUTH_FAILED, ""),
    ("<html>bonjour</html>", 200, Outcome.NOT_SSH, "not the Sophos Firewall API"),
    ("pas du xml", 200, Outcome.NOT_SSH, "not the Sophos Firewall API"),
    ("absent", 404, Outcome.NOT_SSH, "HTTP 404"),
    ('<!DOCTYPE r [<!ENTITY a "b">]><Response><Login><status>Authentication Successful</status></Login>&a;</Response>', 200,
     Outcome.NOT_SSH, "not the Sophos Firewall API"),
], ids=str)
def test_les_refus_sont_expliques(certificats, reponse, http, attendu, dit):
    with SophosApi(certificats[0], brut=reponse, http=http) as fw:
        rapport = lire(fw.port, certificats[0].empreinte)
    assert rapport.outcome is attendu and dit in (rapport.detail or "")
    assert len(fw.recues) == 1


def test_un_port_qui_ne_parle_pas_https():
    with SshServer([paramiko.ECDSAKey.generate()]) as serveur:
        assert lire(serveur.port).outcome is Outcome.NOT_SSH


def test_un_compte_sans_droit_donne_la_version_pas_la_configuration(certificats):
    refus = {e: f'<{e}><Status code="599">x</Status></{e}>' for e in ENTITIES}
    with SophosApi(certificats[0], refus) as fw:
        rapport = lire(fw.port, certificats[0].empreinte)
    assert (rapport.outcome, rapport.identity.version, rapport.configuration) == (Outcome.CONNECTED, "22.0.x", None)
    assert "no right to see the settings" in rapport.configuration_problem


# ── Par SSH ─────────────────────────────────────────────────────────────────

CLE = paramiko.ECDSAKey.generate()
MENU = ("Sophos Firewall\r\n\r\nMain Menu\r\n\r\n    1.  Network  Configuration\r\n    2.  System   Configuration\r\n"
        "    3.  Route    Configuration\r\n    4.  Device Console\r\n    5.  Device Management\r\n    6.  VPN Management\r\n"
        "    7.  Shutdown/Reboot Device\r\n    0.  Exit\r\n\r\n    Select Menu Number [0-7]: ")
VERSION = ("Serial Number: C01001AAAAAAAA1\r\nDevice-Id: 0123abcd\r\nAppliance Model: XGS2100\r\n"
           "Firmware Version: SFOS 19.5.3 MR-3-Build652\r\nHot Fix version: 2\r\nHotfix tag: HF050823.1\r\n")
COMMANDE = "system diagnostics show version-info\n"


def par_ssh(console, configuration=False):
    with SshServer([CLE], console=console) as serveur:
        return run_check(DeviceCheckAssignment(
            1, 1, "127.0.0.1", serveur.port, "*", HostKey.of(CLE.get_name(), CLE.asbytes()),
            ScanCredential(1, "fw", "admin", "password", "bon-mdp", None), Vendor.SOPHOS, configuration), timeout=3)


def test_du_menu_seule_la_console_est_ouverte():
    fw = Console(MENU, [("4\n", "4\r\n\r\nconsole> "), (COMMANDE, COMMANDE + VERSION + "\r\nconsole> ")], "console> ")
    rapport = par_ssh(fw, configuration=True)

    assert rapport.identity == DeviceIdentity(Platform.SOPHOS_SFOS, "19.5.3", "652, hotfix HF050823.1", "XGS2100", "C01001AAAAAAAA1")
    assert fw.saisies == ["4\n", "\n", COMMANDE], "la ligne vide vérifie l'invite, une fois hors du menu"
    assert "does not show it over SSH" in rapport.configuration_problem


def test_un_menu_sans_console_n_est_pas_touche():
    fw = Console(MENU.replace("4.  Device Console", "4.  Factory Reset"), [], None)
    par_ssh(fw)
    assert fw.saisies == []


def test_un_menu_qui_revient_n_est_pas_choisi_deux_fois():
    fw = Console(MENU, [("4\n", MENU)], None)
    par_ssh(fw)
    assert fw.saisies.count("4\n") == 1


SWITCH = ("Sophos Switch\r\nSystem Name : sw-etage\r\nModel Name : CS110-48FP\r\nSerial Number : S1200AAAA\r\n"
          "Firmware Version : 2.1.1986 MR2.1\r\nSystem Up Time : 2 days, 3 hours\r\n")
SWITCH_CONFIG = "ip telnet service\r\nset ip http disable\r\nsnmp community name fuite security noAuthUser\r\ncli exec-timeout 5\r\n"


def test_un_switch_est_lu_page_apres_page():
    affiche = "show system information\n"
    config = "show current running-config\n"
    sw = Console("sw-etage# ", [(affiche, affiche + SWITCH + "sw-etage# "), (config, config + SWITCH_CONFIG + "--MORE--"),
                                (" ", "\r        \rset sntp client enabled\r\n\r\nsw-etage# ")], "sw-etage# ")
    rapport = par_ssh(sw, configuration=True)

    assert rapport.identity == DeviceIdentity(Platform.SOPHOS_SWITCH, "2.1.1986", None, "CS110-48FP", "S1200AAAA", "sw-etage",
                                              2 * 86400 + 3 * 3600)
    assert "fuite" not in rapport.configuration.text and "set sntp client enabled" in rapport.configuration.text


@pytest.mark.parametrize("texte, version, build", [
    ("Firmware Version: SFOS 21.0.0 GA-Build169", "21.0.0", "169"), ("Firmware Version SFOS 22.0.1 MR-1-Build412", "22.0.1", "412"),
    ("Firmware Version: SFOS 19.5.3 MR-3-Build652\nHotfix tag:\nHot Fix version: 0", "19.5.3", "652"),
    ("Firmware Version: SFOS 20.0.2", "20.0.2", None),
])
def test_les_facons_d_ecrire_la_version(texte, version, build):
    assert (lambda i: (i.version, i.build))(identify(texte)) == (version, build)


@pytest.mark.parametrize("commande", ["set cli pagination off", "system diagnostics purge-logs", "system hotfix disable", "4", "5",
                                      "system ha disable", "system restart all", "show version ; reboot"])
def test_ce_qui_modifie_n_est_pas_une_lecture(commande):
    assert not is_read_only(Platform.SOPHOS_SFOS, commande) and not is_read_only(Platform.SOPHOS_SWITCH, commande)


# ── Versions, CVE, support ──────────────────────────────────────────────────

def test_une_ligne_est_toutes_ses_versions():
    assert possible_keys("22.0.3") == [version_key("22.0.3")]
    assert version_key("22.0.0") in possible_keys("22.0.x") and version_key("22.0.9") in possible_keys("22.0.x")
    assert possible_keys("abc") == possible_keys(None) == []


@pytest.mark.parametrize("cpe, installee, attendu", [
    ("cpe:2.3:o:sophos:sfos:17.5:maintenance_release9:*:*:*:*:*:*", "17.5.9", True),
    ("cpe:2.3:o:sophos:sfos:17.5:maintenance_release9:*:*:*:*:*:*", "17.5.1", False),
    ("cpe:2.3:o:sophos:sfos:18.5:mr3:*:*:*:*:*:*", "18.5.3", True),
    ("cpe:2.3:o:sophos:sfos:17.5:*:*:*:*:*:*:*", "17.5.4", True),
    ("cpe:2.3:o:sophos:sfos:17.5:-:*:*:*:*:*:*", "17.5.4", False),
    ("cpe:2.3:o:sophos:sfos:17.5:*:*:*:*:*:*:*", "18.0.4", False),
])
def test_nvd_nomme_les_maintenances_a_sa_facon(cpe, installee, attendu):
    assert is_affected(CpeMatch(Cpe.parse(cpe), VersionRange()), version_key(installee), names=sophos_names) is attendu


class Support:
    def cycles(self, product):
        assert product == SOPHOS_FIREWALL
        return (SupportCycle("20.0.0", support_ends_on=date(2024, 8, 31)),
                SupportCycle("20.0.2", support_ends_on=date(2027, 9, 30)),
                SupportCycle("21.0.0", support_ends_on=date(2025, 10, 30)), SupportCycle("21.0.1", support_ends_on=date(2026, 3, 31)),
                SupportCycle("22.0.2"))


def constats(version, platform=Platform.SOPHOS_SFOS, support=None):
    lu = ReadDevice("10.0.0.1", platform, version, datetime(2026, 12, 27, tzinfo=timezone.utc), None, None, None, "fw")
    return {f.plugin_id.removeprefix("network_device."): f
            for f in audit(lu, ReferenceData(support or Support(), CATALOGUE, KEV), date(2026, 12, 27))}


def test_une_version_exacte():
    trouves = constats("20.0.2")
    assert set(trouves["os_vulnerable"].cves) == {"CVE-2024-12728", "CVE-2025-6704"}
    assert "hotfix" in trouves["os_vulnerable"].description and "os_to_confirm" not in trouves
    assert "os_vulnerable" not in constats("22.0.2")
    assert constats("21.0.1")["os_unsupported"].title == "Sophos Firewall 21.0.1 is no longer supported"


def test_une_ligne_separe_le_certain_du_possible():
    trouves = constats("20.0.x")
    assert tuple(trouves["os_vulnerable"].cves) == ("CVE-2025-6704",)
    possible = trouves["os_to_confirm"]
    assert (possible.severity, possible.is_kev, list(possible.cves or [])) == ("medium", False, [])
    assert "CVE-2024-12728" in possible.description and "20.0.3 or later" in possible.remediation
    assert trouves["os_support_to_confirm"].severity == "low" and "os_unsupported" not in trouves
    assert "2026-03-31" in json.dumps(constats("21.0.x")["os_unsupported"].evidence) + constats("21.0.x")["os_unsupported"].description
    assert not {"os_to_confirm", "os_vulnerable", "os_unsupported", "os_support_to_confirm"} & set(constats("22.0.x"))


def test_une_version_que_le_calendrier_ne_liste_pas_est_dite():
    assert "does not list Sophos Firewall 21.5.3" in constats("21.5.3")["audit_incomplete"].description
    assert "audit_incomplete" not in constats("22.0.2")


CALENDRIER = {"families": [
    {"id": "firewall-software", "items": [
        {"model": "SFOS 21.0 MR1/MR2", "eol": "2026-03-31"}, {"model": "SFOS 18.5 GA and MR1/MR1-1/MR2", "eol": "2022-12-07"},
        {"model": "SFOS 19.0 MR2 (CC EAL4+ certified release)", "eol": None}, {"model": "SFOS 17.5", "eol": "2021-11-30"}]},
    {"id": "switch-firmware", "items": [{"model": "2.1.1791 MR2.1", "eol": "2026-01-25"}]}]}


def calendrier(reponse):
    demandes = []

    def repondre(requete):
        demandes.append(requete)
        return reponse
    return SophosCalendar(httpx.Client(transport=httpx.MockTransport(repondre))), demandes


def test_le_calendrier_de_sophos():
    lu, demandes = calendrier(httpx.Response(200, json=CALENDRIER))
    noms = {c.name: c.support_ends_on for c in lu.cycles(SOPHOS_FIREWALL)}
    assert noms == {"21.0.1": date(2026, 3, 31), "21.0.2": date(2026, 3, 31), "18.5.0": date(2022, 12, 7), "18.5.1": date(2022, 12, 7),
                    "18.5.2": date(2022, 12, 7), "19.0.2": None, "17.5": date(2021, 11, 30)}
    assert [c.name for c in lu.cycles(SOPHOS_SWITCH)] == ["2.1.1791"] and len(demandes) == 1


@pytest.mark.parametrize("reponse", [httpx.Response(500), httpx.Response(200, text="<html>"), httpx.Response(200, json=[]),
                                     httpx.Response(200, json={"families": []})], ids=str)
def test_un_calendrier_illisible_est_dit(reponse):
    lu, demandes = calendrier(reponse)
    for _ in range(2):
        with pytest.raises(CatalogUnavailableError):
            lu.cycles(SOPHOS_FIREWALL)
    assert len(demandes) == 1
    assert "retirement calendar" in constats("21.0.1", support=lu)["audit_incomplete"].description


def test_chaque_produit_va_a_sa_source():
    class Source:
        def __init__(self, nom):
            self.nom = nom

        def cycles(self, produit):
            return self.nom, produit

    sources = SupportCatalogs()
    sources._sophos, sources._others = Source("sophos"), Source("eol")
    assert sources.cycles(SOPHOS_SWITCH)[0] == "sophos" and sources.cycles("fortios") == ("eol", "fortios")


# ── Règles ──────────────────────────────────────────────────────────────────

def test_ce_que_le_compte_ne_voit_pas_n_est_pas_juge():
    texte = "AdminSettings\n  LoginSecurity\n    LogoutSession: 10\n# Not read: Zone (no right)\n# Not read: Hotfix (no right)"
    reponses = {c.rule.id: c.answer.status.value for c in assess(texte, Platform.SOPHOS_SFOS, "22.0.x").checks}
    assert (reponses["idle_timeout"], reponses["wan_administration"], reponses["hotfix"], reponses["policy_open"]) == (
        "passed", "unknown", "unknown", "unknown")


def test_un_switch_muet_n_est_pas_juge():
    reponses = {c.rule.id: c.answer.status.value for c in assess("hostname sw", Platform.SOPHOS_SWITCH, "2.1.1986").checks}
    assert {reponses[r] for r in ("telnet", "http", "snmp_default", "idle_timeout", "time")} == {"unknown"}
