"""
Lire la version d'un équipement : les sessions enregistrées sur de vrais
équipements (tests/data/network_devices) sont rejouées par un vrai serveur
SSH, invites, pagination et codes de terminal compris.
"""
import json
from types import SimpleNamespace
from pathlib import Path

import paramiko
import pytest

from app.network_devices.assignment import DeviceCheckAssignment, DeviceCheckReport
from app.network_devices.commands import COMMAND_SETS, Platform
from app.network_devices.domain import HostKey, Outcome, Vendor
from app.network_devices.drivers import _ALLOWED, _FIRST, _NEXT, run
from app.network_devices.identity import DeviceIdentity, details, identify, uptime_seconds
from app.network_devices import ssh
from app.network_devices.shell import MAX_OUTPUT, plain
from app.network_devices.ssh import run_check
from app.scanner.resources import ScanCredential
from tests.ssh_server import Console, SshServer

ENREGISTREMENTS = Path(__file__).parents[2] / "data" / "network_devices"
CLE = paramiko.ECDSAKey.generate()
JOUR = 86400
STATUT = "Version: FortiGate-60F v7.4.8,build2795,250523 (GA.M)\r\nUptime: 1 days,  1 hours,  1 minutes\r\nfw # "


def console(nom, invite, en_plus=()):
    session = json.loads((ENREGISTREMENTS / f"{nom}.json").read_text())
    return Console(session["greeting"], [*session["dialogue"], *en_plus], invite)


def lire(console, vendor, timeout=3.0):
    with SshServer([CLE], console=console) as serveur:
        rapport = run_check(DeviceCheckAssignment(
            1, 1, "127.0.0.1", serveur.port, "*", HostKey.of(CLE.get_name(), CLE.asbytes()),
            ScanCredential(1, "fw", "audit", "password", "bon-mdp", None), vendor), timeout=timeout)
    assert rapport.outcome is Outcome.CONNECTED
    return rapport


PERFORMANCES = ("get system performance status\n",
                "get system performance status\r\nCPU states: 0% user\r\nUptime: 12 days,  1 hours,  30 minutes\r\n\r\n")

EQUIPEMENTS = [
    ("fortigate_3001f_ha", Vendor.FORTINET, "Firewall-1 # ", [(PERFORMANCES[0], PERFORMANCES[1] + "Firewall-1 # ")],
     DeviceIdentity(Platform.FORTIOS, "7.4.8", "2795", "FortiGate-3001F", "FG3K100000000000", "Firewall-1",
                    12 * JOUR + 5400)),
    ("aoscx_8325h", Vendor.HPE_ARUBA, "xx-xxxx-sw01# ", [],
     DeviceIdentity(Platform.AOS_CX, "HL.10.15.1020", None, "S4B21A HPE ANW 8325H 18Y 4C BF 4Fs 2PS Sw", "TW00000000",
                    "xx-xxxx-sw01", 74 * JOUR + 11 * 3600 + 58 * 60)),
    ("aoscx_6300m", Vendor.HPE_ARUBA, "loc0-ms-sw1# ", [],
     DeviceIdentity(Platform.AOS_CX, "FL.10.13.1101", None, "JL762A 6300M 48G 4SFP56 BF Swch", "VN00000000", "loc0-ms-sw1",
                    284 * JOUR + 22 * 3600 + 32 * 60)),
    ("aos_s_2930m", Vendor.HPE_ARUBA, "XXXXXXXXX# ", [],
     DeviceIdentity(Platform.AOS_S, "WC.16.11.0028", None, "2930M-48G-PoE+ JL322A", "XXXXXXXXXX", "XXXXXXXXX", 89 * JOUR)),
    ("arubaos_7210", Vendor.HPE_ARUBA, "(OXID-IZE01) [mynode] #", [],
     DeviceIdentity(Platform.ARUBAOS, "8.10.0.7", "87023", "Aruba7210", "CV0010001", "OXID-IZE01",
                    275 * JOUR + 3600 + 56 * 60 + 34)),
    ("instant_iap515", Vendor.HPE_ARUBA, "OXRO-AP111117# ", [],
     DeviceIdentity(Platform.ARUBA_INSTANT, "8.10.0.6", "86193", "515", "CNQHAAAAAM", "OXRO-AP111117",
                    2 * JOUR + 16 * 3600 + 32 * 60 + 26)),
    ("cisco_c9200l", Vendor.CISCO, "LAB-SW123_9200L#", [],
     DeviceIdentity(Platform.CISCO_IOS_XE, "17.9.4a", None, "C9200L-24P-4G", "JAE24FFFFFF", "LAB-SW123_9200L",
                    312 * JOUR + 3600 + 16 * 60)),
    ("cisco_c9800", Vendor.CISCO, "OXIDIZED-WLC1#", [],
     DeviceIdentity(Platform.CISCO_IOS_XE, "17.6.5", None, "C9800-L-F-K9", "FCL2XXXXXXX", "OXIDIZED-WLC1",
                    180 * JOUR + 22 * 3600 + 52 * 60)),
    ("cisco_asr920", Vendor.CISCO, "hostname#", [],
     DeviceIdentity(Platform.CISCO_IOS_XE, "16.8.1b", None, "ASR-920-24TZ-M", "CAT12345699", "hostname",
                    141 * JOUR + 3600 + 40 * 60)),
    ("cisco_n9k", Vendor.CISCO, "\rTEST-12345# ", [],
     DeviceIdentity(Platform.CISCO_NXOS, "10.4(5)", None, "Nexus9300 C93180YC-FX3H", "FDO20000000", "TEST-12345",
                    217 * JOUR + 3 * 3600 + 52 * 60 + 47)),
    ("cisco_n5k", Vendor.CISCO, "\rTEST-12345# ", [],
     DeviceIdentity(Platform.CISCO_NXOS, "7.3(13)N1(1)", None, "Nexus5548", "FOC00000001", "TEST-12345",
                    68 * JOUR + 19 * 3600 + 44 * 60 + 42)),
    ("cisco_asa5512", Vendor.CISCO, "\rLAB-ASA12-Oxidized-IPv6# ", [],
     DeviceIdentity(Platform.CISCO_ASA, "9.12(4)67", None, "ASA5512", "FCH17AAAAAA", "LAB-ASA12-Oxidized-IPv6",
                    173 * JOUR + 16 * 3600)),
]


@pytest.mark.parametrize("nom, vendor, invite, en_plus, attendu", EQUIPEMENTS, ids=[e[0] for e in EQUIPEMENTS])
def test_les_sessions_de_vrais_equipements(nom, vendor, invite, en_plus, attendu):
    session = console(nom, invite, en_plus)

    rapport = lire(session, vendor)

    assert (rapport.identity, rapport.detail) == (attendu, None)
    assert {s.strip() for s in session.saisies} <= _ALLOWED | {"", "a"}
    assert DeviceCheckReport.from_dict(json.loads(json.dumps(rapport.to_dict()))) == rapport


def test_une_lecture_partielle_garde_ce_qu_elle_a():
    lu = lire(console("fortiswitch_124f", "example-fsw01 # "), Vendor.FORTINET).identity

    assert (lu.platform, lu.version, lu.uptime_seconds) == (Platform.FORTISWITCH, "8.0.1", None)
    assert lu.model.startswith("FortiSwitch-124F") and lu.serial_number and lu.hostname


def test_avec_des_domaines_virtuels_la_partie_globale_est_ouverte_puis_refermee():
    """La session enregistrée fait de même : « config global », puis « end »."""
    session = console("fortigate_501e_vdoms", "OXI-FW121 # ", [
        ("get system performance status\n", "Command fail. Return code -1\r\nOXI-FW121 # "),
        ("get system performance status\n", PERFORMANCES[1] + "OXI-FW121 (global) # ")])

    lu = lire(session, Vendor.FORTINET).identity

    assert (lu.model, lu.hostname, lu.uptime_seconds) == ("FortiGate-501E", "OXI-FW121", 12 * JOUR + 5400)
    commandes = [s.strip() for s in session.saisies if s.strip()]
    assert commandes == ["get system status", "get system performance status", "config global",
                         "get system performance status", "end"]


def test_sans_domaine_virtuel_on_ne_referme_rien():
    session = console("fortigate_3001f_ha", "Firewall-1 # ")

    lire(session, Vendor.FORTINET)

    assert "end\n" not in session.saisies


def test_un_mauvais_constructeur_declare_n_empeche_pas_la_lecture():
    lu = lire(console("aoscx_8325h", "xx-xxxx-sw01# "), Vendor.FORTINET).identity

    assert (lu.platform, lu.platform.vendor) == (Platform.AOS_CX, Vendor.HPE_ARUBA)


def test_une_banniere_a_accepter_et_un_message_qui_ressemble_a_une_invite():
    session = Console("Reserved #\r\nAccess monitored\r\n(Press 'a' to accept):",
                      [("a", "\r\n### maintenance #\r\n\r\nfw1 $ "),
                       ("get system status\n", "get system status\r\nVersion: FortiGate-60F v7.0.7,build0367,221005 (GA.F)\r\nfw1 $ ")],
                      "fw1 $ ")

    lu = lire(session, Vendor.FORTINET).identity

    assert (lu.version, lu.model, lu.hostname) == ("7.0.7", "FortiGate-60F", "fw1")
    assert session.saisies.count("a") == 1


def test_un_fortimanager_n_est_pas_pris_pour_un_fortigate():
    assert lire(console("fortimanager", "FortiMgr2 # "), Vendor.FORTINET).identity is None


def test_un_systeme_inconnu_est_annonce_sans_repeter_ce_qu_il_affiche():
    rapport = lire(Console(dialogue=[("get system status\n", "secret-du-routeur\r\nfw # ")]), Vendor.FORTINET)

    assert rapport.identity is None
    assert "not one the platform knows" in rapport.detail
    assert "secret-du-routeur" not in json.dumps(rapport.to_dict())


@pytest.mark.parametrize("muet", [Console("", invite=None), Console("fw # ", invite=None)], ids=["dès l'ouverture", "ensuite"])
def test_un_equipement_muet_ne_bloque_pas(muet):
    rapport = lire(muet, Vendor.FORTINET, timeout=0.6)

    assert rapport.identity is None
    assert "could not be read" in rapport.detail


def test_un_silence_apres_la_version_garde_la_version():
    session = Console("sw1# ", [("\n", "\r\nsw1# "), ("show version\n", "ArubaOS-CX\r\nVersion      : FL.10.13.1101  \r\nsw1# ")], None)

    lu = lire(session, Vendor.HPE_ARUBA, timeout=0.6).identity

    assert (lu.version, lu.hostname, lu.serial_number) == ("FL.10.13.1101", "sw1", None)


def test_une_commande_hors_liste_n_est_jamais_envoyee():
    class Espion:
        def send(self, line):
            raise AssertionError(line)

    for commande in ("execute reboot", "show version\n", "configure terminal", ""):
        with pytest.raises(ValueError):
            run(Espion(), commande)


def test_les_pilotes_n_utilisent_que_la_liste_fermee():
    assert set(_FIRST) == set(Vendor) and set(_NEXT) == set(Platform)
    for vendor, commandes in _FIRST.items():
        connues = {c.text for p, s in COMMAND_SETS.items() if p.vendor is vendor for c in s.commands}
        assert set(commandes) <= connues
    for plateforme, etapes in _NEXT.items():
        connues = {c.text for c in COMMAND_SETS[plateforme].commands}
        assert {c for _, commandes in etapes for c in commandes} <= connues


# ── Textes ───────────────────────────────────────────────────────────────────

def test_une_longue_configuration_est_lue_page_apres_page():
    regles = [f"    edit {i}\r\n        set name \"regle-{i}\"\r\n    next\r\n" for i in range(24000)]
    debut = "show\r\nconfig firewall policy\r\n" + "".join(regles[:8000]) + "--More-- "
    page = "\r         \r" + "".join(regles[8000:16000]) + "--More-- "
    fin = "\r         \r" + "".join(regles[16000:]) + "end\r\n\r\nfw # "
    session = Console(dialogue=[("show\n", debut), (" ", page), (" ", fin)], invite="fw # ")
    with SshServer([CLE], console=Console(dialogue=session.dialogue + [["get system status\n", STATUT]], invite="fw # ")) as serveur:
        rapport = run_check(DeviceCheckAssignment(
            1, 1, "127.0.0.1", serveur.port, "*", HostKey.of(CLE.get_name(), CLE.asbytes()),
            ScanCredential(1, "fw", "audit", "password", "bon-mdp", None), Vendor.FORTINET, read_configuration=True), timeout=3)

    texte = rapport.configuration.text
    assert rapport.configuration_problem is None and len(texte) > MAX_OUTPUT
    assert texte.count("set name") == 24000 and "More" not in texte and texte.endswith("end")


@pytest.mark.parametrize("nom, invite, source, commande, attendu", [
    ("cisco_c9200l", "LAB-SW123_9200L#", "ios#C9200L-24P-4G_17.09.04a", "show running-config\n", "snmp-server community <masked:default> RW 5"),
    ("cisco_n9k", "\rTEST-12345# ", "nxos#C93180YC-FX3J_10.4.5", "show running-config\n", "logging origin-id hostname"),
    ("cisco_asa5512", "\rLAB-ASA12-Oxidized-IPv6# ", "asa#5512_9.12-4-67_single-context", "show running-config\n",
     "enable password <masked> pbkdf2"),
])
def test_la_configuration_d_un_cisco_arrive_masquee(nom, invite, source, commande, attendu):
    cas = next(c for c in json.loads((ENREGISTREMENTS / "configurations.json").read_text()) if c["source"] == source)
    with SshServer([CLE], console=console(nom, invite, [(commande, cas["output"])])) as serveur:
        rapport = run_check(DeviceCheckAssignment(
            1, 1, "127.0.0.1", serveur.port, "*", HostKey.of(CLE.get_name(), CLE.asbytes()),
            ScanCredential(1, "sw", "audit", "password", "bon-mdp", None), Vendor.CISCO, read_configuration=True), timeout=3)

    assert rapport.configuration_problem is None and attendu in rapport.configuration.text.split("\n")
    assert [s for s in cas["secrets"] if s in json.dumps(rapport.to_dict())] == []


def test_un_equipement_muet_sur_sa_configuration_garde_la_version():
    session = Console(dialogue=[("get system status\n", STATUT), ("show\n", "show\r\nconfig system global\r\n")], invite="fw # ")
    with SshServer([CLE], console=session) as serveur:
        rapport = run_check(DeviceCheckAssignment(
            1, 1, "127.0.0.1", serveur.port, "*", HostKey.of(CLE.get_name(), CLE.asbytes()),
            ScanCredential(1, "fw", "audit", "password", "bon-mdp", None), Vendor.FORTINET, read_configuration=True), timeout=1)

    assert (rapport.outcome, rapport.identity.version, rapport.configuration) == (Outcome.CONNECTED, "7.4.8", None)
    assert "did not come back to its prompt" in rapport.configuration_problem


def test_une_panne_du_masquage_ne_cite_jamais_la_configuration(monkeypatch):
    def panne(*_):
        raise RuntimeError("set password fuite")
    monkeypatch.setattr(ssh, "read_configuration", panne)

    configuration, probleme = ssh._configuration(SimpleNamespace(allow=lambda *a: None), SimpleNamespace(platform=Platform.FORTIOS))
    assert configuration is None and "fuite" not in probleme


def test_comware():
    """Écrit d'après la documentation : aucun enregistrement disponible."""
    lu = identify("HPE Comware Software, Version 7.1.070, Release 3507P02\r\nCopyright (c) 2010-2018\r\n"
                  "HPE 5130-24G-4SFP+ EI Switch uptime is 1 week, 2 days, 3 hours, 4 minutes\r\n")
    lu = lu.completed(**details("Slot 1 CPU 0:\nDEVICE_NAME : 5130 JG932A\nDEVICE_SERIAL_NUMBER : CN00XXXXXX\n"))

    assert lu == DeviceIdentity(Platform.COMWARE, "7.1.070", "Release 3507P02", "HPE 5130-24G-4SFP+ EI Switch",
                                "CN00XXXXXX", None, 9 * JOUR + 3 * 3600 + 4 * 60)


# Premières lignes de « show version », telles que Cisco les documente.
C2960 = """Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
sw-acces uptime is 1 year, 2 weeks, 3 days, 4 hours, 5 minutes
cisco WS-C2960-24TT-L (PowerPC405) processor (revision B0) with 65536K bytes of memory.
Processor board ID FOC1010X104
System serial number            : FOC1010X105
"""
C3850 = """Cisco IOS Software, IOS-XE Software, Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 03.06.05.E RELEASE SOFTWARE (fc2)
coeur uptime is 5 minutes
cisco WS-C3850-24T (MIPS) processor with 4194304K bytes of physical memory.
Processor board ID FOC1722X0ZZ
"""
DENALI = """Cisco IOS Software [Denali], Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 16.3.5b, RELEASE SOFTWARE (fc1)
Cisco IOS-XE software, Copyright (c) 2005-2017 by cisco Systems, Inc.
"""


@pytest.mark.parametrize("texte, attendu", [
    (C2960, (Platform.CISCO_IOS, "15.0(2)SE11", "WS-C2960-24TT-L", "FOC1010X105", "sw-acces")),
    (C3850, (Platform.CISCO_IOS_XE, "3.6.5E", "WS-C3850-24T", "FOC1722X0ZZ", "coeur")),
    (DENALI, (Platform.CISCO_IOS_XE, "16.3.5b", None, None, None)),
])
def test_les_generations_de_cisco_ios(texte, attendu):
    lu = identify(texte)

    assert (lu.platform, lu.version, lu.model, lu.serial_number, lu.hostname) == attendu


def test_un_asa_ou_un_routeur_est_reconnu_meme_declare_ailleurs_et_chaque_commande_part_une_fois():
    session = console("cisco_c9200l", "LAB-SW123_9200L#")

    assert lire(session, Vendor.HPE_ARUBA).identity.platform is Platform.CISCO_IOS_XE
    assert session.saisies.count("show version\n") == 1


@pytest.mark.parametrize("texte", ["", "Unknown action 0", "Cisco IOS XR Software, Version 7.3.2",
                                   "Cisco Firepower 1010 Threat Defense (78) Version 7.0.1\n"
                                   "Cisco Adaptive Security Appliance Software Version 9.16(2)",
                                   "Version: FortiManager-VM64 v7.4.6-build2588", "Version : 3"])
def test_ce_qui_n_est_pas_connu(texte):
    assert identify(texte) is None


@pytest.mark.parametrize("texte, secondes", [
    ("1 day, 23 hours, 32 minutes", JOUR + 23 * 3600 + 32 * 60), ("2 weeks, 22 hours under a minute", 14 * JOUR + 22 * 3600),
    ("under a minute", 0), ("89 days", 89 * JOUR), ("unknown", None), (None, None),
])
def test_durees(texte, secondes):
    assert uptime_seconds(texte) == secondes


def test_le_pagineur_s_efface():
    assert plain("a\r\n--More-- \r         \rb\r\n-- MORE --, next page: Space, next line: Enter, quit: Control-C\r\x1b[2Kc") == "a\nb\nc"
    assert plain("a\r\n<--- More --->\r              \rb") == "a\nb"


@pytest.mark.parametrize("donnees", [
    {"platform": "iosxr", "version": "1"}, {"platform": "fortios"}, {"platform": "fortios", "version": "  "}, ["fortios"],
    {"platform": "fortios", "version": "7", "uptime_seconds": -1}, {"platform": "fortios", "version": "7", "uptime_seconds": 2**40},
])
def test_une_identite_illisible_est_refusee(donnees):
    with pytest.raises((ValueError, KeyError)):
        DeviceIdentity.from_dict(donnees)


def test_une_identite_recue_est_nettoyee():
    lu = DeviceIdentity.from_dict({"platform": "fortios", "version": "7.4\x00.8", "hostname": "h" * 999, "autre": 1})

    assert (lu.version, len(lu.hostname)) == ("7.4.8", 255)
