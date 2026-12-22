"""
L'installeur d'un client : le paquet officiel tel quel, la configuration du
client, son secret, la CA de la plateforme et un script d'installation.
"""
import hashlib
import io
import re
import tarfile
import zipfile

import pytest

from app.osquery.bundle import (
    LAYOUTS, AgentAddress, agent_flags, bundle_name, install_script, safe_label, update_program, write_bundle,
)
from app.osquery.distribution import server_ca
from app.osquery.collection import QUERIES, UPDATER_STATUS
from app.osquery.live.sensitive import SENSITIVE_TABLES
from app.osquery.packages import PLATFORM_BY_ID, asset
from app.osquery.updater import CHECK_RESULTS, UPDATE_RESULTS

ADRESSE = AgentAddress("192.168.2.11", "/agent/publicAbc123/v1")
CA = "-----BEGIN CERTIFICATE-----\nMIIBozCCAUmgAwIBAgIQ\n-----END CERTIFICATE-----\n"
PAQUET = b"\x7fELF paquet officiel" * 500


def archive(tmp_path, plateforme, ca=CA, client="Cabinet Dupont & Fils"):
    paquet = tmp_path / "paquet"
    paquet.write_bytes(PAQUET)
    sortie = io.BytesIO()
    write_bundle(sortie, platform_id=plateforme, version="5.24.1", asset=asset("5.24.1", plateforme), package=paquet,
                 client=client, address=ADRESSE, secret="secret-du-client", ca_pem=ca)
    sortie.seek(0)
    return sortie


def contenu_tar(sortie):
    with tarfile.open(fileobj=sortie, mode="r:gz") as tar:
        return {m.name.split("/", 1)[1]: (tar.extractfile(m).read(), m.mode) for m in tar.getmembers()}


# ── Configuration d'osquery ──────────────────────────────────────────────────

def test_la_configuration_designe_l_adresse_du_client():
    flags = agent_flags(PLATFORM_BY_ID["linux-deb-x64"], ADRESSE, with_ca=True)

    assert flags.splitlines() == [
        "--tls_hostname=192.168.2.11",
        "--tls_server_certs=/etc/osquery/v0cday-ca.pem",
        "--enroll_secret_path=/etc/osquery/enroll_secret",
        "--enroll_tls_endpoint=/agent/publicAbc123/v1/enroll",
        "--config_plugin=tls",
        "--config_tls_endpoint=/agent/publicAbc123/v1/config",
        "--config_refresh=300",
        "--logger_plugin=tls",
        "--logger_tls_endpoint=/agent/publicAbc123/v1/log",
        "--logger_tls_period=60",
        "--host_identifier=uuid",
        "--disable_distributed=false",
        "--distributed_plugin=tls",
        "--distributed_tls_read_endpoint=/agent/publicAbc123/v1/distributed/read",
        "--distributed_tls_write_endpoint=/agent/publicAbc123/v1/distributed/write",
        "--distributed_interval=60",
        f"--disable_tables={','.join(sorted(SENSITIVE_TABLES))}",
        "--disable_carver=true",
    ]


@pytest.mark.parametrize("plateforme", ["windows-x64", "macos", "linux-deb-x64"])
def test_aucun_appareil_ne_peut_lire_les_tables_sensibles_ni_envoyer_de_fichier(plateforme):
    flags = agent_flags(PLATFORM_BY_ID[plateforme], ADRESSE, with_ca=True).splitlines()

    (desactivees,) = [f.partition("=")[2].split(",") for f in flags if f.startswith("--disable_tables=")]
    assert {"curl", "curl_certificate", "carves", "yara", "process_envs", "shell_history", "shadow"} <= set(desactivees)
    assert "--disable_carver=true" in flags


def test_les_chemins_suivent_le_systeme():
    mac = agent_flags(PLATFORM_BY_ID["macos"], ADRESSE, with_ca=True)
    windows = agent_flags(PLATFORM_BY_ID["windows-arm64"], ADRESSE, with_ca=True)

    assert "--enroll_secret_path=/private/var/osquery/enroll_secret\n" in mac
    assert "--tls_server_certs=C:\\Program Files\\osquery\\certs\\v0cday-ca.pem\r\n" in windows
    assert windows.endswith("\r\n") and "\n" not in windows.replace("\r\n", "")


def test_sans_ca_propre_osquery_garde_ses_autorites_publiques():
    assert "tls_server_certs" not in agent_flags(PLATFORM_BY_ID["macos"], ADRESSE, with_ca=False)


# ── Scripts ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("plateforme", [p for p in PLATFORM_BY_ID])
def test_le_script_connait_le_paquet_et_son_empreinte(plateforme):
    script = install_script(PLATFORM_BY_ID[plateforme], asset("5.24.1", plateforme), "5.24.1", "Client")

    assert "@@" not in script
    assert asset("5.24.1", plateforme).name in script and asset("5.24.1", plateforme).sha256 in script


@pytest.mark.parametrize("nom", ["$(rm -rf /)", "`id`", "a\"; Remove-Item C:\\ #", "x'; reboot; '", "$env:PATH"])
def test_le_nom_du_client_ne_peut_pas_s_executer_dans_un_script(nom):
    for plateforme in ("linux-deb-x64", "macos", "windows-x64"):
        script = install_script(PLATFORM_BY_ID[plateforme], asset("5.24.1", plateforme), "5.24.1", nom)
        assert not any(c in safe_label(nom) for c in "$`\"';\\()")
        assert nom not in script


# ── Programme de mise à jour ─────────────────────────────────────────────────

@pytest.mark.parametrize("plateforme", list(PLATFORM_BY_ID))
def test_le_programme_connait_l_adresse_du_client_et_sa_plateforme(plateforme):
    programme = update_program(PLATFORM_BY_ID[plateforme], ADRESSE, "Client")

    assert "@@" not in programme
    assert '"https://192.168.2.11/agent/publicAbc123/v1/update"' in programme and f'"{plateforme}"' in programme


@pytest.mark.parametrize("hote", ['h"; reboot; "', "h$(id)", "h`id`", "h h", "h\n--x"])
def test_une_adresse_qui_s_executerait_dans_le_script_est_refusee(hote):
    with pytest.raises(ValueError):
        update_program(PLATFORM_BY_ID["linux-deb-x64"], AgentAddress(hote, "/agent/publicAbc123/v1"), "Client")


def test_osquery_lit_le_dossier_ou_le_programme_ecrit():
    lus = {q.platform: re.search(r"directory = '(.+)'", q.sql)[1] for q in QUERIES if q.kind == "updater"}
    unix = update_program(PLATFORM_BY_ID["macos"], ADRESSE, "Client")
    windows = update_program(PLATFORM_BY_ID["windows-x64"], ADRESSE, "Client")

    assert lus == UPDATER_STATUS
    assert f'STATE="{lus["darwin"].removesuffix("/status")}"' in unix and f'STATE={lus["linux"].removesuffix("/status")}' in unix
    assert 'Join-Path $env:ProgramFiles "v0cday\\osquery-updater"' in windows and lus["windows"] == r"C:\Program Files\v0cday\osquery-updater\status"


def test_la_plateforme_comprend_tous_les_resultats_que_les_programmes_ecrivent():
    unix = update_program(PLATFORM_BY_ID["linux-deb-x64"], ADRESSE, "Client")
    windows = update_program(PLATFORM_BY_ID["windows-x64"], ADRESSE, "Client")

    assert set(re.findall(r"report check ([a-z-]+)", unix)) == set(CHECK_RESULTS)
    assert set(re.findall(r'Report "check" "([a-z-]+)"', windows)) == set(CHECK_RESULTS) - {"no-downloader"}
    assert set(re.findall(r"fail ([a-z]+) ", unix)) | {"updated"} == set(re.findall(r'\$step = "([a-z]+)"', windows)) | {"updated"} == set(UPDATE_RESULTS)


@pytest.mark.parametrize("plateforme", ["linux-deb-x64", "macos", "windows-x64"])
def test_l_installateur_met_le_programme_en_place_avant_de_lancer_osquery(plateforme):
    plate = PLATFORM_BY_ID[plateforme]
    script = install_script(plate, asset("5.24.1", plateforme), "5.24.1", "Client")
    demarrage = {"linux": "systemctl restart osqueryd", "macos": "kickstart -k system/io.osquery.agent", "windows": "Restart-Service -Name $Service"}

    assert LAYOUTS[plate.system].updater in script
    assert script.lower().index("-prepare") < script.index(demarrage[plate.system])


@pytest.mark.parametrize("plateforme, rythmes", [
    ("linux-deb-x64", ["OnUnitActiveSec=5min\n", "OnBootSec=2min\n", "'*/5 * * * * root %s -n "]),
    ("macos", ["<key>StartInterval</key><integer>300</integer>"]),
    ("windows-x64", ["-RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)", "-MultipleInstances IgnoreNew"]),
])
def test_le_programme_passe_toutes_les_cinq_minutes(plateforme, rythmes):
    script = install_script(PLATFORM_BY_ID[plateforme], asset("5.24.1", plateforme), "5.24.1", "Client")

    assert all(rythme in script for rythme in rythmes)


def test_le_nom_de_l_archive_dit_le_client_la_plateforme_et_la_version():
    assert bundle_name("Cabinet Dupont & Fils", PLATFORM_BY_ID["macos"], "5.24.1") == \
        "v0cday-osquery-cabinet-dupont-fils-macos-5.24.1.tar.gz"
    assert bundle_name("", PLATFORM_BY_ID["windows-x64"], "5.24.1") == "v0cday-osquery-client-windows-x64-5.24.1.zip"


# ── Archives ─────────────────────────────────────────────────────────────────

def test_l_archive_linux_contient_le_paquet_intact_et_la_configuration(tmp_path):
    fichiers = contenu_tar(archive(tmp_path, "linux-deb-x64"))

    assert set(fichiers) == {"osquery_5.24.1-1.linux_amd64.deb", "osquery.flags", "enroll_secret", "install.sh", "osquery-update.sh",
                             "osquery-uninstall.sh",
                             "README.txt", "v0cday-ca.pem", "SHA256SUMS"}
    assert fichiers["osquery_5.24.1-1.linux_amd64.deb"][0] == PAQUET
    assert fichiers["enroll_secret"] == (b"secret-du-client", 0o600)
    assert fichiers["install.sh"][1] == 0o755
    assert fichiers["v0cday-ca.pem"][0].decode() == CA


def test_les_empreintes_de_l_archive_sont_justes(tmp_path):
    fichiers = contenu_tar(archive(tmp_path, "linux-rpm-arm64"))
    sommes = dict(reversed(ligne.split("  ")) for ligne in fichiers["SHA256SUMS"][0].decode().splitlines())

    assert sommes.pop("osquery-5.24.1-1.linux.aarch64.rpm") == asset("5.24.1", "linux-rpm-arm64").sha256
    for nom, empreinte in sommes.items():
        assert hashlib.sha256(fichiers[nom][0]).hexdigest() == empreinte


def test_l_archive_windows_est_un_zip_avec_un_script_powershell(tmp_path):
    with zipfile.ZipFile(archive(tmp_path, "windows-x64")) as zip_:
        noms = {n.split("/", 1)[1] for n in zip_.namelist()}
        paquet = zip_.read(next(n for n in zip_.namelist() if n.endswith(".msi")))

    assert noms == {"osquery-5.24.1.msi", "osquery.flags", "enroll_secret", "install.ps1", "osquery-update.ps1",
                    "osquery-uninstall.ps1", "README.txt",
                    "v0cday-ca.pem", "SHA256SUMS"}
    assert paquet == PAQUET


def test_sans_ca_propre_l_archive_n_en_contient_pas(tmp_path):
    fichiers = contenu_tar(archive(tmp_path, "macos", ca=None))

    assert "v0cday-ca.pem" not in fichiers and b"tls_server_certs" not in fichiers["osquery.flags"][0]


# ── CA de la plateforme ──────────────────────────────────────────────────────

def test_seul_un_certificat_pem_est_accepte_comme_ca(tmp_path):
    bon, cle, autre = tmp_path / "ca.pem", tmp_path / "cle.pem", tmp_path / "autre.pem"
    bon.write_text(CA)
    cle.write_text(CA + "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n" + CA)
    autre.write_text("pas un certificat")

    assert server_ca(bon) == CA
    assert server_ca(cle) is None and server_ca(autre) is None and server_ca(tmp_path / "absent.pem") is None
