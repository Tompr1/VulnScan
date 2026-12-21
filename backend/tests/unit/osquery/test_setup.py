"""
Les installateurs en un seul fichier : ouverts comme le ferait le système
qui les reçoit, avec ses propres outils quand ils sont là.
"""
import gzip
import io
import re
import shutil
import subprocess
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from app.osquery import bundle, setup
from app.osquery.bundle import AgentAddress
from app.osquery.packages import PLATFORM_BY_ID, asset
from app.osquery.setup import xar

ADRESSE = AgentAddress("192.168.2.11", "/agent/publicAbc123/v1")
CLIENT = 'Cabinet "Dupont" & Fils $(reboot)'
PAQUET = b"paquet officiel" * 50
DISTRIBUE = {"Bom": b"bom", "Payload": b"charge utile", "Scripts": xar.scripts_archive({"preinstall": (b"#!/bin/sh\n", 0o755)}), "PackageInfo": b'<pkg-info identifier="io.osquery.agent"/>'}


def paquet(dossier: Path, plateforme) -> Path:
    fichier = dossier / asset("5.24.1", plateforme).name
    if plateforme == "macos":
        xar.write(fichier, DISTRIBUE)
    else:
        fichier.write_bytes(PAQUET)
    return fichier


def installateur(dossier: Path, plateforme: str) -> Path:
    p, a = PLATFORM_BY_ID[plateforme], asset("5.24.1", plateforme)
    travail = dossier / "travail"
    travail.mkdir()
    fichiers = bundle.client_files(platform=p, version="5.24.1", asset=a, client=CLIENT, address=ADRESSE, secret="le-secret", ca_pem="CA\n")
    sortie = dossier / "sortie"
    setup.write_setup(sortie, travail, platform=p, version="5.24.1", asset=a, package=paquet(dossier, plateforme), client=CLIENT, files=fichiers)
    return sortie


def desinstallateur(dossier: Path, ident: str) -> Path:
    choix = next(u for u in setup.UNINSTALLERS if u.id == ident)
    travail = dossier / "travail"
    travail.mkdir()
    sortie = dossier / "sortie"
    setup.write_uninstaller(sortie, travail, uninstaller=choix, client=CLIENT, script=bundle.uninstall_script(choix.system, ADRESSE, CLIENT))
    return sortie


def cpio(archive: bytes) -> dict[str, tuple[bytes, int]]:
    brut, a, fichiers = gzip.decompress(archive), 0, {}
    while True:
        mode, nom, taille = int(brut[a + 18:a + 24], 8), int(brut[a + 59:a + 65], 8), int(brut[a + 65:a + 76], 8)
        titre = brut[a + 76:a + 76 + nom - 1].decode()
        if titre == "TRAILER!!!":
            return fichiers
        debut = a + 76 + nom
        fichiers[titre] = (brut[debut:debut + taille], mode & 0o7777)
        a = debut + taille


def deb(fichier: Path) -> tuple[dict, dict]:
    brut, a, parties = fichier.read_bytes(), 8, {}
    assert brut.startswith(b"!<arch>\n")
    while a < len(brut):
        nom, taille = brut[a:a + 16].decode().strip(), int(brut[a + 48:a + 58])
        parties[nom] = brut[a + 60:a + 60 + taille]
        a += 60 + taille + taille % 2
    assert list(parties) == ["debian-binary", "control.tar.gz", "data.tar.gz"]

    def ouvrir(octets):
        with tarfile.open(fileobj=io.BytesIO(octets)) as tar:
            return {m.name: (tar.extractfile(m).read(), m.mode, m.uid) for m in tar if m.isfile()}
    return ouvrir(parties["control.tar.gz"]), ouvrir(parties["data.tar.gz"])


# ── macOS ────────────────────────────────────────────────────────────────────

def test_le_pkg_porte_le_paquet_officiel_intact_puis_les_reglages(tmp_path):
    contenu = xar.read(installateur(tmp_path, "macos"))
    plan = ET.fromstring(contenu["Distribution"])

    assert {n: contenu[f"osquery.pkg/{n}"] for n in DISTRIBUE} == DISTRIBUE
    assert [r.get("id") for r in plan.find("choice")] == ["io.osquery.agent", "io.v0cday.osquery-settings"]
    assert plan.find("options").get("hostArchitectures") == "arm64,x86_64"
    scripts = cpio(contenu["settings.pkg/Scripts"])
    assert scripts["./enroll_secret"] == (b"le-secret", 0o600) and scripts["./postinstall"][1] == 0o755
    assert b"install.sh --osquery-installed" in scripts["./postinstall"][0]


def test_le_desinstallateur_mac_n_installe_aucun_fichier(tmp_path):
    contenu = xar.read(desinstallateur(tmp_path, "macos"))

    assert not any(n.endswith("Payload") for n in contenu)
    assert set(cpio(contenu["uninstall.pkg/Scripts"])) == {".", "./postinstall", "./osquery-uninstall.sh"}


@pytest.mark.skipif(shutil.which("pkgutil") is None, reason="macOS seulement")
def test_macos_lit_le_pkg(tmp_path):
    fichier = installateur(tmp_path, "macos").rename(tmp_path / "osquery.pkg")

    fait = subprocess.run(["pkgutil", "--expand", str(fichier), str(tmp_path / "ouvert")], capture_output=True, text=True)

    assert fait.returncode == 0, fait.stderr
    assert (tmp_path / "ouvert/settings.pkg/Scripts/install.sh").exists()


def test_un_fichier_qui_n_est_pas_un_pkg_est_refuse(tmp_path):
    (tmp_path / "faux.pkg").write_bytes(b"xar?" + b"\0" * 60)

    with pytest.raises(xar.NotAnArchive):
        xar.read(tmp_path / "faux.pkg")


# ── Linux ────────────────────────────────────────────────────────────────────

def test_le_deb_garde_le_secret_pour_root_et_lance_l_installation(tmp_path):
    controle, fichiers = deb(installateur(tmp_path, "linux-deb-x64"))
    dossier = "./opt/v0cday/osquery-installer"

    assert fichiers[f"{dossier}/{asset('5.24.1', 'linux-deb-x64').name}"][0] == PAQUET
    assert fichiers[f"{dossier}/enroll_secret"] == (b"le-secret", 0o600, 0)
    assert b"Architecture: amd64\n" in controle["./control"][0]
    assert b"launch.sh" in controle["./postinst"][0] and b"osquery-uninstall.sh" in controle["./prerm"][0]


def test_une_mise_a_niveau_du_deb_ne_desinstalle_rien(tmp_path):
    controle, _ = deb(installateur(tmp_path, "linux-deb-x64"))

    assert '[ "$1" = remove ]' in controle["./prerm"][0].decode()


@pytest.mark.parametrize("ident, lecteur", [("linux-deb-arm64", ["dpkg-deb", "--info"]), ("linux-rpm-x64", ["rpm", "-qp", "--scripts"])])
def test_linux_lit_les_paquets(tmp_path, ident, lecteur):
    if shutil.which(lecteur[0]) is None or not setup.available(PLATFORM_BY_ID[ident].kind):
        pytest.skip(f"{lecteur[0]} absent")

    fait = subprocess.run([*lecteur, str(installateur(tmp_path, ident))], capture_output=True, text=True)

    assert fait.returncode == 0, fait.stderr


# ── Windows ──────────────────────────────────────────────────────────────────

@pytest.mark.skipif(shutil.which("makensis") is None, reason="makensis absent")
@pytest.mark.parametrize("fabrique, ident", [(installateur, "windows-x64"), (desinstallateur, "windows")])
def test_le_exe_demande_les_droits_d_administrateur(tmp_path, fabrique, ident):
    contenu = fabrique(tmp_path, ident).read_bytes()

    assert contenu.startswith(b"MZ") and b'level="requireAdministrator"' in contenu


def test_sans_l_outil_le_format_n_est_pas_propose(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)

    assert not setup.available("exe") and not setup.available("rpm") and setup.available("pkg") and setup.available("deb")
    with pytest.raises(setup.SetupUnavailable):
        installateur(tmp_path, "windows-x64")


# ── Scripts ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("systeme", ["linux", "macos", "windows"])
def test_le_script_de_desinstallation_est_complet_et_sans_secret(systeme):
    texte = bundle.uninstall_script(systeme, ADRESSE, CLIENT)

    assert not re.search(r"@@\w+", texte) and "$(reboot)" not in texte
    assert "/agent/publicAbc123/v1/update" in texte and "/agent/publicAbc123/v1/enroll" in texte
    assert (b"\r\n" in texte.encode()) == (systeme == "windows")
