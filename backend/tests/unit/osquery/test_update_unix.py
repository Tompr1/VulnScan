"""
Le programme de mise à jour de Linux et macOS, exécuté pour de vrai dans un
dossier temporaire : ses chemins y sont déplacés et toutes les commandes qui
toucheraient le système (dpkg, rpm, installer, launchctl, curl…) sont des
imitations qui notent leurs appels.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from app.osquery.bundle import AgentAddress, update_program
from app.osquery.packages import PLATFORM_BY_ID

pytestmark = pytest.mark.skipif(shutil.which("sh") is None or os.name != "posix", reason="shell POSIX seulement")

PAQUET = b"paquet officiel osquery"
SIGNATURE_MAC = ('   Status: signed by a developer certificate issued by Apple for distribution\n'
                 '   Certificate Chain:\n    1. Developer ID Installer: OSQUERY A Series of LF Projects, LLC (3522FA9PXF)')
SIGNATURE_RPM = "    Header V4 RSA/SHA512 Signature, key ID c9d8b80b: OK\n    MD5 digest: OK"

IMITATIONS = {
    "id": "echo 0",
    "sleep": "exit 0",
    "curl": r'''
for a in "$@"; do last=$a; done
prev=; for a in "$@"; do case "$prev" in --output) out=$a ;; --data) body=$a ;; esac; prev=$a; done
echo "curl $*" >> "$R/appels"
body=$(cat "${body#@}")
[ -e "$R/hors-ligne" ] && exit 7
case "$last" in
  */update) echo "$body" > "$R/demande"; cp "$R/reponse" "$out" ;;
  */update/removed) echo "$body" > "$R/demande-retrait"; echo "known=yes" > "$out" ;;
  */update/package) echo "$body" > "$R/demande-paquet"; [ -e "$R/paquet" ] && cp "$R/paquet" "$out" ;;
esac''',
    "installe": r'''
echo "installe $*" >> "$R/appels"
[ -e "$R/installation-en-panne" ] && exit 1
echo "configuration du paquet" > "$R/conf/osquery.flags"
sed -n 's/^version=//p' "$R/reponse" > "$R/version"''',
    "dpkg": 'exec "$S/installe" dpkg "$@"',
    "installer": 'exec "$S/installe" installer "$@"',
    "rpm": r'''
case "$*" in
  *--import*) exit 0 ;;
  *-Kv*) cat "$R/signature"; exit 0 ;;
  *) exec "$S/installe" rpm "$@" ;;
esac''',
    "pkgutil": 'cat "$R/signature"; [ -s "$R/signature" ]',
    "relance": r'''echo "relance" >> "$R/appels"''',
    "systemctl": r'''
case "$1" in restart) exec "$S/relance" ;; is-active) [ ! -e "$R/ne-demarre-pas" ] ;; esac''',
    "launchctl": r'''
case "$1" in kickstart) exec "$S/relance" ;; print) [ -e "$R/ne-demarre-pas" ] || echo "state = running" ;; esac''',
    "pgrep": '[ ! -e "$R/ne-demarre-pas" ]',
}


class Poste:
    """Un appareil avec osquery installé, et une plateforme qui répond."""

    def __init__(self, racine: Path, plateforme: str, version: str):
        self.racine, self.plateforme = racine, plateforme
        outils = racine / "outils"
        outils.mkdir()
        (racine / "conf").mkdir()
        (racine / "conf/osquery.flags").write_text("configuration du client")
        (racine / "conf/enroll_secret").write_text("secret")
        for nom, corps in {**IMITATIONS, "osqueryd": 'echo "osqueryd version $(cat "$R/version")"'}.items():
            (outils / nom).write_text(f'#!/bin/sh\nR="{racine}"; S="{outils}"\n{corps}\n')
            (outils / nom).chmod(0o755)
        (racine / "version").write_text(version)
        (racine / "signature").write_text(SIGNATURE_MAC if plateforme == "macos" else SIGNATURE_RPM)
        (racine / "paquet").write_bytes(PAQUET)
        self.repondre("action=none\n")
        script = update_program(PLATFORM_BY_ID[plateforme], AgentAddress("192.168.2.11", "/agent/publicAbc123/v1"), "Client")
        script = re.sub(r"PATH=\S+", f'PATH="{outils}:/usr/bin:/bin"', script, count=1)
        script = re.sub(r'STATE=.*', f'STATE="{racine}/etat"', script)
        script = re.sub(r"CONF_DIR=/.*", f'CONF_DIR="{racine}/conf"', script)
        script = re.sub(r"OSQUERYD=/\S+", f'OSQUERYD="{outils}/osqueryd"', script)
        script = script.replace("/usr/sbin/", "").replace("/etc/init.d/osqueryd restart", f'"{outils}/relance"')
        self.script = racine / "osquery-update.sh"
        self.script.write_text(script)

    def repondre(self, texte):
        (self.racine / "reponse").write_text(texte)

    def proposer(self, version="5.24.1", empreinte=None):
        self.repondre(f"action=update\nversion={version}\nsha256={empreinte or hashlib.sha256(PAQUET).hexdigest()}\nsize=1\n")

    def panne(self, nom):
        (self.racine / nom).touch()

    def lancer(self, *arguments):
        return subprocess.run(["sh", str(self.script), *arguments], capture_output=True, text=True, timeout=30)

    @property
    def etat(self) -> set[str]:
        return {n for n in os.listdir(self.racine / "etat/status") if not n.startswith("key_")}

    @property
    def appels(self) -> str:
        fichier = self.racine / "appels"
        return fichier.read_text() if fichier.exists() else ""

    @property
    def installe(self) -> bool:
        return "installe " in self.appels


@pytest.fixture
def poste(tmp_path):
    def creer(plateforme="linux-deb-x64", version="5.23.1"):
        return Poste(tmp_path, plateforme, version)
    return creer


PLATEFORMES = ["linux-deb-x64", "linux-rpm-x64", "macos"]


@pytest.mark.parametrize("plateforme", PLATEFORMES)
def test_un_agent_en_retard_est_mis_a_jour_et_garde_sa_configuration(poste, plateforme):
    pc = poste(plateforme)
    pc.proposer()

    fait = pc.lancer()

    assert fait.returncode == 0, fait.stderr
    assert pc.etat == {f"check_ok_5.23.1_{plateforme}", f"update_updated_5.24.1_{plateforme}"}
    assert (pc.racine / "conf/osquery.flags").read_text() == "configuration du client"
    assert "relance" in pc.appels
    assert not (pc.racine / "etat/work").exists()


def test_la_cle_reste_la_meme_et_signe_les_demandes(poste):
    pc = poste()
    pc.lancer("--prepare")
    [cle] = os.listdir(pc.racine / "etat/status")
    pc.proposer()

    pc.lancer()

    demande, paquet = json.loads((pc.racine / "demande").read_text()), json.loads((pc.racine / "demande-paquet").read_text())
    assert re.fullmatch(r"key_[0-9a-f]{64}", cle) and cle in os.listdir(pc.racine / "etat/status")
    assert demande == {"key": cle[4:], "platform": "linux-deb-x64", "installed": "5.23.1"}
    assert paquet == {**demande, "version": "5.24.1"}


def test_deux_appareils_n_ont_pas_la_meme_cle_et_elle_n_est_lisible_que_par_root(tmp_path):
    cles = set()
    for nom in ("a", "b"):
        (tmp_path / nom).mkdir()
        pc = Poste(tmp_path / nom, "linux-deb-x64", "5.23.1")
        pc.lancer("--prepare")
        cles |= set(os.listdir(pc.racine / "etat/status"))
        assert (pc.racine / "etat/status").stat().st_mode & 0o777 == 0o700

    assert len(cles) == 2


def test_sans_mise_a_jour_a_faire_rien_n_est_installe(poste):
    pc = poste()

    assert pc.lancer().returncode == 0
    assert pc.etat == {"check_ok_5.23.1_linux-deb-x64"} and not pc.installe


def test_un_paquet_different_de_son_empreinte_n_est_pas_installe(poste):
    pc = poste()
    pc.proposer(empreinte="0" * 64)

    pc.lancer()

    assert "update_digest_5.24.1_linux-deb-x64" in pc.etat and not pc.installe


@pytest.mark.parametrize("plateforme, signature", [
    ("macos", ""),
    ("macos", "   Status: no signature"),
    ("macos", SIGNATURE_MAC.replace("3522FA9PXF", "AAAAAAAAAA")),
    ("macos", SIGNATURE_MAC.replace("by a developer certificate issued by Apple for distribution", "by untrusted certificate")),
    # Le nom d'osquery ailleurs que sur le certificat qui signe.
    ("macos", SIGNATURE_MAC.replace("OSQUERY A Series of LF Projects, LLC (3522FA9PXF)", "Autre (AAAAAAAAAA)\n    2. Developer ID Installer: Faux (3522FA9PXF)")),
    ("linux-rpm-x64", "    MD5 digest: OK\n    Payload SHA256 digest: OK"),
    ("linux-rpm-x64", SIGNATURE_RPM.replace("c9d8b80b: OK", "deadbeef: NOKEY")),
    ("linux-rpm-x64", SIGNATURE_RPM.replace("c9d8b80b: OK", "c9d8b80b: BAD")),
    ("linux-rpm-x64", SIGNATURE_RPM + "\n    V4 RSA/SHA256 Signature, key ID deadbeef: NOKEY"),
])
def test_un_paquet_que_osquery_n_a_pas_signe_n_est_pas_installe(poste, plateforme, signature):
    pc = poste(plateforme)
    (pc.racine / "signature").write_text(signature)
    pc.proposer()

    pc.lancer()

    assert f"update_signature_5.24.1_{plateforme}" in pc.etat and not pc.installe


@pytest.mark.parametrize("reponse", [
    "", "bonjour\n", "action=update\n", "action=update\nversion=5.24.1\n",
    "action=update\nversion=5.24.1; reboot\nsha256=" + "0" * 64 + "\n",
    "action=update\nversion=$(reboot)\nsha256=" + "0" * 64 + "\n",
    "action=update\nversion=../../5.24.1\nsha256=" + "0" * 64 + "\n",
    "action=run\nversion=5.24.1\nsha256=" + "0" * 64 + "\ncommand=reboot\n",
])
def test_une_reponse_qui_n_est_pas_une_mise_a_jour_ne_fait_rien(poste, reponse):
    pc = poste()
    pc.repondre(reponse)

    pc.lancer()

    assert pc.etat == {"check_bad-answer_5.23.1_linux-deb-x64"}
    assert not pc.installe and not (pc.racine / "demande-paquet").exists()


@pytest.mark.parametrize("version", ["5.23.1", "5.22.1", "5.9.9", "4.99.99"])
def test_une_version_plus_ancienne_ou_egale_est_refusee(poste, version):
    pc = poste()
    pc.proposer(version)

    pc.lancer()

    assert pc.etat == {"check_bad-answer_5.23.1_linux-deb-x64"} and not pc.installe


def test_une_plateforme_injoignable_est_signalee(poste):
    pc = poste()
    pc.panne("hors-ligne")

    pc.lancer()

    assert pc.etat == {"check_no-contact_5.23.1_linux-deb-x64"}


def test_sans_curl_ni_wget_la_vraie_raison_est_donnee(poste):
    pc = poste()
    (pc.racine / "outils/curl").unlink()
    # Le PATH de l'imitation finit par celui du système, où curl existe.
    systeme = pc.racine / "systeme"
    systeme.mkdir()
    for outil in ("sh", "cat", "rm", "mkdir", "chmod", "find", "sed", "head", "touch", "od", "tr", "dd", "awk", "cut", "grep"):
        if shutil.which(outil):
            (systeme / outil).symlink_to(shutil.which(outil))
    pc.script.write_text(pc.script.read_text().replace(":/usr/bin:/bin", f":{systeme}", 1))

    pc.lancer()

    assert pc.etat == {"check_no-downloader_5.23.1_linux-deb-x64"}


def test_la_cle_n_apparait_pas_sur_la_ligne_de_commande(poste):
    pc = poste()
    pc.proposer()

    pc.lancer()

    [cle] = [n[4:] for n in os.listdir(pc.racine / "etat/status") if n.startswith("key_")]
    assert pc.appels.count("curl ") == 2 and cle not in pc.appels


def test_un_paquet_non_telecharge_est_signale(poste):
    pc = poste()
    pc.proposer()
    (pc.racine / "paquet").unlink()

    pc.lancer()

    assert "update_download_5.24.1_linux-deb-x64" in pc.etat and not pc.installe


@pytest.mark.parametrize("plateforme", PLATEFORMES)
def test_une_installation_ratee_laisse_l_agent_configure_et_relance(poste, plateforme):
    pc = poste(plateforme)
    pc.proposer()
    pc.panne("installation-en-panne")

    pc.lancer()

    assert f"update_install_5.24.1_{plateforme}" in pc.etat
    assert "relance" in pc.appels and (pc.racine / "conf/osquery.flags").read_text() == "configuration du client"


@pytest.mark.parametrize("plateforme", PLATEFORMES)
def test_un_osquery_qui_ne_demarre_pas_est_signale(poste, plateforme):
    pc = poste(plateforme)
    pc.proposer()
    pc.panne("ne-demarre-pas")

    pc.lancer()

    assert f"update_start_5.24.1_{plateforme}" in pc.etat


def test_une_version_qui_a_echoue_n_est_retentee_que_le_lendemain(poste):
    pc = poste()
    pc.proposer(empreinte="0" * 64)
    pc.lancer()
    pc.proposer()

    pc.lancer()
    aussitot = pc.installe
    echec = pc.racine / "etat/status/update_digest_5.24.1_linux-deb-x64"
    hier = time.time() - 23.5 * 3600
    os.utime(echec, (hier, hier))
    pc.lancer()

    assert (aussitot, pc.installe) == (False, True)


def test_une_autre_version_n_attend_pas_apres_un_echec(poste):
    pc = poste(version="5.22.1")
    pc.proposer("5.23.1", empreinte="0" * 64)
    pc.lancer()
    pc.proposer("5.24.1")

    pc.lancer()

    assert "update_updated_5.24.1_linux-deb-x64" in pc.etat


def test_osquery_desinstalle_n_est_jamais_remis(poste):
    pc = poste()
    pc.proposer()
    (pc.racine / "outils/osqueryd").unlink()

    fait = pc.lancer()

    assert fait.returncode == 0 and pc.etat == set() and not pc.installe


def test_osquery_desinstalle_a_la_main_est_signale_a_la_plateforme(poste):
    pc = poste()
    (pc.racine / "outils/osqueryd").unlink()

    pc.lancer()

    demande = json.loads((pc.racine / "demande-retrait").read_text())
    assert demande["by"] == "program" and re.fullmatch("[0-9a-f]{64}", demande["key"])


def test_osquery_perdu_par_une_mise_a_jour_ratee_est_signale_a_la_plateforme(poste):
    pc = poste()
    pc.proposer()
    pc.panne("installation-en-panne")
    pc.lancer()
    (pc.racine / "outils/osqueryd").unlink()
    pc.repondre("action=none\n")

    pc.lancer()

    assert json.loads((pc.racine / "demande").read_text())["installed"] == "unknown"
    assert pc.appels.count("installe ") == 1  # rien n'est réinstallé


def test_un_administrateur_peut_faire_reessayer_tout_de_suite(poste):
    pc = poste()
    pc.proposer(empreinte="0" * 64)
    pc.lancer()
    pc.proposer()
    pc.repondre((pc.racine / "reponse").read_text() + "retry=yes\n")

    pc.lancer()

    assert "update_updated_5.24.1_linux-deb-x64" in pc.etat


def test_la_ca_de_la_plateforme_est_exigee_quand_l_installateur_l_a_apportee(poste):
    pc = poste()
    pc.lancer()
    (pc.racine / "conf/v0cday-ca.pem").write_text("ca")
    pc.lancer()

    sans, avec = pc.appels.splitlines()
    assert "--cacert" not in sans and f"--cacert {pc.racine}/conf/v0cday-ca.pem" in avec
    assert all("--proto =https" in a and "--insecure" not in a and " -k " not in a for a in (sans, avec))


def test_le_programme_refuse_de_tourner_sans_etre_root(poste):
    pc = poste()
    (pc.racine / "outils/id").write_text("#!/bin/sh\necho 501\n")

    assert pc.lancer().returncode == 1
    assert not (pc.racine / "etat").exists()
