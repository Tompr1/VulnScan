"""
Le script de désinstallation de Linux et macOS, exécuté pour de vrai dans un
dossier temporaire : tous ses chemins y sont déplacés et les commandes qui
toucheraient le système sont des imitations qui notent leurs appels.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.osquery.bundle import AgentAddress, uninstall_script

pytestmark = pytest.mark.skipif(shutil.which("sh") is None or os.name != "posix", reason="shell POSIX seulement")

CLE = "ab" * 32
ADRESSE = AgentAddress("192.168.2.11", "/agent/publicAbc123/v1")
SYSTEMES = ["deb", "rpm", "macos"]

IMITATIONS = {
    "id": "echo 0",
    "sleep": "exit 0",
    "curl": r'''
for a in "$@"; do last=$a; done
prev=; for a in "$@"; do case "$prev" in --output) out=$a ;; --data) body=$a ;; --cacert) ca=$a ;; esac; prev=$a; done
[ -e "$R/hors-ligne" ] && exit 7
echo "$last" > "$R/adresse"; cat "${body#@}" > "$R/demande"; [ -n "$ca" ] && cp "$ca" "$R/ca-utilisee"
cp "$R/reponse" "$out"''',
    "dpkg-query": 'for a in "$@"; do p=$a; done; [ ! -e "$R/paquets/deb-$p" ] || echo installed',
    "dpkg": r'''echo "dpkg $*" >> "$R/appels"; [ -e "$R/retrait-en-panne" ] && exit 1; rm -f "$R/paquets/deb-$2"''',
    "rpm": r'''
case "$1" in -q) [ -e "$R/paquets/rpm-$2" ]; exit ;; esac
echo "rpm $*" >> "$R/appels"; [ -e "$R/retrait-en-panne" ] && exit 1; rm -f "$R/paquets/rpm-$2"''',
    "systemctl": r'''
echo "systemctl $*" >> "$R/appels"
case "$*" in "is-active v0cday-osquery-update.service")
  n=$(cat "$R/visites" 2>/dev/null || echo 0); [ "$n" -gt 0 ] || { echo inactive; exit 3; }
  echo $((n - 1)) > "$R/visites"; echo activating ;; esac''',
    "launchctl": 'echo "launchctl $*" >> "$R/appels"; [ "$1" != print ]',
    "pkgutil": 'echo "pkgutil $*" >> "$R/appels"',
}


class Poste:
    """Un appareil où v0cday a installé osquery."""

    def __init__(self, racine: Path, systeme: str):
        self.racine, self.systeme = racine, systeme
        self.disque = racine / "disque"
        outils = racine / "outils"
        for dossier in (outils, racine / "paquets", self.disque, racine / "tmp", self.disque / "run/systemd/system"):
            dossier.mkdir(parents=True)
        for nom, corps in IMITATIONS.items():
            (outils / nom).write_text(f'#!/bin/sh\nR="{racine}"\n{corps}\n')
            (outils / nom).chmod(0o755)
        self.repondre("known=yes\n")

        if systeme == "macos":
            programme = etat = "Library/Application Support/v0cday/osquery-updater"
            self.conf = self.disque / "private/var/osquery"
            fichiers = ["opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd", "private/var/log/osquery/x.log",
                        "Library/LaunchDaemons/io.osquery.agent.plist", "Library/LaunchDaemons/io.v0cday.osquery-update.plist"]
        else:
            programme, etat = "opt/v0cday/osquery-updater", "var/lib/v0cday/osquery-updater"
            self.conf = self.disque / "etc/osquery"
            fichiers = ["opt/osquery/bin/osqueryd", "var/osquery/osquery.db/x", "var/log/osquery/x.log", "etc/default/osqueryd",
                        "etc/systemd/system/v0cday-osquery-update.timer", "etc/systemd/system/v0cday-osquery-update.service"]
            (racine / f"paquets/{systeme}-osquery").touch()
        for fichier in [*fichiers, f"{programme}/osquery-update.sh", f"{etat}/status/key_{CLE}"]:
            self.poser(fichier)
        self.conf.mkdir(parents=True, exist_ok=True)
        (self.conf / "osquery.flags").write_text(f"--tls_hostname=192.168.2.11\n--enroll_tls_endpoint={ADRESSE.path_prefix}/enroll\n")
        (self.conf / "enroll_secret").write_text("secret")
        (self.conf / "v0cday-ca.pem").write_text("ca de la plateforme")

        script = uninstall_script("macos" if systeme == "macos" else "linux", ADRESSE, "Client")
        # Chaque chemin absolu du système est déplacé dans le disque du poste.
        script = re.sub(r"(?<![\w$}/.\"*])/(opt|etc|var|private|Library|run|usr/local)(?=/)", rf"{self.disque}/\1", script)
        script = script.replace('"/Library/Application Support', f'"{self.disque}/Library/Application Support')
        script = re.sub(r"PATH=\S+", f'PATH="{outils}:/usr/bin:/bin" TMPDIR="{racine}/tmp"', script, count=1)
        self.script = racine / "osquery-uninstall.sh"
        self.script.write_text(script)

    def poser(self, chemin):
        fichier = self.disque / chemin
        fichier.parent.mkdir(parents=True, exist_ok=True)
        fichier.write_text("x")

    def repondre(self, texte):
        (self.racine / "reponse").write_text(texte)

    def lancer(self, *arguments):
        return subprocess.run(["sh", str(self.script), *arguments], capture_output=True, text=True, timeout=30)

    @property
    def appels(self):
        return (self.racine / "appels").read_text() if (self.racine / "appels").exists() else ""

    @property
    def restes(self):
        return sorted(str(f.relative_to(self.disque)) for f in self.disque.rglob("*") if f.is_file())


@pytest.fixture(params=SYSTEMES)
def poste(request, tmp_path):
    return Poste(tmp_path, request.param)


@pytest.fixture
def debian(tmp_path):
    return Poste(tmp_path, "deb")


def test_tous_les_chemins_du_script_sont_deplaces_dans_ces_essais(poste):
    chemins = re.findall(r"(?<![\w$}/.\"*])/(?:opt|etc|var|private|Library)/\S*", poste.script.read_text().split("export LC_ALL", 1)[1])

    assert [c for c in chemins if not c.startswith(str(poste.disque))] == []


def test_il_ne_reste_rien_et_la_plateforme_le_sait(poste):
    fait = poste.lancer()

    assert fait.returncode == 0, fait.stderr
    assert poste.restes == []
    assert json.loads((poste.racine / "demande").read_text()) == {"key": CLE, "by": "script"}
    assert (poste.racine / "adresse").read_text() == "https://192.168.2.11/agent/publicAbc123/v1/update/removed\n"
    assert "the device shows as uninstalled" in fait.stdout


def test_la_ca_supprimee_sert_encore_a_prevenir_la_plateforme(poste):
    poste.lancer()

    assert (poste.racine / "ca-utilisee").read_text() == "ca de la plateforme"
    assert list((poste.racine / "tmp").iterdir()) == []


@pytest.mark.parametrize("systeme, retrait", [("deb", "dpkg --purge osquery"), ("rpm", "rpm -e osquery"), ("macos", "pkgutil --forget io.osquery.agent")])
def test_le_paquet_est_retire_par_l_outil_du_systeme(tmp_path, systeme, retrait):
    pc = Poste(tmp_path, systeme)

    pc.lancer()

    assert retrait in pc.appels


def test_le_paquet_de_l_installateur_unique_part_aussi(debian):
    (debian.racine / "paquets/deb-v0cday-osquery").touch()

    debian.lancer()

    assert "dpkg --purge v0cday-osquery\n" in debian.appels and list((debian.racine / "paquets").iterdir()) == []


@pytest.mark.parametrize("reponse", ["known=no\n", "", "autre chose"])
def test_une_plateforme_qui_ne_connait_pas_l_appareil_n_empeche_rien(poste, reponse):
    poste.repondre(reponse)

    fait = poste.lancer()

    assert fait.returncode == 0 and poste.restes == [] and "put the device in the trash" in fait.stdout


def test_hors_ligne_tout_est_retire_quand_meme(poste):
    (poste.racine / "hors-ligne").touch()

    fait = poste.lancer()

    assert fait.returncode == 0 and poste.restes == [] and "could not be told" in fait.stdout


def test_un_osquery_relie_a_autre_chose_n_est_pas_touche(poste):
    (poste.conf / "osquery.flags").write_text("--enroll_tls_endpoint=/api/fleet/enroll\n")
    avant = poste.restes

    refuse, force = poste.lancer(), None
    intact = poste.restes == avant and "purge" not in poste.appels
    force = poste.lancer("--force")

    assert (refuse.returncode, intact) == (3, True)
    assert force.returncode == 0 and poste.restes == []


def test_relancer_le_script_est_sans_effet(poste):
    poste.lancer()
    (poste.racine / "demande").unlink()

    fait = poste.lancer()

    assert fait.returncode == 0 and poste.restes == [] and not (poste.racine / "demande").exists()


@pytest.mark.parametrize("systeme", ["deb", "rpm"])
def test_un_retrait_qui_echoue_laisse_tout_pour_recommencer(tmp_path, systeme):
    pc = Poste(tmp_path, systeme)
    (tmp_path / "retrait-en-panne").touch()

    echec = pc.lancer()
    garde = (pc.conf / "osquery.flags").exists() and not (tmp_path / "demande").exists()
    (tmp_path / "retrait-en-panne").unlink()

    assert echec.returncode == 1 and garde
    assert pc.lancer().returncode == 0 and pc.restes == []


def test_une_mise_a_jour_en_cours_se_termine_d_abord(debian):
    (debian.racine / "visites").write_text("2")

    fait = debian.lancer()

    assert "waiting for its end" in fait.stdout and fait.returncode == 0
    assert debian.appels.index("is-active") < debian.appels.index("--purge")


def test_il_refuse_de_tourner_sans_etre_root(debian):
    (debian.racine / "outils/id").write_text("#!/bin/sh\necho 501\n")

    assert debian.lancer().returncode == 1 and "opt/osquery/bin/osqueryd" in debian.restes
