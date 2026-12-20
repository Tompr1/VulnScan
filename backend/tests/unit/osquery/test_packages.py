"""
Les paquets officiels d'osquery : catalogue figé avec leurs empreintes,
téléchargés une fois, vérifiés avant chaque usage, refusés s'ils diffèrent.
"""
import hashlib
import io
import re

import pytest

from app.osquery import packages
from app.osquery.packages import (
    DEFAULT_VERSION, PLATFORMS, RELEASES, VERSIONS, Asset, PackageStore, PackageUnavailable, UnknownPackage, asset,
)

CONTENU = b"paquet officiel " * 1000
EMPREINTE = hashlib.sha256(CONTENU).hexdigest()


class FauxGitHub:
    """Sert des octets par URL et compte les téléchargements."""

    def __init__(self, contenu=CONTENU, erreur=None):
        self.contenu = contenu
        self.erreur = erreur
        self.demandes = []

    def __call__(self, url):
        self.demandes.append(url)
        if self.erreur:
            raise self.erreur
        return io.BytesIO(self.contenu)


@pytest.fixture
def paquet_epingle(monkeypatch):
    """Un faux paquet épinglé pour linux-deb-x64 en 9.9.9."""
    epingle = Asset("osquery_9.9.9-1.linux_amd64.deb", EMPREINTE, len(CONTENU))
    monkeypatch.setitem(packages.RELEASES, "9.9.9", {"linux-deb-x64": epingle})
    return epingle


# ── Catalogue ────────────────────────────────────────────────────────────────

def test_chaque_version_proposee_a_un_paquet_par_plateforme():
    for version in VERSIONS:
        assert set(RELEASES[version]) == {p.id for p in PLATFORMS}
        for epingle in RELEASES[version].values():
            assert re.fullmatch(r"[0-9a-f]{64}", epingle.sha256) and epingle.size > 1_000_000
            assert version in epingle.name


def test_la_version_par_defaut_est_la_plus_recente():
    assert DEFAULT_VERSION == VERSIONS[0] == "5.24.1"


def test_les_noms_suivent_ceux_des_publications_officielles():
    assert asset("5.24.1", "windows-x64").name == "osquery-5.24.1.msi"
    assert asset("5.24.1", "windows-arm64").name == "osquery-5.24.1.windows_arm64.zip"
    assert asset("5.24.1", "macos").name == "osquery-5.24.1.pkg"
    assert asset("5.24.1", "linux-deb-arm64").name == "osquery_5.24.1-1.linux_arm64.deb"
    assert asset("5.24.1", "linux-rpm-x64").name == "osquery-5.24.1-1.linux.x86_64.rpm"


def test_une_empreinte_verifiee_a_la_main_figure_au_catalogue():
    # Paquet téléchargé et vérifié pendant le développement (osquery 5.24.1, deb arm64).
    assert asset("5.24.1", "linux-deb-arm64").sha256 == "6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64"


@pytest.mark.parametrize("version, plateforme", [("1.0.0", "macos"), ("5.24.1", "solaris")])
def test_une_version_ou_une_plateforme_inconnue_est_refusee(version, plateforme):
    with pytest.raises(UnknownPackage):
        asset(version, plateforme)


# ── Téléchargement et cache ──────────────────────────────────────────────────

def test_le_paquet_est_telecharge_une_fois_puis_servi_du_cache(tmp_path, paquet_epingle):
    github = FauxGitHub()
    depot = PackageStore(tmp_path, "https://miroir.example/osquery/", github)

    premier = depot.path("9.9.9", "linux-deb-x64")
    second = depot.path("9.9.9", "linux-deb-x64")

    assert premier == second and premier.read_bytes() == CONTENU
    assert github.demandes == ["https://miroir.example/osquery/9.9.9/osquery_9.9.9-1.linux_amd64.deb"]
    assert depot.cached("9.9.9", "linux-deb-x64")


def test_un_paquet_qui_ne_correspond_pas_a_l_empreinte_est_refuse_et_pas_garde(tmp_path, paquet_epingle):
    depot = PackageStore(tmp_path, fetch=FauxGitHub(contenu=b"x" * len(CONTENU)))

    with pytest.raises(PackageUnavailable, match="SHA-256"):
        depot.path("9.9.9", "linux-deb-x64")

    assert list(tmp_path.rglob("*")) == [tmp_path / "9.9.9"]


def test_un_paquet_plus_gros_que_l_officiel_est_interrompu(tmp_path, paquet_epingle):
    depot = PackageStore(tmp_path, fetch=FauxGitHub(contenu=CONTENU + b"!"))

    with pytest.raises(PackageUnavailable, match="larger"):
        depot.path("9.9.9", "linux-deb-x64")


def test_une_erreur_reseau_devient_une_indisponibilite(tmp_path, paquet_epingle):
    depot = PackageStore(tmp_path, fetch=FauxGitHub(erreur=OSError("réseau coupé")))

    with pytest.raises(PackageUnavailable, match="réseau coupé"):
        depot.path("9.9.9", "linux-deb-x64")


def test_un_paquet_modifie_dans_le_cache_est_retelecharge(tmp_path, paquet_epingle):
    github = FauxGitHub()
    depot = PackageStore(tmp_path, fetch=github)
    chemin = depot.path("9.9.9", "linux-deb-x64")
    chemin.write_bytes(b"piege")

    assert depot.path("9.9.9", "linux-deb-x64").read_bytes() == CONTENU
    assert len(github.demandes) == 2
