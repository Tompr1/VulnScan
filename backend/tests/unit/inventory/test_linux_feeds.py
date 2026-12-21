"""Lecture des avis de sécurité Debian, Ubuntu et Red Hat (documents réduits)."""
import io

import pytest

from app.inventory.linux import feeds
from app.inventory.linux.feeds import FeedFormatError, debian_fixes, rpm_fixes, ubuntu_fixes
from app.inventory.linux.releases import REDHAT, ROCKY
from tests.unit.inventory.linux_fixtures import avis, debian_tracker, osv_archive, redhat_archive, ubuntu_oval


def lu(fixes):
    return {p: {(f.cve_id, f.version) for f in fs} for p, fs in fixes.items()}


# ── Debian ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("morceau", [7, 64, 4 * 1024 * 1024])
def test_debian_ne_garde_que_les_cve_corrigees_quelle_que_soit_la_taille_des_morceaux(monkeypatch, morceau):
    monkeypatch.setattr(feeds, "_CHUNK", morceau)  # 7 octets : coupe au milieu d'un « é »

    lus = debian_fixes(io.BytesIO(debian_tracker()), ["bookworm", "trixie"])

    assert lu(lus["bookworm"]) == {
        "openssl": {("CVE-2026-77696", "3.0.22-1~deb12u2"), ("CVE-2026-9076", "3.0.20-1~deb12u2")},
        "linux": {("CVE-2026-20001", "6.1.195-1")},
    }
    assert lu(lus["trixie"]) == {"openssl": {("CVE-2026-77696", "3.5.9-1")}}
    assert {f.cve_id: f.minor for f in lus["bookworm"]["openssl"]} == {"CVE-2026-77696": False, "CVE-2026-9076": True}


@pytest.mark.parametrize("document", [b"", b"<html>maintenance</html>", b"[1]", b'{"a": 3}', debian_tracker()[:-40]])
def test_un_document_debian_tronque_ou_inattendu_est_refuse(document):
    with pytest.raises(FeedFormatError):
        debian_fixes(io.BytesIO(document), ["bookworm"])


# ── Ubuntu ───────────────────────────────────────────────────────────────────

def test_ubuntu_donne_version_corrigee_score_et_priorite():
    lus = ubuntu_fixes(io.BytesIO(ubuntu_oval()))

    openssl = {f.cve_id: f for f in lus["openssl"]}
    assert (openssl["CVE-2026-107493"].version, openssl["CVE-2026-107493"].cvss, openssl["CVE-2026-107493"].minor) == ("3.0.13-0ubuntu3.18", 7.7, False)
    assert openssl["CVE-2026-2000"].minor is True
    assert "attente" not in lus  # rien à installer pour l'instant


def test_les_cve_du_noyau_ubuntu_sont_reliees_par_leur_test():
    lus = ubuntu_fixes(io.BytesIO(ubuntu_oval()))

    assert lu(lus)["linux"] == {("CVE-2026-20001", "6.8.0-35.35"), ("CVE-2026-20002", "6.8.0-155.155")}
    assert {f.cve_id: f.cvss for f in lus["linux"]}["CVE-2026-20002"] is None


def test_un_correctif_reserve_a_ubuntu_pro_est_reconnu():
    lus = ubuntu_fixes(io.BytesIO(ubuntu_oval()))

    assert (lus["7zip"][0].paid, lus["openssl"][0].paid) == (True, False)


@pytest.mark.parametrize("document", [b"", b"pas du bzip2", ubuntu_oval()[:80]])
def test_un_oval_illisible_est_refuse(document):
    with pytest.raises(FeedFormatError):
        ubuntu_fixes(io.BytesIO(document))


# ── Famille Red Hat ──────────────────────────────────────────────────────────

def test_red_hat_garde_les_paquets_de_la_version_demandee():
    lus = rpm_fixes(io.BytesIO(redhat_archive()), REDHAT, ["9"])

    assert set(lus) == {"9"}
    # Ni avis retiré, ni OpenShift, ni RHEL 10, ni debuginfo, ni morceaux du noyau.
    assert set(lus["9"]) == {"openssl", "openssl-libs", "nodejs", "npm", "kernel", "kernel-core"}


def test_les_versions_mineures_de_rhel_10_comptent_pour_rhel_10():
    assert set(rpm_fixes(io.BytesIO(redhat_archive()), REDHAT, ["10"])["10"]) == {"bash"}


def test_une_cve_corrigee_deux_fois_l_est_des_la_premiere():
    [fix] = rpm_fixes(io.BytesIO(redhat_archive()), REDHAT, ["9"])["9"]["openssl-libs"]

    assert fix.version == "1:3.2.2-6.el9_5"


def test_chaque_flux_de_module_garde_son_correctif():
    nodejs = rpm_fixes(io.BytesIO(redhat_archive()), REDHAT, ["9"])["9"]["nodejs"]

    assert {(f.stream, f.cve_id) for f in nodejs} == {("nodejs:18", "CVE-2026-1003"), ("nodejs:20", "CVE-2026-1004")}


def test_un_module_dont_le_flux_n_est_pas_dit_est_ignore():
    archive = osv_archive(avis("RLSA-1", ["CVE-2026-1"], "Important: varnish security update", [("varnish", "0:6.0-1.module+el8+1")], "Rocky Linux:8"))

    assert rpm_fixes(io.BytesIO(archive), ROCKY, ["8"])["8"] == {}


@pytest.mark.parametrize("document", [b"", b"PK pas un zip", osv_archive()])
def test_une_archive_osv_illisible_ou_vide_est_refusee(document):
    with pytest.raises(FeedFormatError):
        rpm_fixes(io.BytesIO(document), REDHAT, ["9"])
