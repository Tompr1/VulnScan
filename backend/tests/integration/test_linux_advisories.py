"""
Avis de sécurité Linux : téléchargés par l'audit qui en a besoin, au plus une
fois par jour, gardés quand le site ne répond plus — et l'état « vérifiée ou
non » de chaque application sur la fiche d'un appareil.
"""
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import models
from app.inventory.linux import advisories
from app.inventory.linux.advisories import SqlLinuxAdvisories
from app.inventory.linux.releases import ALMA, DEBIAN, REDHAT, ROCKY, UBUNTU, LinuxRelease
from app.inventory.repository import SqlInventoryReadModel
from tests.unit.inventory.linux_fixtures import debian_tracker, redhat_archive, ubuntu_oval

pytestmark = pytest.mark.integration

J0 = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
NOBLE = LinuxRelease(UBUNTU, "noble", "Ubuntu 24.04")
BOOKWORM = LinuxRelease(DEBIAN, "bookworm", "Debian 12")
TRIXIE = LinuxRelease(DEBIAN, "trixie", "Debian 13")
RHEL9 = LinuxRelease(REDHAT, "9", "Red Hat Enterprise Linux 9")


class Sites:
    """Les sites des distributions ; ``panne`` les coupe."""

    def __init__(self):
        self.demandes, self.panne, self.oval = [], None, ubuntu_oval()

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self._repondre))

    def _repondre(self, requete):
        self.demandes.append(str(requete.url))
        if self.panne == "reseau":
            raise httpx.ConnectError("coupé")
        if self.panne:
            return httpx.Response(self.panne)
        corps = {"security-tracker.debian.org": debian_tracker(), "security-metadata.canonical.com": self.oval}
        return httpx.Response(200, content=corps.get(requete.url.host, redhat_archive()))


@pytest.fixture
def sites():
    return Sites()


@pytest.fixture
def avis(session_factory, sites):
    return lambda quand=J0: SqlLinuxAdvisories(session_factory, sites.client(), clock=lambda: quand)


def test_les_avis_sont_telecharges_puis_relus_de_la_base(avis, sites):
    assert avis().is_loaded(NOBLE) is False

    notes = avis().prepare([NOBLE, BOOKWORM, TRIXIE, RHEL9])

    assert notes == []
    assert len(sites.demandes) == 3  # un seul document pour les deux Debian
    assert avis().is_loaded(NOBLE) and avis().is_loaded(TRIXIE)
    [fix] = avis().fixes(BOOKWORM, ["linux", "inconnu"])["linux"]
    assert (fix.cve_id, fix.version) == ("CVE-2026-20001", "6.1.195-1")
    assert avis().packages_among(RHEL9, ["nodejs", "inconnu"]) == {"nodejs"}


@pytest.mark.parametrize("distribution, archive", [(REDHAT, "Red%20Hat"), (ROCKY, "Rocky%20Linux"), (ALMA, "AlmaLinux")])
def test_chaque_distribution_rpm_a_son_archive(avis, sites, distribution, archive):
    avis().prepare([LinuxRelease(distribution, "9", "x")])

    assert sites.demandes == [f"https://osv-vulnerabilities.storage.googleapis.com/{archive}/all.zip"]


def test_une_seule_fois_par_jour_puis_a_nouveau_le_lendemain(avis, sites):
    avis().prepare([NOBLE])
    avis(J0 + timedelta(hours=19)).prepare([NOBLE])
    avant = len(sites.demandes)
    avis(J0 + timedelta(days=1)).prepare([NOBLE])

    assert (avant, len(sites.demandes)) == (1, 2)


@pytest.mark.parametrize("panne", ["reseau", 503])
def test_une_panne_garde_les_anciens_avis_et_se_dit_apres_trois_jours(avis, sites, panne):
    avis().prepare([NOBLE])
    sites.panne = panne

    apres_un_jour = avis(J0 + timedelta(days=1)).prepare([NOBLE])
    [apres_quatre_jours] = avis(J0 + timedelta(days=4)).prepare([NOBLE])

    assert apres_un_jour == []
    assert "Ubuntu 24.04 date from 2026-12-21" in apres_quatre_jours
    assert "openssl" in avis().fixes(NOBLE, ["openssl"])


def test_sans_aucun_avis_l_audit_dit_que_rien_n_a_ete_verifie(avis, sites):
    sites.panne = 404

    [note] = avis().prepare([NOBLE])

    assert "No security advisories for Ubuntu 24.04" in note and "HTTP 404" in note
    assert avis().is_loaded(NOBLE) is False


def test_un_document_illisible_n_efface_rien(avis, sites):
    avis().prepare([NOBLE])
    sites.oval = b"<html>maintenance</html>"

    avis(J0 + timedelta(days=1)).prepare([NOBLE])

    assert "openssl" in avis().fixes(NOBLE, ["openssl"])


def test_une_version_dont_plus_rien_n_est_publie_est_signalee(avis):
    [note] = avis().prepare([LinuxRelease(DEBIAN, "bullseye", "Debian 11")])

    assert "Debian 11" in note and "end of life" in note


def test_deux_audits_simultanes_ne_telechargent_pas_deux_fois(avis, sites, db):
    db.add(models.LinuxAdvisoryFeed(release=NOBLE.id, attempted_at=J0 - timedelta(minutes=5)))
    db.commit()

    [note] = avis().prepare([NOBLE])

    assert sites.demandes == [] and "another audit is downloading them" in note
    assert avis(J0 + timedelta(hours=2)).prepare([NOBLE]) == []  # l'autre a échoué : on réessaie


def test_un_autre_audit_qui_commence_au_meme_instant_a_la_main(avis, sites, monkeypatch):
    def deja_pris(session):
        raise IntegrityError("INSERT", {}, Exception("duplicate key"))

    monkeypatch.setattr(Session, "commit", deja_pris)

    [note] = avis().prepare([NOBLE])

    assert sites.demandes == [] and "another audit is downloading them" in note


def test_un_document_demesure_est_refuse(avis, monkeypatch):
    monkeypatch.setattr(advisories, "_MAX_DOCUMENT_BYTES", 10)

    [note] = avis().prepare([NOBLE])

    assert "larger than expected" in note


def test_un_nouveau_telechargement_remplace_l_ancien(avis, sites, db):
    avis().prepare([NOBLE])
    db.add(models.LinuxAdvisoryPackage(release=NOBLE.id, package="disparu", fixes_json="[]"))
    db.commit()

    avis(J0 + timedelta(days=1)).prepare([NOBLE])

    assert avis().packages_among(NOBLE, ["disparu", "openssl"]) == {"openssl"}


def test_nvd_complete_les_avis_qui_n_ont_pas_de_score(avis, db):
    db.add(models.CveEntry(cve_id="CVE-2026-1001", summary="Overflow.", severity="high", cvss=8.1))
    db.commit()

    decrites = avis().describe(["CVE-2026-1001", "CVE-2026-9999"])

    assert [(c.cve_id, c.summary, c.cvss) for c in decrites.values()] == [("CVE-2026-1001", "Overflow.", 8.1)]


# ── Fiche de l'appareil ──────────────────────────────────────────────────────

@pytest.fixture
def appareil(db, workspace):
    def creer(plateforme, os_name, os_version, *apps):
        db.add(models.InventoryConnection(id=31, workspace_id=1, provider="osquery", name="osquery", tenant_id="", client_id="", client_secret_enc=""))
        db.flush()
        row = models.InventoryDevice(workspace_id=1, connection_id=31, external_id="d", name="d", platform=plateforme, os_name=os_name, os_version=os_version,
                                     first_seen_at=J0, last_seen_at=J0)
        db.add(row)
        db.flush()
        db.add_all(models.InventoryDeviceApp(device_id=row.id, name=n, version=v, publisher=p, source=s) for n, v, p, s in apps)
        db.commit()
        return row.id
    return creer


def etats(session_factory, device_id):
    return {a["name"]: a["cve_check"] for a in SqlInventoryReadModel(session_factory).device_detail(1, device_id)["apps"]}


def test_la_fiche_windows_dit_quelles_applications_sont_verifiees(session_factory, appareil):
    device_id = appareil("windows", "Windows 11 Pro", "10.0.26100.1", ("7-Zip 24.08", "24.08", None, None), ("Logiciel Maison", "1.0", None, None),
                         ("Google Chrome", None, None, None), ("Python 3.12.4 (64-bit)", None, None, None))

    assert etats(session_factory, device_id) == {"Python 3.12.4 (64-bit)": "nvd", "7-Zip 24.08": "nvd", "Logiciel Maison": "none", "Google Chrome": "none"}


def test_la_fiche_linux_distingue_distribution_editeur_et_non_verifie(session_factory, appareil, avis):
    device_id = appareil(
        "linux", "Ubuntu", "24.04 (Noble)",
        ("libssl3t64", "3.0.13-0ubuntu3", "Quelqu'un <a@b.example>", "openssl"), ("tar", "1.35", "Ubuntu Developers <x@lists.ubuntu.com>", None),
        ("google-chrome-stable", "131.0.6778.204-1", "Chrome Linux Team <chromium-dev@chromium.org>", None), ("docker-ce", "5:27.4", "Docker <support@docker.com>", None),
        ("bash", None, "Ubuntu Developers <x@lists.ubuntu.com>", None))

    avant = etats(session_factory, device_id)
    avis().prepare([NOBLE])

    assert avant == {"libssl3t64": "none", "tar": "none", "google-chrome-stable": "nvd", "docker-ce": "none", "bash": "none"}
    assert etats(session_factory, device_id) == {"libssl3t64": "distribution", "tar": "distribution", "google-chrome-stable": "nvd", "docker-ce": "none", "bash": "none"}
