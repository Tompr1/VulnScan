"""
Installeurs osquery d'un client : version choisie, téléchargement par
l'administrateur, liens temporaires pour l'informaticien du client (sans
compte), et trace de chaque téléchargement au journal d'activité.
"""
import io
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.activity.middleware import install_activity_log
from app.api import routes_osquery
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.core.config import settings
from app.db import models
from app.osquery.limits import SlidingWindow
from app.osquery.packages import PackageUnavailable, asset
from tests.fakes import FakeClock

pytestmark = pytest.mark.integration

PAQUET = b"paquet officiel intact" * 100
CA = "-----BEGIN CERTIFICATE-----\nMIIBozCCAUmgAwIBAgIQ\n-----END CERTIFICATE-----\n"


class FauxDepot:
    """Le dépôt des paquets officiels, sans réseau : un fichier par paquet demandé."""

    def __init__(self, dossier):
        self.dossier = dossier
        self.demandes = []
        self.panne = None

    def path(self, version, plateforme):
        self.demandes.append((version, plateforme))
        if self.panne:
            raise self.panne
        chemin = self.dossier / asset(version, plateforme).name
        chemin.write_bytes(PAQUET)
        return chemin


@pytest.fixture
def depot(tmp_path, monkeypatch):
    faux = FauxDepot(tmp_path)
    (tmp_path / "ca.pem").write_text(CA)
    monkeypatch.setattr(routes_osquery, "package_store", lambda: faux)
    monkeypatch.setattr(routes_osquery, "shared_failures", SlidingWindow(3, 600, FakeClock().monotonic))
    monkeypatch.setattr(settings, "OSQUERY_PACKAGE_DIR", str(tmp_path / "paquets"))
    monkeypatch.setattr(settings, "OSQUERY_SERVER_CA_FILE", str(tmp_path / "ca.pem"))
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://192.168.2.11")
    return faux


@pytest.fixture
def plateforme(session_factory, session_de, workspace, db, depot):
    """L'API journalisée ; ``api(role, ws)`` ouvre une session, ``public`` n'en a pas."""
    db.query(models.Workspace).filter_by(id=1).update({"name": "Cabinet Dupont"})
    db.commit()

    def application(claims):
        app = FastAPI()
        install_validation_error_handler(app)
        install_activity_log(app, session_factory)
        app.include_router(routes_osquery.router)

        def test_db():
            with session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = test_db
        if claims is not None:
            app.dependency_overrides[require_auth] = lambda: claims
        return TestClient(app, raise_server_exceptions=False)

    class Plateforme:
        public = application(None)

        @staticmethod
        def api(role="admin", ws=1):
            return application(session_de(ws, role))

    return Plateforme


@pytest.fixture
def admin(plateforme):
    client = plateforme.api()
    assert client.put("/osquery/settings", json={"enabled": True}).status_code == 200
    return client


def membres(reponse):
    if reponse.headers["content-type"] == "application/zip":
        with zipfile.ZipFile(io.BytesIO(reponse.content)) as zip_:
            return {n.split("/", 1)[1]: zip_.read(n) for n in zip_.namelist()}
    with tarfile.open(fileobj=io.BytesIO(reponse.content), mode="r:gz") as tar:
        return {m.name.split("/", 1)[1]: tar.extractfile(m).read() for m in tar.getmembers()}


def secret(admin):
    return admin.get("/osquery/settings/enroll-secret").json()["enroll_secret"]


def journal(db, evenement):
    db.expire_all()
    return db.query(models.AuditLog).filter_by(event=evenement).order_by(models.AuditLog.id).all()


# ── Réglages ─────────────────────────────────────────────────────────────────

def test_les_reglages_proposent_les_versions_et_une_archive_par_plateforme(admin):
    reglages = admin.get("/osquery/settings").json()

    assert reglages["osquery_version"] == "5.24.1" and reglages["versions"][0] == "5.24.1"
    assert [p["id"] for p in reglages["platforms"]] == [
        "windows-x64", "windows-arm64", "macos", "linux-deb-x64", "linux-deb-arm64", "linux-rpm-x64", "linux-rpm-arm64"]
    assert reglages["server_ca"] is True


def test_l_administrateur_choisit_la_version_d_osquery_du_client(admin):
    reponse = admin.put("/osquery/settings", json={"osquery_version": "5.23.1"})
    archive = admin.get("/osquery/installers/macos")

    assert reponse.status_code == 200 and reponse.json()["osquery_version"] == "5.23.1"
    assert "osquery-5.23.1.pkg" in membres(archive)
    assert archive.headers["content-disposition"].endswith('"v0cday-osquery-cabinet-dupont-macos-5.23.1.tar.gz"')


def test_une_version_non_proposee_est_refusee(admin):
    reponse = admin.put("/osquery/settings", json={"osquery_version": "4.0.0"})

    assert reponse.status_code == 422
    assert admin.get("/osquery/settings").json()["osquery_version"] == "5.24.1"


# ── Téléchargement par l'administrateur ──────────────────────────────────────

def test_l_installeur_contient_le_paquet_intact_l_adresse_et_le_secret_du_client(admin):
    reponse = admin.get("/osquery/installers/linux-deb-x64")
    fichiers = membres(reponse)
    adresse = admin.get("/osquery/settings").json()["address"]

    assert reponse.status_code == 200 and reponse.headers["content-type"] == "application/gzip"
    assert fichiers["osquery_5.24.1-1.linux_amd64.deb"] == PAQUET
    assert fichiers["enroll_secret"].decode() == secret(admin)
    assert f"--enroll_tls_endpoint={adresse['path_prefix']}/enroll" in fichiers["osquery.flags"].decode()
    assert "--tls_hostname=192.168.2.11" in fichiers["osquery.flags"].decode()
    assert fichiers["v0cday-ca.pem"].decode() == CA


def test_l_installeur_windows_est_un_zip(admin):
    reponse = admin.get("/osquery/installers/windows-x64")

    assert reponse.headers["content-type"] == "application/zip"
    assert {"osquery-5.24.1.msi", "install.ps1"} <= set(membres(reponse))


def test_apres_renouvellement_l_installeur_porte_le_nouveau_secret(admin):
    admin.post("/osquery/settings/rotate-secret", json={"grace_hours": 0})

    assert membres(admin.get("/osquery/installers/macos"))["enroll_secret"].decode() == secret(admin)


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_seul_un_administrateur_telecharge_l_installeur(plateforme, admin, role):
    assert plateforme.api(role).get("/osquery/installers/macos").status_code == 403


def test_une_plateforme_inconnue_n_a_pas_d_installeur(admin):
    assert admin.get("/osquery/installers/solaris").status_code == 404


def test_sans_osquery_ou_inscriptions_coupees_pas_d_installeur(plateforme, admin):
    coupe = admin.put("/osquery/settings", json={"enabled": False})

    assert coupe.status_code == 200
    assert admin.get("/osquery/installers/macos").status_code == 409
    assert plateforme.api("admin", ws=2).get("/osquery/installers/macos").status_code == 409


def test_un_paquet_officiel_indisponible_est_signale(admin, depot):
    depot.panne = PackageUnavailable("osquery-5.24.1.pkg does not match the official SHA-256: refused")

    reponse = admin.get("/osquery/installers/macos")

    assert reponse.status_code == 502 and "SHA-256" in reponse.json()["detail"]


def test_le_fichier_temporaire_est_supprime_apres_l_envoi(admin, tmp_path):
    admin.get("/osquery/installers/macos")

    assert list((tmp_path / "paquets" / "tmp").iterdir()) == []


def test_le_telechargement_par_l_administrateur_est_journalise(admin, db):
    admin.get("/osquery/installers/linux-rpm-x64")

    (ligne,) = journal(db, "osquery.installer_downloaded")
    assert (ligne.resource_id, ligne.outcome) == ("linux-rpm-x64", "success")
    assert ligne.resource == "v0cday-osquery-cabinet-dupont-linux-rpm-x64-5.24.1.tar.gz"


# ── Liens temporaires ────────────────────────────────────────────────────────

def creer_lien(admin, **corps):
    reponse = admin.post("/osquery/links", json={"label": "Prestataire Info", "hours": 72, **corps})
    assert reponse.status_code == 200, reponse.text
    return reponse.json()


def test_le_lien_porte_son_jeton_dans_le_fragment_jamais_dans_le_chemin(admin):
    lien = creer_lien(admin)

    assert lien["url"] == f"https://192.168.2.11/#/osquery-download/{lien['token']}"
    assert lien["state"] == "active" and lien["download_count"] == 0


def test_la_liste_des_liens_ne_redonne_jamais_le_jeton(admin):
    creer_lien(admin)

    (lien,) = admin.get("/osquery/links").json()
    assert "token" not in lien and "url" not in lien and lien["label"] == "Prestataire Info"


@pytest.mark.parametrize("heures", [0, 169])
def test_un_lien_dure_d_une_heure_a_sept_jours(admin, heures):
    assert admin.post("/osquery/links", json={"hours": heures}).status_code == 422


def test_meme_appele_directement_un_lien_ne_depasse_pas_sept_jours(admin, db):
    administration = routes_osquery._administration(db)

    with pytest.raises(ValueError):
        administration.create_link(1, "trop long", timedelta(days=7, seconds=1), None)
    assert administration.create_link(1, "sept jours", timedelta(days=7), None)[0].label == "sept jours"


def test_pas_de_lien_quand_les_inscriptions_sont_coupees(admin):
    admin.put("/osquery/settings", json={"enabled": False})

    assert admin.post("/osquery/links", json={"label": "x"}).status_code == 409
    assert admin.get("/osquery/links").json() == []


def test_l_informaticien_telecharge_sans_compte_avec_le_lien(plateforme, admin):
    lien = creer_lien(admin)

    page = plateforme.public.post("/osquery/shared/info", json={"token": lien["token"]})
    archive = plateforme.public.post("/osquery/shared/installer", json={"token": lien["token"], "platform": "macos"})

    assert page.status_code == 200
    assert (page.json()["client"], page.json()["osquery_version"], len(page.json()["platforms"])) == ("Cabinet Dupont", "5.24.1", 7)
    assert archive.status_code == 200 and membres(archive)["enroll_secret"].decode() == secret(admin)
    assert admin.get("/osquery/links").json()[0]["download_count"] == 1


def test_le_telechargement_par_lien_est_journalise_sans_le_jeton(plateforme, admin, db):
    lien = creer_lien(admin)

    plateforme.public.post("/osquery/shared/installer", json={"token": lien["token"], "platform": "linux-deb-arm64"})

    (ligne,) = journal(db, "osquery.installer_downloaded_by_link")
    assert (ligne.workspace_id, ligne.actor_email, ligne.outcome) == (1, "download link Prestataire Info", "success")
    assert ligne.resource_id == "linux-deb-arm64"
    assert lien["token"] not in f"{ligne.action} {ligne.resource} {ligne.details_json}"
    (creation,) = journal(db, "osquery.link_created")
    assert lien["token"] not in f"{creation.action} {creation.resource} {creation.details_json}"


@pytest.mark.parametrize("etat", ["revoque", "expire", "inscriptions_coupees"])
def test_un_lien_revoque_expire_ou_d_un_client_coupe_ne_donne_plus_rien(plateforme, admin, db, etat):
    lien = creer_lien(admin)
    if etat == "revoque":
        assert admin.delete(f"/osquery/links/{lien['id']}").json()["state"] == "revoked"
    elif etat == "expire":
        db.query(models.OsqueryDownloadLink).update({"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)})
        db.commit()
    else:
        admin.put("/osquery/settings", json={"enabled": False})

    for route in ("info", "installer"):
        reponse = plateforme.public.post(f"/osquery/shared/{route}", json={"token": lien["token"], "platform": "macos"})
        assert reponse.status_code == 404


def test_un_jeton_inconnu_ne_donne_rien_et_les_essais_sont_limites(plateforme, admin):
    creer_lien(admin)

    statuts = [plateforme.public.post("/osquery/shared/info", json={"token": f"faux-{i}"}).status_code for i in range(4)]

    assert statuts == [404, 404, 404, 429]


def test_un_administrateur_ne_revoque_pas_le_lien_d_un_autre_client(plateforme, admin):
    lien = creer_lien(admin)
    voisin = plateforme.api("admin", ws=2)
    voisin.put("/osquery/settings", json={"enabled": True})

    assert voisin.delete(f"/osquery/links/{lien['id']}").status_code == 404
    assert voisin.get("/osquery/links").json() == []
    assert admin.get("/osquery/links").json()[0]["state"] == "active"


def test_le_lien_d_un_client_donne_le_secret_de_ce_client_seulement(plateforme, admin):
    voisin = plateforme.api("admin", ws=2)
    voisin.put("/osquery/settings", json={"enabled": True})
    lien_voisin = creer_lien(voisin)

    archive = plateforme.public.post("/osquery/shared/installer", json={"token": lien_voisin["token"], "platform": "macos"})

    assert membres(archive)["enroll_secret"].decode() == secret(voisin) != secret(admin)


# ── Installateurs en un seul fichier, et désinstallateurs ────────────────────

@pytest.fixture
def pkg(depot, monkeypatch):
    """Le dépôt rend un vrai paquet plat de macOS."""
    from app.osquery.setup import xar

    def chemin(version, plateforme):
        fichier = depot.dossier / asset(version, plateforme).name
        xar.write(fichier, {"Bom": b"b", "Payload": b"p", "PackageInfo": b"<pkg-info/>"})
        return fichier

    monkeypatch.setattr(depot, "path", chemin)


def test_l_installateur_unique_se_telecharge_et_se_note_au_journal(admin, pkg, db, tmp_path):
    reponse = admin.get("/osquery/installers/macos?form=setup")

    assert reponse.status_code == 200 and reponse.content.startswith(b"xar!")
    assert 'filename="v0cday-osquery-cabinet-dupont-macos-5.24.1.pkg"' in reponse.headers["content-disposition"]
    assert [e.resource for e in journal(db, "osquery.installer_downloaded")] == ["v0cday-osquery-cabinet-dupont-macos-5.24.1.pkg"]
    assert list((tmp_path / "paquets/tmp").iterdir()) == []  # rien ne reste, pas même le secret


def test_sans_outil_la_plateforme_le_dit_et_l_archive_reste(admin, monkeypatch):
    from app.osquery import setup
    monkeypatch.setattr(setup.shutil, "which", lambda _: None)

    reglages = admin.get("/osquery/settings").json()
    refus = admin.get("/osquery/installers/windows-x64?form=setup")

    assert {p["id"]: p["setup"] for p in reglages["platforms"]}["windows-x64"] is None
    assert refus.status_code == 503 and "use the archive" in refus.json()["detail"]
    assert admin.get("/osquery/installers/windows-x64").status_code == 200


@pytest.mark.parametrize("ident, form, debut", [("macos", "setup", b"xar!"), ("linux-deb", "setup", b"!<arch>\n"),
                                                ("linux-rpm", "script", b"#!/bin/sh"), ("windows", "script", b"# Removes osquery")])
def test_le_desinstallateur_se_telecharge_meme_osquery_eteint(admin, db, ident, form, debut):
    valeur = secret(admin)
    admin.put("/osquery/settings", json={"enabled": False})

    reponse = admin.get(f"/osquery/uninstallers/{ident}?form={form}")

    assert reponse.status_code == 200 and reponse.content.startswith(debut) and valeur.encode() not in reponse.content
    assert len(journal(db, "osquery.uninstaller_downloaded")) == 1


def test_le_desinstallateur_est_a_l_administrateur_d_un_client_equipe(plateforme, admin):
    assert plateforme.api("viewer").get("/osquery/uninstallers/macos").status_code == 403
    assert plateforme.api("admin", 2).get("/osquery/uninstallers/macos").status_code == 409
    assert admin.get("/osquery/uninstallers/amiga").status_code == 404
    assert admin.get("/osquery/uninstallers/macos?form=exe").status_code == 422


def test_le_lien_donne_aussi_l_installateur_unique_et_le_desinstallateur(plateforme, admin, pkg, db):
    jeton = admin.post("/osquery/links", json={"label": "Prestataire", "hours": 24}).json()["url"].rsplit("/", 1)[1]

    infos = plateforme.public.post("/osquery/shared/info", json={"token": jeton}).json()
    pose = plateforme.public.post("/osquery/shared/installer", json={"token": jeton, "platform": "macos", "form": "setup"})
    retrait = plateforme.public.post("/osquery/shared/uninstaller", json={"token": jeton, "platform": "macos"})
    faux = plateforme.public.post("/osquery/shared/uninstaller", json={"token": "x" * 43, "platform": "macos"})

    assert [u["id"] for u in infos["uninstallers"]] == ["windows", "macos", "linux-deb", "linux-rpm"]
    assert pose.content.startswith(b"xar!") and retrait.content.startswith(b"xar!") and faux.status_code == 404
    assert len(journal(db, "osquery.uninstaller_downloaded_by_link")) == 2  # le refus aussi se voit
