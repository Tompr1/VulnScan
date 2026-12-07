"""GLPI branché comme CMDB d'un client : test de connexion et colonnes
devinées, réglages enregistrés sans jamais rendre les jetons, synchro en
tâche de fond qui remplace les éléments, reconnaît les cibles et change les
priorités, et synchro planifiée."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_business_context
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.business_context import cmdb_connector
from app.core.auth import require_auth
from app.core.crypto import decrypt_str
from app.db import models
from tests.fakes import FakeGlpi, SpyJobQueue, glpi_options

pytestmark = pytest.mark.integration

SERVEURS, JOB_DC, HAUTE_DC = 60, 80, 90
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
ORDINATEUR = glpi_options(
    ("Characteristics", {1: "Name", 2: "ID", 5: "Serial number", 24: "Technician in charge of the hardware",
                         76670: "Criticality"}),
    ("Networking", {126: "IP"}),
)
ELEMENTS = [
    {1: "SRV-DC01", 2: 12, 5: "SN1", 24: "jdupont", 76670: "Very high", 126: "10.0.0.10$#$3"},
    {1: "SRV-BACKUP", 2: 13, 76670: "High", 126: "10.0.0.99$#$4"},
    {1: "", 2: 14},
]
REGLAGES = {"url": "https://glpi.msp.example", "user_token": FakeGlpi.USER_TOKEN, "app_token": FakeGlpi.APP_TOKEN,
            "entity_id": 4, "itemtypes": ["Computer"]}
COLONNES = {"name": "Name", "address": "Networking - IP", "serial": "Serial number", "criticality": "Criticality",
            "environment": None, "exposure": None, "business_service": None,
            "owner": "Technician in charge of the hardware"}


@pytest.fixture
def glpi():
    return FakeGlpi(options={"Computer": ORDINATEUR}, items={"Computer": list(ELEMENTS)}, app_token_required=True)


@pytest.fixture
def parc(db, workspace):
    db.add(models.Asset(id=SERVEURS, workspace_id=1, name="Serveurs"))
    db.flush()
    db.add(models.ScanJob(id=JOB_DC, workspace_id=1, target="10.0.0.10", asset_id=SERVEURS, profile_id=5,
                          status="done", created_at=T0))
    db.flush()
    db.add(models.Finding(id=HAUTE_DC, workspace_id=1, job_id=JOB_DC, target="10.0.0.10", plugin_id="p",
                          title="haute", severity="high", fingerprint="fp", priority="P2", sla_days=7))
    db.commit()


@pytest.fixture
def file_attente():
    return SpyJobQueue()


@pytest.fixture
def ouvrir(session_factory, parc, session_de, glpi, file_attente):
    def api(role="admin"):
        app = FastAPI()
        install_validation_error_handler(app)
        app.include_router(routes_business_context.router)

        def test_db():
            with session_factory() as session:
                yield session

        app.dependency_overrides.update({
            get_db: test_db, require_auth: lambda: session_de(1, role),
            routes_business_context.glpi_client_factory: glpi.factory,
            routes_business_context.cmdb_sync_queue: lambda: file_attente,
        })
        return TestClient(app, raise_server_exceptions=False)
    return api


@pytest.fixture
def api(ouvrir):
    return ouvrir()


def synchroniser(session_factory, glpi, ws=1):
    return cmdb_connector.sync(session_factory, ws, glpi.factory(), now=lambda: T0 + timedelta(hours=1))


def enregistrer(api, **changements):
    return api.put("/business-context/cmdb/glpi", json={**REGLAGES, "mapping": COLONNES, **changements})


# ── Test de connexion ─────────────────────────────────────────────────────────

def test_le_test_de_connexion_devine_les_colonnes_et_montre_les_premiers_elements(api, glpi, db):
    reponse = api.post("/business-context/cmdb/glpi/test", json=REGLAGES)

    assert reponse.status_code == 200, reponse.text
    corps = reponse.json()
    assert corps["mapping"] == COLONNES
    assert corps["columns"] == ["Name", "ID", "Serial number", "Technician in charge of the hardware", "Criticality",
                                "Networking - IP"]
    assert (corps["totals"], corps["scale"], corps["can_import"]) == ({"Computer": 3}, "ascending", True)
    assert [(p["name"], p["criticality"], p["addresses"]) for p in corps["preview"]] == [
        ("SRV-DC01", 5, ["10.0.0.10"]), ("SRV-BACKUP", 4, ["10.0.0.99"]),
    ]
    assert glpi.entity == {"entities_id": 4, "is_recursive": True}
    assert db.query(models.CmdbConnection).count() == 0


def test_le_test_relit_avec_les_colonnes_choisies(api):
    corps = api.post("/business-context/cmdb/glpi/test",
                     json={**REGLAGES, "mapping": {"name": "Name"}, "scale": "descending"}).json()

    assert corps["mapping"]["criticality"] is None
    assert corps["preview"][0]["criticality"] is None


def test_un_refus_de_glpi_au_test_est_rendu_lisible(api):
    reponse = api.post("/business-context/cmdb/glpi/test", json={**REGLAGES, "user_token": "faux"})

    assert reponse.status_code == 422
    assert "refused the user token" in reponse.text


# ── Réglages ──────────────────────────────────────────────────────────────────

def test_les_reglages_sont_enregistres_et_les_jetons_chiffres_jamais_rendus(api, db):
    reponse = enregistrer(api, sync_frequency="weekly")

    assert reponse.status_code == 200, reponse.text
    assert FakeGlpi.USER_TOKEN not in reponse.text and FakeGlpi.APP_TOKEN not in reponse.text
    vu = api.get("/business-context/cmdb/glpi").json()
    assert {k: vu[k] for k in ("url", "entity_id", "itemtypes", "sync_frequency", "has_app_token", "mapping")} == {
        "url": "https://glpi.msp.example/apirest.php", "entity_id": 4, "itemtypes": ["Computer"],
        "sync_frequency": "weekly", "has_app_token": True, "mapping": COLONNES,
    }
    ligne = db.query(models.CmdbConnection).one()
    assert FakeGlpi.USER_TOKEN not in ligne.user_token_enc
    assert decrypt_str(ligne.user_token_enc) == FakeGlpi.USER_TOKEN


def test_les_espaces_autour_des_jetons_copies_sont_retires(api, session_factory, glpi):
    enregistrer(api, user_token=f"  {FakeGlpi.USER_TOKEN} ", app_token=f" {FakeGlpi.APP_TOKEN}\n")

    assert synchroniser(session_factory, glpi) == "ok"


def test_sans_connexion_rien_n_est_montre(api):
    assert api.get("/business-context/cmdb/glpi").json() is None


def test_les_jetons_omis_restent_ceux_enregistres(api, db):
    enregistrer(api)

    reponse = enregistrer(api, user_token=None, app_token=None, entity_id=None)

    assert reponse.status_code == 200
    ligne = db.query(models.CmdbConnection).one()
    db.refresh(ligne)
    assert (decrypt_str(ligne.user_token_enc), decrypt_str(ligne.app_token_enc), ligne.entity_id) == (
        FakeGlpi.USER_TOKEN, FakeGlpi.APP_TOKEN, None,
    )
    assert api.post("/business-context/cmdb/glpi/test", json={**REGLAGES, "user_token": None, "app_token": None}).status_code == 200


def test_un_app_token_vide_est_retire(api, db):
    enregistrer(api)

    enregistrer(api, user_token=None, app_token="")

    assert api.get("/business-context/cmdb/glpi").json()["has_app_token"] is False


def test_les_jetons_enregistres_ne_partent_jamais_vers_une_autre_adresse(api, glpi):
    enregistrer(api)
    avant = len(glpi.requests)

    reponse = api.post("/business-context/cmdb/glpi/test",
                       json={**REGLAGES, "url": "https://ailleurs.example", "user_token": None, "app_token": None})

    assert reponse.status_code == 422
    assert "API token" in reponse.text
    assert len(glpi.requests) == avant
    assert enregistrer(api, url="https://ailleurs.example", user_token=None).status_code == 422


@pytest.mark.parametrize(
    ("changements", "message"),
    [
        ({"url": "ftp://x"}, "address of GLPI"),
        ({"user_token": None}, "API token"),
        ({"itemtypes": ["Ticket"]}, "unknown GLPI item types"),
        ({"itemtypes": []}, "itemtypes"),
        ({"sync_frequency": "hourly"}, "manual, daily or weekly"),
        ({"mapping": None}, "test the connection first"),
        ({"mapping": {"criticality": "Criticality"}}, "name, the IP address or the serial"),
        ({"scale": "sideways"}, "scale"),
    ],
)
def test_des_reglages_invalides_sont_refuses(api, db, changements, message):
    reponse = enregistrer(api, **changements)

    assert reponse.status_code == 422
    assert message in reponse.text
    assert db.query(models.CmdbConnection).count() == 0


def test_oublier_la_connexion_garde_les_elements_importes(api, session_factory, glpi, db):
    enregistrer(api)
    synchroniser(session_factory, glpi)

    assert api.delete("/business-context/cmdb/glpi").json() == {"deleted": True}

    assert db.query(models.CmdbConnection).count() == 0
    assert db.query(models.CmdbItem).count() == 2
    assert api.delete("/business-context/cmdb/glpi").json() == {"deleted": False}


# ── Synchro ───────────────────────────────────────────────────────────────────

def test_synchroniser_maintenant_passe_par_la_file_de_taches(api, file_attente):
    enregistrer(api)

    reponse = api.post("/business-context/cmdb/glpi/sync")

    assert reponse.status_code == 200
    assert reponse.json()["last_sync_status"] == "queued"
    assert reponse.json()["last_sync_requested_at"] is not None
    assert file_attente.cmdb_syncs == [1]


def test_synchroniser_sans_connexion_ou_sans_file_est_explique(api, file_attente):
    assert api.post("/business-context/cmdb/glpi/sync").status_code == 404
    enregistrer(api)
    file_attente.available = False

    reponse = api.post("/business-context/cmdb/glpi/sync")

    assert reponse.status_code == 503
    assert api.get("/business-context/cmdb/glpi").json()["last_sync_status"] is None


def test_la_synchro_remplace_les_elements_et_change_les_priorites(api, session_factory, glpi, db):
    enregistrer(api)

    statut = synchroniser(session_factory, glpi)

    assert statut == "ok"
    vu = api.get("/business-context/cmdb/glpi").json()
    assert (vu["last_sync_status"], vu["last_sync_message"]) == (
        "ok", "2 items read, 1 recognized. 1 without a name, IP address or serial number skipped.",
    )
    rapprochement = api.get("/business-context/cmdb").json()
    assert (rapprochement["import"]["source"], rapprochement["import"]["file_name"]) == ("glpi", "GLPI (glpi.msp.example)")
    assert rapprochement["counts"] == {"items": 2, "matched": 1, "never_scanned": 1, "not_in_cmdb": 0}
    dc = next(e for e in rapprochement["items"] if e["name"] == "SRV-DC01")
    assert (dc["criticality"], dc["owner"], dc["serial"]) == (5, "jdupont", "SN1")
    with session_factory() as session:
        assert session.get(models.Finding, HAUTE_DC).priority == "P1"
    assert api.get("/business-context/profile").json()["has_cmdb"] is True
    assert glpi.killed


def test_une_synchro_en_echec_garde_les_elements_precedents_et_dit_pourquoi(api, session_factory, glpi, db):
    enregistrer(api)
    synchroniser(session_factory, glpi)
    ligne = db.query(models.CmdbConnection).one()
    ligne.user_token_enc = routes_business_context.encrypt_str("revoque")
    db.commit()

    statut = synchroniser(session_factory, glpi)

    assert statut == "error"
    vu = api.get("/business-context/cmdb/glpi").json()
    assert vu["last_sync_message"].startswith("GLPI refused the user token")
    assert db.query(models.CmdbItem).count() == 2


def test_une_synchro_sans_element_lisible_est_une_erreur(api, session_factory, glpi):
    enregistrer(api)
    glpi.items["Computer"] = [{1: "", 2: 1}]

    assert synchroniser(session_factory, glpi) == "error"
    assert "no item" in api.get("/business-context/cmdb/glpi").json()["last_sync_message"]


def test_une_panne_imprevue_est_enregistree_sans_details(api, session_factory):
    enregistrer(api)

    def casse(settings):
        raise KeyError("secret interne")

    assert cmdb_connector.sync(session_factory, 1, casse) == "error"
    assert api.get("/business-context/cmdb/glpi").json()["last_sync_message"] == "The sync failed: KeyError."


def test_la_synchro_d_un_client_sans_connexion_ne_fait_rien(session_factory, parc, glpi):
    assert synchroniser(session_factory, glpi) == "error"
    assert glpi.requests == []


# ── Synchro planifiée ─────────────────────────────────────────────────────────

def test_seules_les_connexions_dues_sont_mises_en_file(session_factory, db, workspace):
    db.add_all([
        models.CmdbConnection(workspace_id=1, url="u", user_token_enc="x", sync_frequency="daily",
                              last_sync_at=T0 - timedelta(days=2)),
        models.CmdbConnection(workspace_id=2, url="u", user_token_enc="x", sync_frequency="daily",
                              last_sync_requested_at=T0 - timedelta(hours=3)),
    ])
    db.commit()
    mises = []

    assert cmdb_connector.queue_due_syncs(session_factory, mises.append, T0) == 1

    assert mises == [1]
    with session_factory() as session:
        assert session.query(models.CmdbConnection).filter_by(workspace_id=1).one().last_sync_status == "queued"
    assert cmdb_connector.queue_due_syncs(session_factory, mises.append, T0) == 0


def test_une_connexion_manuelle_ou_desactivee_n_est_jamais_planifiee(session_factory, db, workspace):
    db.add_all([
        models.CmdbConnection(workspace_id=1, url="u", user_token_enc="x", sync_frequency="manual"),
        models.CmdbConnection(workspace_id=2, url="u", user_token_enc="x", sync_frequency="daily", enabled=False),
    ])
    db.commit()

    assert cmdb_connector.queue_due_syncs(session_factory, lambda ws: None, T0) == 0


def test_une_file_en_panne_n_empeche_pas_les_autres_clients(session_factory, db, workspace):
    db.add_all([models.CmdbConnection(workspace_id=ws, url="u", user_token_enc="x") for ws in (1, 2)])
    db.commit()
    mises = []

    def enfiler(ws):
        if ws == 1:
            raise RuntimeError("redis")
        mises.append(ws)

    assert cmdb_connector.queue_due_syncs(session_factory, enfiler, T0) == 1
    assert mises == [2]


# ── Droits ────────────────────────────────────────────────────────────────────

def test_seul_un_administrateur_regle_glpi_un_analyste_peut_synchroniser(ouvrir, file_attente):
    admin, analyste, lecteur = ouvrir("admin"), ouvrir("analyst"), ouvrir("viewer")
    enregistrer(admin)

    assert enregistrer(analyste).status_code == 403
    assert analyste.post("/business-context/cmdb/glpi/test", json=REGLAGES).status_code == 403
    assert analyste.delete("/business-context/cmdb/glpi").status_code == 403
    assert analyste.post("/business-context/cmdb/glpi/sync").status_code == 200
    assert lecteur.post("/business-context/cmdb/glpi/sync").status_code == 403
    assert lecteur.get("/business-context/cmdb/glpi").status_code == 200
    assert json.dumps(lecteur.get("/business-context/cmdb/glpi").json()).count("token") == 1  # has_app_token
