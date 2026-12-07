"""Contexte métier saisi à la main sur un dossier, une cible, un appareil ou
un compte : la priorité P1-P4 et le délai des constats ouverts du client
sont recalculés aussitôt, le risque technique ne bouge pas."""

import json
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_assets, routes_business_context, routes_settings
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.db import models
from app.scan_jobs.repository import SqlScanJobRepository
from app.scanner.profile import ScanProfile
from app.worker_tasks import _build_finding_processor
from tests.fakes import finding

pytestmark = pytest.mark.integration

DATACENTER, SERVEURS, AUTRE_DOSSIER = 60, 61, 62
CIBLE_ERP = 70
JOB = 80
HAUTE, INFO, FERMEE, DE_L_APPAREIL, CLOTUREE, FERMEE_SANS_DATE = 90, 91, 92, 93, 95, 96
APPAREIL, COMPTE = 40, 50
MAINTENANT = datetime(2026, 12, 1, tzinfo=timezone.utc)


@pytest.fixture
def parc(db, workspace):
    db.add_all([
        models.Asset(id=DATACENTER, workspace_id=1, name="Datacenter"),
        models.Asset(id=SERVEURS, workspace_id=1, name="Serveurs", parent_id=DATACENTER),
        models.Asset(id=AUTRE_DOSSIER, workspace_id=1, name="Autre"),
        models.InventoryConnection(id=30, workspace_id=1, name="intune", tenant_id="t", client_id="c",
                                   client_secret_enc="x"),
    ])
    db.flush()
    db.add_all([
        models.AssetTarget(id=CIBLE_ERP, workspace_id=1, asset_id=SERVEURS, target="10.0.0.5", name="ERP"),
        models.ScanJob(id=JOB, workspace_id=1, target="10.0.0.5", profile_id=5, asset_id=SERVEURS, status="done",
                       created_at=MAINTENANT),
        models.InventoryDevice(id=APPAREIL, workspace_id=1, connection_id=30, external_id="d", name="PC-COMPTA",
                               platform="windows"),
        models.DirectoryAccount(id=COMPTE, workspace_id=1, connection_id=30, external_id="u",
                                user_principal_name="dg@corp.example"),
    ])
    db.flush()
    db.add_all([
        _constat(HAUTE, "high", "P2", 7),
        _constat(INFO, "info", None, 365),
        _constat(FERMEE, "high", "P2", 7, status="closed", closed_at=MAINTENANT),
        _constat(DE_L_APPAREIL, "medium", "P3", 30, device_id=APPAREIL),
        _constat(CLOTUREE, "high", "P2", 7, closed_at=MAINTENANT),
        _constat(FERMEE_SANS_DATE, "high", "P2", 7, status="closed"),
    ])
    db.commit()


def _constat(ident, severite, priorite, delai, **extra):
    return models.Finding(id=ident, workspace_id=1, job_id=JOB, target="10.0.0.5", plugin_id="p",
                          title=f"constat {ident}", severity=severite, fingerprint=f"fp-{ident}", risk_score=7.5,
                          priority=priorite, sla_days=delai, created_at=MAINTENANT, **extra)


def _api(session_factory, claims):
    app = FastAPI()
    install_validation_error_handler(app)
    app.include_router(routes_business_context.router)
    app.include_router(routes_assets.router)
    app.include_router(routes_settings.router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims})
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def client(session_factory, parc, session_de):
    return _api(session_factory, session_de(1, "analyst"))


def priorites(session_factory) -> dict[int, tuple]:
    with session_factory() as session:
        return {f.id: (f.priority, f.sla_days, f.risk_score) for f in session.query(models.Finding)}


def test_une_cible_critique_passe_ses_constats_ouverts_en_p1(client, session_factory):
    reponse = client.put(f"/business-context/target/{CIBLE_ERP}", json={"criticality": 5, "business_service": "ERP"})

    assert reponse.status_code == 200, reponse.text
    corps = reponse.json()
    assert corps["findings_updated"] == 1
    assert corps["entries"]["manual"]["criticality"] == 5
    assert corps["entries"]["manual"]["status"] == "validated"
    assert corps["effective"]["origins"]["criticality"] == {"kind": "target", "id": CIBLE_ERP, "source": "manual", "name": "ERP (10.0.0.5)"}
    assert priorites(session_factory) == {
        HAUTE: ("P1", 2, 7.5),           # le risque technique ne bouge pas
        INFO: (None, 365, 7.5),
        FERMEE: ("P2", 7, 7.5),          # un constat fermé garde son histoire
        DE_L_APPAREIL: ("P3", 30, 7.5),  # l'appareil n'hérite pas de la cible
        CLOTUREE: ("P2", 7, 7.5),
        FERMEE_SANS_DATE: ("P2", 7, 7.5),
    }


def test_un_dossier_transmet_son_contexte_a_ses_sous_dossiers_et_cibles(client, session_factory):
    client.put(f"/business-context/asset/{DATACENTER}", json={"exposure": "internet", "owner": "DSI"})

    cible = client.get(f"/business-context/target/{CIBLE_ERP}").json()

    assert cible["entries"] == {}
    assert cible["effective"]["exposure"] == "internet"
    assert cible["effective"]["origins"]["owner"] == {"kind": "asset", "id": DATACENTER, "source": "manual", "name": "Datacenter"}
    assert (cible["effective"]["criticality"], cible["effective"]["criticality_known"]) == (3, False)
    assert priorites(session_factory)[HAUTE][:2] == ("P1", 2)


def test_oublier_la_saisie_rend_la_priorite_de_la_severite(client, session_factory):
    client.put(f"/business-context/target/{CIBLE_ERP}", json={"criticality": 5})

    reponse = client.delete(f"/business-context/target/{CIBLE_ERP}")

    assert reponse.status_code == 200, reponse.text
    assert reponse.json()["entries"] == {}
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 7)


def test_une_saisie_vide_oublie_aussi_la_saisie(client, session_factory, db):
    client.put(f"/business-context/target/{CIBLE_ERP}", json={"criticality": 1})

    client.put(f"/business-context/target/{CIBLE_ERP}", json={"owner": "  "})

    assert db.query(models.BusinessContext).count() == 0
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 7)


def test_une_nouvelle_saisie_remplace_la_precedente(client, db):
    client.put(f"/business-context/target/{CIBLE_ERP}", json={"criticality": 5, "owner": "DSI"})

    client.put(f"/business-context/target/{CIBLE_ERP}", json={"environment": "test"})

    ligne = db.query(models.BusinessContext).one()
    assert (ligne.criticality, ligne.owner, ligne.environment, ligne.source) == (None, None, "test", "manual")
    assert ligne.updated_by_user_id is not None


def test_le_contexte_d_un_appareil_change_ses_constats(client, session_factory):
    reponse = client.put(f"/business-context/device/{APPAREIL}", json={"criticality": 5})

    assert reponse.status_code == 200, reponse.text
    assert priorites(session_factory)[DE_L_APPAREIL][:2] == ("P2", 7)
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 7)


def test_le_contexte_d_un_compte_s_enregistre(client):
    reponse = client.put(f"/business-context/account/{COMPTE}", json={"criticality": 5, "business_service": "Direction"})

    assert reponse.status_code == 200, reponse.text
    assert reponse.json()["effective"]["business_service"] == "Direction"


@pytest.mark.parametrize(
    "corps",
    [{"criticality": 6}, {"criticality": 0}, {"exposure": "dmz"}, {"environment": "prod"}, {"owner": "x" * 256}],
)
def test_une_saisie_invalide_est_refusee(client, corps):
    assert client.put(f"/business-context/target/{CIBLE_ERP}", json=corps).status_code == 422


def test_un_genre_de_sujet_inconnu_est_refuse(client):
    assert client.get("/business-context/folder/1").status_code == 422


@pytest.mark.parametrize("chemin", ["target/999", f"device/{CIBLE_ERP}", "account/1", "asset/999"])
def test_un_sujet_inexistant_est_introuvable(client, chemin):
    assert client.put(f"/business-context/{chemin}", json={"criticality": 5}).status_code == 404


def test_un_sujet_d_un_autre_client_est_introuvable(client, db):
    db.add(models.Asset(id=200, workspace_id=2, name="voisin"))
    db.commit()

    assert client.get("/business-context/asset/200").status_code == 404
    assert client.put("/business-context/asset/200", json={"criticality": 5}).status_code == 404
    assert db.query(models.BusinessContext).count() == 0


def test_un_lecteur_peut_lire_mais_pas_ecrire(session_factory, parc, session_de):
    lecteur = _api(session_factory, session_de(1, "viewer"))

    assert lecteur.get(f"/business-context/target/{CIBLE_ERP}").status_code == 200
    assert lecteur.put(f"/business-context/target/{CIBLE_ERP}", json={"criticality": 5}).status_code == 403
    assert lecteur.delete(f"/business-context/target/{CIBLE_ERP}").status_code == 403


def test_la_priorite_d_un_constat_est_expliquee(client):
    client.put(f"/business-context/asset/{SERVEURS}", json={"criticality": 4, "exposure": "internet"})

    reponse = client.get(f"/business-context/findings/{HAUTE}")

    assert reponse.status_code == 200, reponse.text
    corps = reponse.json()
    assert (corps["priority"], corps["sla_days"]) == ("P1", 2)
    assert corps["current"]["reasons"] == [
        "Severity high on a subject of criticality 4: P2.",
        "Exposed to the internet: more urgent.",
    ]
    assert corps["context"]["origins"]["criticality"] == {"kind": "asset", "id": SERVEURS, "source": "manual", "name": "Serveurs"}


def test_l_explication_d_un_constat_d_un_autre_client_est_introuvable(client):
    assert client.get("/business-context/findings/999").status_code == 404


def test_la_politique_de_priorite_est_publiee(client):
    assert client.get("/business-context/policy").json()["sla_days"] == {"P1": 2, "P2": 7, "P3": 30, "P4": 90}


# ── Ce que les assets changent ───────────────────────────────────────────────

def test_un_delai_par_priorite_sur_le_dossier_s_applique_aux_constats(client, session_factory):
    reponse = client.patch(f"/assets/{DATACENTER}", json={"sla_overrides": {"P2": 3}})

    assert reponse.status_code == 200, reponse.text
    assert reponse.json()["sla_overrides"] == {"P2": 3}
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 3)


@pytest.mark.parametrize("delais", [{"critical": 2}, {"P1": 0}, {"P2": "7"}])
def test_un_delai_qui_n_est_pas_par_priorite_est_refuse(client, delais):
    assert client.patch(f"/assets/{SERVEURS}", json={"sla_overrides": delais}).status_code == 422
    assert client.post("/assets", json={"name": "x", "sla_overrides": delais}).status_code == 422


def test_deplacer_un_dossier_lui_fait_heriter_du_contexte_de_son_nouveau_parent(client, session_factory):
    client.put(f"/business-context/asset/{AUTRE_DOSSIER}", json={"criticality": 5})

    reponse = client.patch(f"/assets/{SERVEURS}", json={"parent_id": AUTRE_DOSSIER})

    assert reponse.status_code == 200, reponse.text
    assert priorites(session_factory)[HAUTE][:2] == ("P1", 2)


def test_supprimer_un_asset_supprime_son_contexte_et_celui_de_ses_cibles(client, session_factory, db):
    client.put(f"/business-context/asset/{SERVEURS}", json={"criticality": 5})
    client.put(f"/business-context/target/{CIBLE_ERP}", json={"owner": "ERP"})
    client.put(f"/business-context/asset/{DATACENTER}", json={"owner": "DSI"})

    assert client.delete(f"/assets/{SERVEURS}").status_code == 200

    restes = [(c.asset_id, c.owner) for c in db.query(models.BusinessContext)]
    assert restes == [(DATACENTER, "DSI")]
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 7), "le job n'est plus dans l'asset"


def test_les_cibles_d_un_asset_donnent_l_identifiant_de_leur_contexte(client):
    cibles = client.get(f"/assets/{SERVEURS}/targets").json()

    assert [(c["target"], c["id"]) for c in cibles] == [("10.0.0.5", CIBLE_ERP)]


# ── Les constats d'un nouveau scan ────────────────────────────────────────────

def test_un_nouveau_scan_enregistre_la_priorite_du_contexte_de_sa_cible(client, session_factory):
    client.put(f"/business-context/target/{CIBLE_ERP}", json={"criticality": 5})
    depot = SqlScanJobRepository(session_factory)
    job = depot.load_job(JOB)
    traitement = _build_finding_processor(depot, None, job, ScanProfile.from_json("{}", "{}"))

    rapport = traitement.process([finding("Nouveau", severity="high", fingerprint="fp-new")], job.target, set())
    depot.save_findings(job, rapport.saved)

    assert job.asset_id == SERVEURS
    with session_factory() as session:
        nouveau = session.query(models.Finding).filter_by(fingerprint="fp-new").one()
        assert (nouveau.priority, nouveau.sla_days, nouveau.risk_score) == ("P1", 2, 8.0)


def test_un_nouveau_scan_d_une_cible_non_enregistree_herite_de_l_asset_du_job(client, session_factory, db):
    db.add(models.ScanJob(id=81, workspace_id=1, target="srv-neuf.corp.local", profile_id=5, asset_id=SERVEURS,
                          status="running", created_at=MAINTENANT))
    db.commit()
    client.put(f"/business-context/asset/{SERVEURS}", json={"criticality": 1})
    depot = SqlScanJobRepository(session_factory)
    job = depot.load_job(81)
    traitement = _build_finding_processor(depot, None, job, ScanProfile.from_json("{}", "{}"))

    rapport = traitement.process([finding("Neuf", severity="high", fingerprint="fp-neuf")], job.target, set())

    assert [(f.priority, f.sla_days) for f in rapport.saved] == [("P3", 30)]


def test_une_ligne_de_contexte_illisible_est_ignoree(client, session_factory, db):
    db.add(models.BusinessContext(workspace_id=1, asset_target_id=CIBLE_ERP, source="manual", exposure="dmz"))
    db.add(models.BusinessContext(workspace_id=1, asset_id=SERVEURS, source="manual", criticality=5))
    db.commit()

    reponse = client.get(f"/business-context/target/{CIBLE_ERP}")

    assert reponse.status_code == 200, reponse.text
    assert reponse.json()["effective"]["criticality"] == 5
    assert reponse.json()["effective"]["exposure"] is None


# ── La politique SLA du client ────────────────────────────────────────────────

def test_changer_la_politique_sla_du_client_change_les_delais_des_constats(session_factory, parc, session_de):
    admin = _api(session_factory, session_de(1, "admin"))
    politique = admin.get("/settings/sla").json()
    for ligne in politique["policies"]:
        if ligne["priority"] == "P2":
            ligne["days"] = 10

    reponse = admin.put("/settings/sla", json={"policies": politique["policies"]})

    assert reponse.status_code == 200, reponse.text
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 10)
    assert admin.post("/settings/sla/reset").status_code == 200
    assert priorites(session_factory)[HAUTE][:2] == ("P2", 7)


def test_une_politique_sla_enregistree_avant_les_priorites_reste_appliquee(client, session_factory, db):
    db.add(models.WorkspaceSetting(workspace_id=1, key="sla", value_json=json.dumps(
        {"policies": [{"sev": "high", "days": 14}]})))
    db.commit()

    client.put(f"/business-context/target/{CIBLE_ERP}", json={"owner": "ERP"})

    assert priorites(session_factory)[HAUTE][:2] == ("P2", 14)


def test_modifier_la_politique_sla_d_un_client_ne_change_pas_les_valeurs_par_defaut(session_factory, parc, session_de):
    admin = _api(session_factory, session_de(1, "admin"))

    admin.put("/settings/sla", json={"breach_action": "page"})

    assert routes_settings.DEFAULT_SLA["breach_action"] == "notify"
    assert admin.post("/settings/sla/reset").json()["breach_action"] == "notify"
