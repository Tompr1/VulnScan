"""
Le journal d'activité dit quel scan a été lancé : cible, numéro, type, profil
et par qui — aussi pour une relance, un scan API ou IaC, une vérification, une
découverte, et pour ce qu'une planification lance toute seule.
"""
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.activity.middleware import install_activity_log
from app.activity.record import record_background
from app.activity.catalog import SCHEDULED_SCAN
from app.api import (
    routes_analytics, routes_api_scanner, routes_iac_scanner, routes_probe_agent, routes_scan, routes_web_auth,
)
from app.api.deps import get_db
from app.core.auth import sign_jwt
from app.core.job_queue import get_job_queue
from app.core.sessions import UserSessions
from app.db import models
from app.probes.gateway import ProbeIdentity
from app.scan_jobs.scheduling import run_due_schedules
from tests.fakes import SpyCancellationSignal, SpyJobQueue

pytestmark = pytest.mark.integration

MAINTENANT = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def queue():
    return SpyJobQueue()


@pytest.fixture
def analyste(db, workspace, session_de):
    claims = session_de(1, "analyst", email="tech@msp.example")
    user = db.get(models.User, claims["uid"])
    claims["sid"] = UserSessions(db).open(user, "203.0.113.9", None, "").id
    db.add(models.Asset(id=30, workspace_id=1, name="DMZ"))
    db.commit()
    return claims


@pytest.fixture
def api(session_factory, analyste, queue, sonde_en_ligne, monkeypatch):
    sonde_en_ligne(1)
    for module in (routes_analytics, routes_api_scanner, routes_iac_scanner):
        monkeypatch.setattr(module, "get_job_queue", lambda: queue)
    app = FastAPI()
    for module in (routes_api_scanner, routes_iac_scanner, routes_web_auth, routes_scan, routes_analytics, routes_probe_agent):
        app.include_router(module.router)
    install_activity_log(app, session_factory)

    def test_db():
        with session_factory() as s:
            yield s

    app.dependency_overrides.update({
        get_db: test_db, get_job_queue: lambda: queue, routes_scan.get_cancellation_signal: SpyCancellationSignal,
    })
    return TestClient(app, headers={"Authorization": f"Bearer {sign_jwt(analyste)}"})


def journal(db):
    db.expire_all()
    return db.query(models.AuditLog).order_by(models.AuditLog.id).all()


def derniere(db):
    e = journal(db)[-1]
    return e, json.loads(e.details_json)


def lancer(api, **autres):
    reponse = api.post("/scan/jobs", json={"target": "app.acme.example", "profile_id": 5, "scan_type": "external", **autres})
    assert reponse.status_code == 200, reponse.text
    return reponse.json()["id"]


# ── Lancer ───────────────────────────────────────────────────────────────────

def test_un_scan_lance_dit_sa_cible_son_numero_son_profil_et_son_dossier(api, db):
    job_id = lancer(api, asset_id=30)

    e, details = derniere(db)
    assert (e.event, e.outcome, e.actor_email, e.workspace_name) == ("scan.launched", "success", "tech@msp.example", "main")
    assert (e.resource_type, e.resource_id, e.resource) == ("scan", str(job_id), "app.acme.example")
    assert details == {"scan_type": "external", "profile": "Default", "folder": "DMZ"}


def test_un_scan_refuse_dit_ce_qui_a_ete_tente_et_pourquoi(api, db):
    db.query(models.Probe).delete()
    db.commit()

    reponse = api.post("/scan/jobs", json={"target": "10.0.0.5", "profile_id": 5, "scan_type": "internal"})

    e, details = derniere(db)
    assert (reponse.status_code, e.outcome, e.resource, e.resource_id) == (409, "failed", "10.0.0.5", "")
    assert details == {"scan_type": "internal", "reason": reponse.json()["detail"]}


def test_un_scan_qui_n_a_pas_pu_partir_dit_pourquoi(api, db, queue):
    queue.available = False

    api.post("/scan/jobs", json={"target": "app.acme.example", "profile_id": 5, "scan_type": "external"})

    e, details = derniere(db)
    assert (e.resource, e.status_code, e.outcome) == ("app.acme.example", 503, "failed")
    assert details["reason"] == "task queue unavailable"


def test_une_relance_a_un_auteur_et_nomme_le_nouveau_scan_et_l_ancien(api, db, analyste):
    ancien = lancer(api)
    db.get(models.ScanJob, ancien).created_by_user_id = None
    db.commit()

    nouveau = api.post(f"/scan/jobs/{ancien}/rescan").json()["id"]

    e, details = derniere(db)
    assert (e.event, e.resource_id, e.resource) == ("scan.relaunched", str(nouveau), "app.acme.example")
    assert details["original_scan"] == ancien
    assert db.get(models.ScanJob, nouveau).created_by_user_id == analyste["uid"]


def test_une_reverification_nomme_le_nouveau_scan_et_l_ancien(api, db):
    ancien = lancer(api)
    db.add(models.Finding(workspace_id=1, job_id=ancien, target="app.acme.example", plugin_id="p", title="f",
                          severity="high", fingerprint="fp"))
    db.commit()

    nouveau = api.post("/analytics/reverify", json={"job_id": ancien}).json()["id"]

    e, details = derniere(db)
    assert (e.event, e.resource_id) == ("scan.reverified", str(nouveau))
    assert (details["original_scan"], details["findings"]) == (ancien, 1)


def test_un_scan_api_a_un_auteur_et_ne_laisse_aucun_secret_dans_le_journal(api, db, analyste):
    config = {"base_url": "https://bob:hunter2@api.acme.example/v1?key=sk-123", "checks": ["xss", "sqli"],
              "auth": {"type": "bearer", "token": "jeton-secret"}}

    reponse = api.post("/scan/api-scanner/jobs", data={"config_json": json.dumps(config)})

    assert reponse.status_code == 200, reponse.text
    e, details = derniere(db)
    assert (e.event, e.resource_id, e.resource) == ("scan.api_launched", str(reponse.json()["id"]), "https://api.acme.example/v1?…")
    assert details == {"scan_type": "api", "checks": ["sqli", "xss"]}
    assert db.get(models.ScanJob, reponse.json()["id"]).created_by_user_id == analyste["uid"]


def test_un_scan_iac_a_un_auteur_et_dit_le_fichier(api, db, analyste):
    reponse = api.post("/scan/iac/jobs", files={"upload": ("main.tf", io.BytesIO(b"resource {}"))})

    assert reponse.status_code == 200, reponse.text
    e, _ = derniere(db)
    assert (e.event, e.resource) == ("scan.iac_launched", "iac://main.tf")
    assert db.get(models.ScanJob, reponse.json()["id"]).created_by_user_id == analyste["uid"]


def test_une_decouverte_dit_la_plage_et_son_numero(api, db, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ALLOWLIST", "10.0.0.0/8")

    reponse = api.post("/analytics/discover", json={"network_range": "10.0.0.0/30"})

    assert reponse.status_code == 200, reponse.text
    e, _ = derniere(db)
    (job,) = db.query(models.DiscoveryJob).all()
    assert (e.event, e.resource_id, e.resource) == ("discovery.launched", str(job.id), "10.0.0.0/30")

    api.post(f"/analytics/discover/jobs/{job.id}/cancel")
    e, _ = derniere(db)
    assert (e.event, e.resource) == ("discovery.cancelled", "10.0.0.0/30")


# ── Annuler, supprimer ───────────────────────────────────────────────────────

def test_annuler_un_scan_dit_lequel_et_le_scan_retient_par_qui(api, db):
    job_id = lancer(api)

    api.post(f"/scan/jobs/{job_id}/cancel")

    e, _ = derniere(db)
    assert (e.event, e.resource_id, e.resource) == ("scan.cancelled", str(job_id), "app.acme.example")
    assert json.loads(db.get(models.ScanJob, job_id).meta_json)["cancelled_by"] == "tech@msp.example"


def test_un_scan_supprime_garde_son_nom_dans_le_journal(api, db):
    job_id = lancer(api)

    api.delete(f"/scan/jobs/{job_id}")

    e, details = derniere(db)
    assert (e.event, e.resource_id, e.resource) == ("scan.deleted", str(job_id), "app.acme.example")
    assert details["profile"] == "Default"


def test_un_profil_renomme_ou_supprime_dit_son_nom(api, db):
    api.put("/scan/profiles/5", json={"name": "Complet"})
    e, details = derniere(db)
    assert (e.event, e.resource, details) == ("scan_profile.updated", "Default", {"renamed_to": "Complet"})

    api.delete("/scan/profiles/5")
    assert derniere(db)[0].resource == "Complet"


def test_le_scan_d_un_autre_client_reste_anonyme(api, db):
    db.add(models.ScanJob(id=900, workspace_id=2, target="srv.voisin.example", scan_type="external"))
    db.commit()

    api.delete("/scan/jobs/900")

    e, details = derniere(db)
    assert (e.resource_id, e.resource, e.outcome, details) == ("900", "", "failed", {})


# ── Planifier ────────────────────────────────────────────────────────────────

def planifier(api, **autres):
    reponse = api.post("/scan/schedules", json={"target": "app.acme.example", "profile_id": 5, "scan_type": "external",
                                                "name": "Nuit", "interval_hours": 24, **autres})
    assert reponse.status_code == 200, reponse.text
    return reponse.json()["id"]


def echue(db, sched_id):
    sched = db.get(models.ScanSchedule, sched_id)
    sched.next_run_at = MAINTENANT - timedelta(minutes=1)
    db.commit()
    return sched


def test_une_planification_retient_son_createur_et_le_montre(api, db, analyste):
    sched_id = planifier(api)

    e, details = derniere(db)
    assert (e.event, e.resource_id, e.resource) == ("schedule.created", str(sched_id), "Nuit")
    assert details == {"target": "app.acme.example", "scan_type": "external", "profile": "Default", "repeat": True, "every_hours": 24}
    assert db.get(models.ScanSchedule, sched_id).created_by_user_id == analyste["uid"]
    assert api.get("/scan/schedules").json()[0]["created_by"] == "tech"


def test_arreter_puis_supprimer_une_planification_dit_laquelle(api, db):
    sched_id = planifier(api)

    api.put(f"/scan/schedules/{sched_id}/toggle")
    e, details = derniere(db)
    assert (e.event, e.resource, details["enabled"]) == ("schedule.toggled", "Nuit", False)

    api.delete(f"/scan/schedules/{sched_id}")
    e, details = derniere(db)
    assert (e.event, e.resource, details) == ("schedule.deleted", "Nuit", {"target": "app.acme.example"})


def test_le_scan_d_une_planification_est_attribue_au_systeme_et_nomme_son_createur(api, db, queue):
    sched = echue(db, planifier(api))

    run_due_schedules(db, queue, MAINTENANT)

    (job,) = db.query(models.ScanJob).all()
    assert queue.scans == [job.id] and job.created_by_user_id is None
    e, details = derniere(db)
    assert (e.event, e.actor_email, e.user_id, e.workspace_name, e.outcome) == ("scan.schedule_ran", "system", None, "main", "success")
    assert (e.resource_id, e.resource) == (str(job.id), "app.acme.example")
    assert details == {"scan_type": "external", "profile": "Default", "schedule_id": sched.id, "schedule": "Nuit",
                       "scheduled_by": "tech@msp.example"}


def prochaine(sched):
    moment = sched.next_run_at
    return moment and (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc))


def test_une_planification_recurrente_repart_et_une_ponctuelle_s_arrete(api, db, queue):
    recurrente = echue(db, planifier(api))
    ponctuelle = echue(db, planifier(api, schedule_type="custom", repeat=False, custom_datetime="2026-12-20T11:00:00Z"))

    run_due_schedules(db, queue, MAINTENANT)
    run_due_schedules(db, queue, MAINTENANT + timedelta(minutes=1))

    db.expire_all()
    assert len(queue.scans) == 2
    assert (recurrente.enabled, prochaine(recurrente)) == (True, MAINTENANT + timedelta(hours=24))
    assert (ponctuelle.enabled, ponctuelle.next_run_at) == (False, None)


def test_une_planification_arretee_ou_future_ne_lance_rien(api, db, queue):
    echue(db, planifier(api)).enabled = False
    db.get(models.ScanSchedule, planifier(api)).next_run_at = MAINTENANT + timedelta(hours=1)
    db.commit()

    run_due_schedules(db, queue, MAINTENANT)

    assert queue.scans == []


def test_un_journal_en_panne_n_empeche_pas_la_planification_d_avancer(api, db, queue, monkeypatch):
    sched = echue(db, planifier(api))

    class Refuse:
        def __init__(self, **champs):
            raise RuntimeError("journal indisponible")

    monkeypatch.setattr("app.activity.record.models.AuditLog", Refuse)
    run_due_schedules(db, queue, MAINTENANT)

    db.expire_all()
    assert prochaine(sched) == MAINTENANT + timedelta(hours=24)


def test_une_action_du_systeme_ne_garde_pas_l_acces_contenu_dans_une_adresse(db, workspace):
    record_background(db, SCHEDULED_SCAN, 1, resource="https://bob:hunter2@app.acme.example/", resource_id=1)

    assert derniere(db)[0].resource == "https://app.acme.example/"


# ── Sondes ───────────────────────────────────────────────────────────────────

def test_le_compte_rendu_d_une_sonde_nomme_la_sonde_et_le_client(api, db):
    class Passerelle:
        def authenticate(self, *a):
            return ProbeIdentity(id=3, workspace_id=1, name="sonde-acme")

        def report(self, *a):
            pass

    api.app.dependency_overrides[routes_probe_agent.get_probe_gateway] = Passerelle
    api.app.dependency_overrides[routes_probe_agent.require_secure_channel] = lambda: None

    assert api.post("/probe/v1/jobs/12/report", json={}).status_code == 202

    e, _ = derniere(db)
    assert (e.event, e.actor_email, e.user_id, e.workspace_name) == ("probe.scan_reported", "probe sonde-acme", None, "main")
    assert (e.resource_type, e.resource_id) == ("scan", "12")
