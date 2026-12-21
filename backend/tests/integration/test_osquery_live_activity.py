"""
Le journal d'activité garde le texte du SQL libre exécuté sur les appareils
d'un client — y compris celui qui a été refusé —, les requêtes du catalogue,
les annulations et les exports.
"""
import json

import pytest
from fastapi.testclient import TestClient

from app import main
from app.api.deps import get_db
from app.core import auth
from app.core.auth import sign_jwt
from app.db import models
from app.osquery import keys

pytestmark = pytest.mark.integration


@pytest.fixture
def appeler(session_factory, session_de, workspace, db, monkeypatch):
    """Appelle la vraie application et rend la ligne du journal écrite."""
    monkeypatch.setattr(main, "SessionLocal", session_factory)
    db.add(models.OsquerySettings(id=1, workspace_id=1, public_id="clientAaaaaaaaa01", enroll_secret_hash=keys.digest("s"),
                                  enroll_secret_enc="x"))
    db.flush()
    db.add(models.OsqueryNode(id=11, workspace_id=1, settings_id=1, host_identifier="u", hostname="pc-compta",
                              platform="windows", status="active"))
    db.commit()

    def test_db():
        with session_factory() as session:
            yield session

    main.app.dependency_overrides[get_db] = test_db
    http = TestClient(main.app, raise_server_exceptions=False)

    def appel(methode, chemin, role="admin", **suite):
        claims = session_de(1, role)
        main.app.dependency_overrides[auth.require_auth] = lambda: claims
        jeton = sign_jwt({**claims, "sub": f"{role}@msp.example"})
        reponse = http.request(methode, chemin, headers={"Authorization": f"Bearer {jeton}"}, **suite)
        db.expire_all()
        ligne = db.query(models.AuditLog).order_by(models.AuditLog.id.desc()).first()
        return reponse, ligne

    yield appel
    main.app.dependency_overrides.clear()


def test_le_sql_libre_est_garde_en_entier_avec_son_auteur_et_sa_cible(appeler):
    reponse, ligne = appeler("POST", "/osquery/live/sql", json={"sql": "select name from programs", "title": "Logiciels"})

    details = json.loads(ligne.details_json)
    assert reponse.status_code == 200
    assert (ligne.event, ligne.outcome, ligne.actor_email, ligne.workspace_id) == ("osquery.sql_asked", "success", "admin@msp.example", 1)
    assert (ligne.resource, ligne.resource_id) == ("Logiciels", str(reponse.json()["id"]))
    assert details == {"sql": "select name from programs", "target": "all", "devices": 1}


def test_un_sql_refuse_est_garde_aussi(appeler):
    reponse, ligne = appeler("POST", "/osquery/live/sql", json={"sql": "select * from curl", "target": "devices", "node_ids": [11]})

    assert reponse.status_code == 422
    assert (ligne.event, ligne.outcome) == ("osquery.sql_asked", "failed")
    assert json.loads(ligne.details_json) == {"sql": "select * from curl", "target": {"device_ids": [11], "devices": 1}}


def test_la_tentative_d_un_analyste_est_gardee_comme_refusee(appeler):
    reponse, ligne = appeler("POST", "/osquery/live/sql", role="analyst", json={"sql": "select 1"})

    assert reponse.status_code == 403
    assert (ligne.event, ligne.outcome, ligne.actor_email) == ("osquery.sql_asked", "denied", "analyst@msp.example")


def test_le_catalogue_l_annulation_et_l_export_sont_journalises(appeler):
    reponse, demande = appeler("POST", "/osquery/live/queries", role="analyst", json={"catalog_id": "software_by_name", "value": "7-zip"})
    chemin = f"/osquery/live/queries/{reponse.json()['id']}"
    _, export = appeler("GET", f"{chemin}/export")
    _, annulation = appeler("POST", f"{chemin}/cancel", role="analyst")

    assert [ligne.event for ligne in (demande, export, annulation)] == [
        "osquery.query_asked", "osquery.answers_exported", "osquery.query_cancelled"]
    assert {ligne.resource for ligne in (demande, export, annulation)} == {"Find an application"}
    assert json.loads(demande.details_json) == {"catalog_id": "software_by_name", "value": "7-zip", "target": "all", "devices": 1}
