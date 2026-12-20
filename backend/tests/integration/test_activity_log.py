"""
Le journal d'activité dit, pour chaque action, qui l'a faite, d'où, sur quel
client, sur quel objet et avec quel résultat : un refus sur le client d'un
autre se voit, une erreur du serveur aussi.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from app import main
from app.activity import catalog, middleware
from app.activity.catalog import Action, Category
from app.activity.middleware import install_activity_log
from app.activity.record import describe, outcome_of
from app.api.deps import get_db
from app.core import rate_limit
from app.core.auth import sign_jwt
from app.core.config import settings
from app.db import models

pytestmark = pytest.mark.integration

TECH = 7
SESSION = "a1" * 16


def bearer(ttl_seconds=3600, **claims):
    return f"Bearer {sign_jwt(claims, ttl_seconds=ttl_seconds)}"


def jeton_du_tech(**autres):
    return {"Authorization": bearer(uid=TECH, sub="tech@msp.example", sid=SESSION, **{"ws": 1, **autres})}


def journal(db):
    db.expire_all()
    return db.query(models.AuditLog).order_by(models.AuditLog.id).all()


def seule_ligne(db):
    (ligne,) = journal(db)
    return ligne


@pytest.mark.parametrize(
    "statut, resultat",
    [(200, "success"), (202, "success"), (307, "success"), (401, "denied"), (403, "denied"), (429, "denied"),
     (404, "failed"), (422, "failed"), (500, "failed")],
)
def test_le_resultat_se_lit_dans_le_code_de_reponse(statut, resultat):
    assert outcome_of(statut) == resultat


# ── Ce qui est retenu d'une requête ──────────────────────────────────────────

@pytest.fixture
def client_1(db):
    db.add(models.Workspace(id=1, name="Acme"))
    db.commit()


@pytest.fixture
def routes(session_factory, client_1, monkeypatch):
    """Une petite application journalisée, avec une route par cas."""
    app = FastAPI()
    install_activity_log(app, session_factory)

    @app.post("/things/{thing_id}")
    def act(thing_id: str):
        return {}

    @app.post("/described")
    def described(request: Request):
        describe(request, resource="srv.acme.example", resource_id=42, profile="Full", api_key="sk-123")
        describe(request, options={"password": "hunter2", "depth": 3})
        return {}

    @app.post("/denied-after-describe")
    def denied(request: Request):
        describe(request, resource="srv.acme.example")
        raise HTTPException(403, "no")

    @app.post("/crash")
    def crash():
        raise RuntimeError("boom")

    monkeypatch.setattr(catalog, "ACTIONS", {
        ("POST", "/things/{thing_id}"): Action("thing.done", "Did a thing", Category.DATA, "thing", ("thing_id",)),
        ("POST", "/described"): Action("thing.described", "Described", Category.DATA, "thing"),
        ("POST", "/denied-after-describe"): Action("thing.denied", "Denied", Category.DATA, "thing"),
        ("POST", "/crash"): Action("thing.crashed", "Crashed", Category.DATA),
    })
    return TestClient(app, raise_server_exceptions=False)


def test_l_entree_nomme_le_compte_le_client_l_action_l_objet_et_le_resultat(routes, db, monkeypatch):
    monkeypatch.setattr(middleware, "client_ip", lambda request: "198.51.100.4")
    monkeypatch.setattr(middleware, "geoip_resolve", lambda ip: f"lieu de {ip}")

    routes.post("/things/12", headers={**jeton_du_tech(), "User-Agent": "curl"})

    e = seule_ligne(db)
    assert (e.workspace_id, e.workspace_name, e.user_id, e.actor_email) == (1, "Acme", TECH, "tech@msp.example")
    assert e.session_id == SESSION
    assert (e.event, e.action, e.outcome, e.status_code) == ("thing.done", "POST /things/12", "success", 200)
    assert (e.resource_type, e.resource_id, e.resource, e.details_json) == ("thing", "12", "", "{}")
    assert (e.ip, e.location, e.user_agent) == ("198.51.100.4", "lieu de 198.51.100.4", "curl")
    assert e.created_at is not None


def test_une_route_complete_l_entree_sans_y_laisser_de_secret(routes, db):
    routes.post("/described", headers=jeton_du_tech())

    e = seule_ligne(db)
    assert (e.resource, e.resource_id) == ("srv.acme.example", "42")
    assert json.loads(e.details_json) == {
        "profile": "Full", "api_key": "[redacted]", "options": {"password": "[redacted]", "depth": 3},
    }


def test_ce_que_la_route_a_dit_reste_quand_elle_refuse(routes, db):
    routes.post("/denied-after-describe", headers=jeton_du_tech())

    e = seule_ligne(db)
    assert (e.resource, e.outcome, e.status_code) == ("srv.acme.example", "denied", 403)


def test_une_erreur_du_serveur_est_journalisee(routes, db):
    assert routes.post("/crash", headers=jeton_du_tech()).status_code == 500

    e = seule_ligne(db)
    assert (e.event, e.outcome, e.status_code, e.user_id) == ("thing.crashed", "failed", 500, TECH)


def test_une_session_sans_client_ouvert_est_journalisee_hors_client(routes, db):
    routes.post("/things/1", headers={"Authorization": bearer(uid=1, sub="admin@msp.example")})

    e = seule_ligne(db)
    assert (e.workspace_id, e.workspace_name, e.user_id) == (None, "", 1)


@pytest.mark.parametrize(
    "authorization",
    [
        "",
        "Basic dXNlcjpwYXNz",
        "Bearer pas-un-jeton",
        bearer(uid=TECH, ws=1, sub="tech@msp.example")[:-4] + "AAAA",  # signature falsifiée
        bearer(uid=TECH, ws=1, sub="tech@msp.example", ttl_seconds=-1),
    ],
    ids=["sans jeton", "autre schéma", "jeton illisible", "signature falsifiée", "jeton expiré"],
)
def test_un_jeton_non_verifie_ne_designe_ni_auteur_ni_client(routes, db, authorization):
    routes.post("/things/1", headers={"Authorization": authorization})

    e = seule_ligne(db)
    assert (e.workspace_id, e.user_id, e.actor_email) == (None, None, "")


def test_les_valeurs_trop_longues_ou_illisibles_n_empechent_pas_l_ecriture(routes, db):
    routes.post("/things/" + "a" * 900, headers={"User-Agent": "b" * 5000})
    routes.post("/things/x%00y")

    longue, nulle = journal(db)
    assert (len(longue.action), len(longue.resource_id), len(longue.user_agent)) == (255, 255, 512)
    assert nulle.resource_id == "xy"


def test_un_journal_en_panne_ne_casse_pas_la_requete(client_1, monkeypatch, caplog):
    def en_panne():
        raise RuntimeError("base indisponible")

    app = FastAPI()
    install_activity_log(app, en_panne)
    app.post("/things")(lambda: {"ok": True})

    assert TestClient(app).post("/things").json() == {"ok": True}
    assert "base indisponible" in caplog.text


# ── Le journal de l'application ──────────────────────────────────────────────

@pytest.fixture
def application(session_factory, client_1, db, monkeypatch):
    db.add(models.Workspace(id=2, name="voisin"))
    db.add(models.User(id=TECH, email="tech@msp.example", password_hash="x"))
    db.flush()
    db.add(models.AccessGrant(user_id=TECH, workspace_id=1, role="analyst"))
    db.add(models.UserSession(id=SESSION, user_id=TECH, email="tech@msp.example",
                              expires_at=datetime.now(timezone.utc) + timedelta(hours=12)))
    db.commit()
    monkeypatch.setattr(main, "SessionLocal", session_factory)
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")  # rate limit ouvert
    monkeypatch.setattr(rate_limit, "_client", None)

    def test_db():
        with session_factory() as s:
            yield s

    main.app.dependency_overrides[get_db] = test_db
    yield TestClient(main.app)  # sans « with » : pas de démarrage (migrations, planificateur)
    main.app.dependency_overrides.pop(get_db, None)


def test_une_tentative_d_ouvrir_le_client_d_un_autre_est_journalisee(application, db):
    application.post("/auth/select-client/2", headers=jeton_du_tech())

    e = seule_ligne(db)
    assert (e.event, e.resource_type, e.resource_id, e.resource) == ("client.opened", "client", "2", "voisin")
    # Le 404 ne dit pas au technicien que ce client existe ; le journal dit que c'est un refus.
    assert (e.workspace_id, e.user_id, e.status_code, e.outcome) == (1, TECH, 404, "denied")


def test_ouvrir_un_client_inexistant_n_est_pas_un_refus(application, db):
    application.post("/auth/select-client/99", headers=jeton_du_tech())

    e = seule_ligne(db)
    assert (e.resource_id, e.resource, e.outcome) == ("99", "", "failed")


# ── Connexions ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "email, compte_vise, raison",
    [("tech@msp.example", (str(TECH), "tech@msp.example"), "wrong password"),
     ("inconnu@msp.example", ("", "inconnu@msp.example"), "unknown account"),
     ("MonMotDePasse!", ("", "(not an e-mail address)"), "unknown account")],
    ids=["mauvais mot de passe", "compte inconnu", "mot de passe tapé à la place de l'adresse"],
)
def test_un_echec_de_connexion_dit_le_compte_vise_sans_le_donner_pour_auteur(application, db, email, compte_vise, raison):
    application.post("/auth/login", json={"email": email, "password": "faux"})

    e = seule_ligne(db)
    assert (e.event, e.outcome, e.status_code) == ("session.login", "denied", 401)
    assert (e.user_id, e.actor_email, e.session_id) == (None, "", None)
    assert ((e.resource_id, e.resource), json.loads(e.details_json)) == (compte_vise, {"reason": raison})


def test_une_connexion_bloquee_apres_trop_d_essais_dit_le_compte_vise(application, db, monkeypatch):
    class RedisPlein:
        def pipeline(self):
            return self

        def zremrangebyscore(self, *a):
            pass

        def zcard(self, *a):
            pass

        def execute(self):
            return [0, 5]

        def zrange(self, *a, **k):
            return []

    monkeypatch.setattr(rate_limit, "_get_redis", RedisPlein)

    application.post("/auth/login", json={"email": "tech@msp.example", "password": "faux"})

    e = seule_ligne(db)
    assert (e.status_code, e.outcome, e.resource) == (429, "denied", "tech@msp.example")


def test_une_requete_invalide_est_journalisee_sous_le_nom_de_son_action(application, db):
    application.post("/scan/jobs", json={}, headers=jeton_du_tech())

    e = seule_ligne(db)
    assert (e.event, e.status_code) == ("scan.launched", 422)


def test_une_modification_a_une_adresse_inconnue_est_journalisee(application, db):
    application.post("/wp-login.php")

    e = seule_ligne(db)
    assert (e.event, e.action, e.status_code) == ("request.unknown", "POST /wp-login.php", 404)


def test_ni_les_lectures_ni_la_routine_des_sondes_ne_sont_journalisees(application, db):
    application.get("/auth/clients", headers=jeton_du_tech())
    application.post("/probe/v1/heartbeat", json={})

    assert journal(db) == []
