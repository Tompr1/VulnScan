"""
Une session s'ouvre à la connexion et se termine pour de bon : déconnexion,
fermeture à distance, mot de passe changé, compte supprimé. Le journal
d'activité la suit d'un client à l'autre.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import main
from app.api.deps import get_db
from app.core import rate_limit, sessions
from app.core.auth import sign_jwt, verify_jwt
from app.core.config import settings
from app.core.password import hash_password
from app.db import models

pytestmark = pytest.mark.integration

MOT_DE_PASSE = "Correct-Horse-42"
NOUVEAU = "Battery-Staple-43"
ADMIN, TECH, LEA = 1, 2, 3


@pytest.fixture
def api(session_factory, db, monkeypatch):
    """Clients Acme (1) et Globex (2). Le technicien ouvre les deux, Léa
    n'a qu'Acme, dont elle est admin."""
    db.add_all([models.Workspace(id=1, name="Acme"), models.Workspace(id=2, name="Globex")])
    secret = hash_password(MOT_DE_PASSE)
    db.add_all([
        models.User(id=ADMIN, email="admin@msp.example", password_hash=secret, is_global_admin=True),
        models.User(id=TECH, email="tech@msp.example", password_hash=secret),
        models.User(id=LEA, email="lea@acme.example", password_hash=secret),
        models.User(id=4, email="stagiaire@acme.example", password_hash=secret),
    ])
    db.flush()
    db.add_all([
        models.AccessGrant(user_id=TECH, workspace_id=1, role="analyst"),
        models.AccessGrant(user_id=TECH, workspace_id=2, role="viewer"),
        models.AccessGrant(user_id=LEA, workspace_id=1, role="admin"),
        models.AccessGrant(user_id=4, workspace_id=1, role="viewer"),
    ])
    db.commit()
    monkeypatch.setattr(main, "SessionLocal", session_factory)
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")  # rate limit ouvert
    monkeypatch.setattr(rate_limit, "_client", None)

    def test_db():
        with session_factory() as s:
            yield s

    main.app.dependency_overrides[get_db] = test_db
    yield TestClient(main.app, headers={"User-Agent": "Firefox"})
    main.app.dependency_overrides.pop(get_db, None)


def connexion(api, email="tech@msp.example", mot_de_passe=MOT_DE_PASSE):
    reponse = api.post("/auth/login", json={"email": email, "password": mot_de_passe})
    assert reponse.status_code == 200, reponse.text
    return reponse.json()["token"]


def avec(jeton):
    return {"Authorization": f"Bearer {jeton}"}


def ouvrir(api, jeton, client_id):
    return api.post(f"/auth/select-client/{client_id}", headers=avec(jeton)).json()["token"]


def est_ouverte(api, jeton):
    return api.get("/auth/me", headers=avec(jeton)).status_code == 200


def sid(jeton):
    return verify_jwt(jeton)["sid"]


def session(db, jeton):
    db.expire_all()
    return db.get(models.UserSession, sid(jeton))


def journal(db):
    db.expire_all()
    return db.query(models.AuditLog).order_by(models.AuditLog.id).all()


# ── Ouvrir ───────────────────────────────────────────────────────────────────

def test_une_connexion_ouvre_une_session_qui_dit_qui_et_d_ou(api, db):
    s = session(db, connexion(api))

    assert (s.user_id, s.email, s.ip, s.user_agent) == (TECH, "tech@msp.example", "testclient", "Firefox")
    assert (s.ended_at, s.end_reason) == (None, None)


def test_changer_de_client_garde_la_meme_session(api):
    jeton = connexion(api)

    assert sid(ouvrir(api, jeton, 2)) == sid(jeton)


def test_deux_connexions_sont_deux_sessions(api):
    assert sid(connexion(api)) != sid(connexion(api))


@pytest.mark.parametrize("claims", [
    {"uid": TECH, "sub": "tech@msp.example"},
    {"uid": TECH, "sub": "tech@msp.example", "sid": "inconnue"},
], ids=["jeton d'avant les sessions", "session inconnue"])
def test_un_jeton_sans_session_ouverte_est_refuse(api, claims):
    assert not est_ouverte(api, sign_jwt(claims))


def test_la_session_d_un_autre_compte_ne_sert_a_rien(api):
    assert not est_ouverte(api, sign_jwt({"uid": ADMIN, "sub": "admin@msp.example", "sid": sid(connexion(api))}))


def test_la_derniere_activite_suit_les_requetes_a_la_minute_pres(api, db):
    jeton = connexion(api)
    s = session(db, jeton)
    il_y_a_30_s, il_y_a_1_h = (datetime.now(timezone.utc) - d for d in (timedelta(seconds=30), timedelta(hours=1)))

    s.last_seen_at = il_y_a_30_s
    db.commit()
    est_ouverte(api, jeton)
    assert sessions._aware(session(db, jeton).last_seen_at) == il_y_a_30_s

    session(db, jeton).last_seen_at = il_y_a_1_h
    db.commit()
    est_ouverte(api, jeton)
    assert sessions._aware(session(db, jeton).last_seen_at) > il_y_a_30_s


# ── Fermer ───────────────────────────────────────────────────────────────────

def test_se_deconnecter_ferme_la_session_et_tous_ses_jetons_mais_pas_les_autres(api, db):
    premier, ailleurs = connexion(api), connexion(api)
    dernier = ouvrir(api, premier, 2)

    assert api.post("/auth/logout", headers=avec(dernier)).status_code == 200

    assert (est_ouverte(api, premier), est_ouverte(api, dernier), est_ouverte(api, ailleurs)) == (False, False, True)
    assert session(db, premier).end_reason == "signed_out"


def test_un_super_admin_ferme_une_session_a_distance(api, db):
    admin, jeton = connexion(api, "admin@msp.example"), connexion(api)

    assert api.delete(f"/access/sessions/{sid(jeton)}", headers=avec(admin)).status_code == 200

    assert not est_ouverte(api, jeton)
    assert session(db, jeton).end_reason == "revoked"
    e = journal(db)[-1]
    assert (e.event, e.actor_email, e.resource) == ("session.revoked", "admin@msp.example", "tech@msp.example")


def test_fermer_une_session_deja_fermee_ne_change_pas_sa_fin(api, db):
    admin, jeton = connexion(api, "admin@msp.example"), connexion(api)
    api.post("/auth/logout", headers=avec(jeton))

    api.delete(f"/access/sessions/{sid(jeton)}", headers=avec(admin))

    assert session(db, jeton).end_reason == "signed_out"


def test_changer_son_mot_de_passe_ferme_ses_autres_sessions(api):
    ici, ailleurs, une_autre_personne = connexion(api, "lea@acme.example"), connexion(api, "lea@acme.example"), connexion(api)

    reponse = api.put("/settings/users/me/password", headers=avec(ici),
                      json={"current_password": MOT_DE_PASSE, "new_password": NOUVEAU})

    assert reponse.status_code == 200, reponse.text
    assert (est_ouverte(api, ici), est_ouverte(api, ailleurs), est_ouverte(api, une_autre_personne)) == (True, False, True)


@pytest.mark.parametrize("par, methode, chemin, corps, fin", [
    ("admin@msp.example", "PATCH", "/access/users/4", {"password": NOUVEAU}, "password_changed"),
    ("lea@acme.example", "PUT", "/settings/users/4/password", {"new_password": NOUVEAU}, "password_changed"),
    ("admin@msp.example", "DELETE", "/access/users/4", None, "account_deleted"),
    ("lea@acme.example", "DELETE", "/settings/users/4", None, "account_deleted"),
])
def test_un_mot_de_passe_reinitialise_ou_un_compte_supprime_ferme_ses_sessions(api, db, par, methode, chemin, corps, fin):
    admin, jeton = connexion(api, par), connexion(api, "stagiaire@acme.example")

    reponse = api.request(methode, chemin, headers=avec(admin), json=corps)

    assert reponse.status_code == 200, reponse.text
    assert not est_ouverte(api, jeton) and est_ouverte(api, admin)
    assert session(db, jeton).end_reason == fin


def test_changer_autre_chose_qu_un_mot_de_passe_ne_ferme_rien(api):
    admin, jeton = connexion(api, "admin@msp.example"), connexion(api)

    api.patch(f"/access/users/{TECH}", headers=avec(admin), json={"is_global_admin": True})

    assert est_ouverte(api, jeton)


# ── Voir qui est connecté ────────────────────────────────────────────────────

def test_la_liste_montre_les_sessions_actives_et_la_sienne(api, db):
    admin, jeton, partie, expiree = connexion(api, "admin@msp.example"), connexion(api), connexion(api), connexion(api)
    api.post("/auth/logout", headers=avec(partie))
    session(db, expiree).expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()

    actives = api.get("/access/sessions", headers=avec(admin)).json()
    toutes = api.get(f"/access/sessions?active=false&user_id={TECH}", headers=avec(admin)).json()

    assert {(s["id"], s["email"], s["current"]) for s in actives} == {
        (sid(admin), "admin@msp.example", True), (sid(jeton), "tech@msp.example", False),
    }
    assert {s["id"]: (s["active"], s["end_reason"]) for s in toutes} == {
        sid(jeton): (True, None), sid(partie): (False, "signed_out"), sid(expiree): (False, None),
    }


def test_seul_un_super_admin_voit_et_ferme_les_sessions(api):
    lea, jeton = connexion(api, "lea@acme.example"), connexion(api)

    assert api.get("/access/sessions", headers=avec(lea)).status_code == 403
    assert api.delete(f"/access/sessions/{sid(jeton)}", headers=avec(lea)).status_code == 403
    assert est_ouverte(api, jeton)


# ── Le journal suit la session ───────────────────────────────────────────────

def test_le_journal_retrace_la_session_de_la_connexion_a_la_deconnexion(api, db):
    jeton = connexion(api)
    acme = ouvrir(api, jeton, 1)
    globex = ouvrir(api, acme, 2)
    api.get("/auth/session", headers=avec(globex))  # relire sa session n'est pas ouvrir un client
    api.post("/auth/logout", headers=avec(globex))

    lignes = journal(db)
    assert [(e.event, e.workspace_name, e.resource) for e in lignes] == [
        ("session.login", "", "tech@msp.example"),
        ("client.opened", "Acme", "Acme"),
        ("client.opened", "Globex", "Globex"),
        ("session.logout", "Globex", ""),
    ]
    assert {(e.user_id, e.actor_email, e.session_id, e.outcome) for e in lignes} == {
        (TECH, "tech@msp.example", sid(jeton), "success"),
    }


def test_la_connexion_d_un_compte_a_un_seul_client_dit_qu_il_l_a_ouvert(api, db):
    connexion(api, "lea@acme.example")

    (e,) = journal(db)
    assert (e.event, e.workspace_id, e.workspace_name) == ("session.login", 1, "Acme")


def test_un_super_admin_se_connecte_sur_root_puis_y_revient(api, db):
    admin = ouvrir(api, connexion(api, "admin@msp.example"), 2)
    api.post("/auth/select-root", headers=avec(admin))

    login, client, root = journal(db)
    assert (login.workspace_id, json.loads(login.details_json)) == (None, {"opened": "Root"})
    assert client.workspace_id == 2
    assert (root.event, root.workspace_id) == ("client.root_opened", None)


def test_une_action_tentee_avec_une_session_fermee_est_journalisee_comme_refus(api, db):
    jeton = connexion(api)
    api.post("/auth/logout", headers=avec(jeton))

    api.post("/auth/select-client/1", headers=avec(jeton))

    e = journal(db)[-1]
    assert (e.event, e.outcome, e.status_code, e.session_id) == ("client.opened", "denied", 401, sid(jeton))
