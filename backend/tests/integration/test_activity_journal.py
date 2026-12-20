"""
La lecture du journal d'activité (Root > Activity) : réservée aux super
admins, filtrée, page par page, exportable ; et le détail d'une session.
"""
import csv
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import main
from app.activity import journal
from app.api.deps import get_db
from app.api.routes_activity import get_session_factory
from app.core.auth import sign_jwt
from app.core.config import settings
from app.core.sessions import UserSessions
from app.db import models

pytestmark = pytest.mark.integration

MIDI = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def http(session_factory, workspace, monkeypatch):
    monkeypatch.setattr(main, "SessionLocal", session_factory)
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")

    def test_db():
        with session_factory() as s:
            yield s

    main.app.dependency_overrides.update({get_db: test_db, get_session_factory: lambda: session_factory})
    yield TestClient(main.app)
    for cle in (get_db, get_session_factory):
        main.app.dependency_overrides.pop(cle, None)


def connecter(db, user, ws=None, role="admin"):
    session = UserSessions(db).open(user, "203.0.113.9", "Paris, France", "Firefox")
    db.commit()
    return {"Authorization": f"Bearer {sign_jwt({'ws': ws, 'uid': user.id, 'sub': user.email, 'role': role, 'sid': session.id})}"}


@pytest.fixture
def root(db, http):
    user = models.User(email="root@msp.example", password_hash="x", is_global_admin=True)
    db.add(user)
    db.commit()
    http.headers.update(connecter(db, user))
    return http


def noter(db, event="scan.launched", **champs):
    valeurs = {"workspace_id": 1, "workspace_name": "main", "user_id": 70, "actor_email": "tech@msp.example",
               "session_id": "s1", "action": "POST /scan/jobs", "outcome": "success", "status_code": 200,
               "resource_type": "scan", "resource_id": "40", "resource": "erp.acme.example", "ip": "203.0.113.9",
               "created_at": MIDI, **champs}
    row = models.AuditLog(event=event, **valeurs)
    db.add(row)
    db.commit()
    return row.id


def lire(http, **filtres):
    reponse = http.get("/activity", params=filtres)
    assert reponse.status_code == 200, reponse.text
    return reponse.json()


def ids(http, **filtres):
    return [i["id"] for i in lire(http, **filtres)["items"]]


# ── Qui peut lire ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("chemin", ["/activity", "/activity/choices", "/activity/export", "/access/sessions/s1"])
def test_seul_un_super_admin_lit_le_journal(http, db, session_de, chemin):
    noter(db)
    admin = db.get(models.User, session_de(1, "admin")["uid"])

    assert http.get(chemin, headers=connecter(db, admin, ws=1)).status_code == 403
    assert http.get(chemin).status_code == 401


def test_aucune_route_ne_modifie_le_journal(root, db):
    noter(db)

    assert root.delete("/activity").status_code == 405
    du_journal = [r for r in main.app.routes if getattr(r, "path", "").startswith("/activity")
                  and not r.path.startswith("/activity/alert-channels")]  # un réglage, pas le journal
    assert {m for r in du_journal for m in r.methods} == {"GET"}


def test_le_lire_ou_le_filtrer_n_y_ajoute_rien(root, db):
    lire(root)
    root.get("/activity/choices")

    assert db.query(models.AuditLog).count() == 0


# ── Lire ─────────────────────────────────────────────────────────────────────

def test_une_ligne_se_lit_avec_le_nom_de_l_action(root, db):
    noter(db, details_json='{"profile": "Complet"}', location="Paris, France", user_agent="Firefox")

    ligne = lire(root)["items"][0]

    assert (ligne["label"], ligne["category"], ligne["user"], ligne["client"]) == (
        "Launched a scan", "scan", "tech@msp.example", {"id": 1, "name": "main"})
    assert (ligne["resource"], ligne["details"], ligne["at"]) == (
        "erp.acme.example", {"profile": "Complet"}, "2026-12-20T12:00:00+00:00")


def test_une_ligne_d_avant_le_catalogue_reste_lisible(root, db):
    noter(db, event="", action="POST /scan/jobs", outcome="", details_json="pas du JSON")

    ligne = lire(root, category="other")["items"][0]

    assert (ligne["label"], ligne["category"], ligne["details"]) == ("POST /scan/jobs", "other", {})


def test_les_pages_se_suivent_sans_trou_ni_doublon(root, db):
    tous = [noter(db) for _ in range(5)]

    p1 = lire(root, limit=2)
    noter(db)  # une ligne arrivée entre-temps ne décale pas la suite
    p2 = lire(root, limit=2, before=p1["next"])
    p3 = lire(root, limit=2, before=p2["next"])

    assert [i["id"] for p in (p1, p2, p3) for i in p["items"]] == tous[::-1]
    assert p3["next"] is None


# ── Filtrer ──────────────────────────────────────────────────────────────────

def test_le_filtre_par_compte_garde_les_echecs_de_connexion_qui_le_visaient(root, db):
    fait = noter(db)
    vise = noter(db, "session.login", actor_email="", session_id=None, resource="Tech@msp.example", outcome="denied")
    noter(db, actor_email="autre@msp.example")

    assert ids(root, user="tech@msp.example") == [vise, fait]


def test_le_filtre_par_client_garde_ce_que_root_lui_a_fait(root, db):
    dedans = noter(db)
    renomme = noter(db, "client.renamed", workspace_id=None, workspace_name="", resource_type="client", resource_id="1")
    ailleurs = noter(db, workspace_id=2, workspace_name="other")

    assert ids(root, client="1") == [renomme, dedans]
    assert ids(root, client="2") == [ailleurs]
    assert ids(root, client="root") == [renomme]


def test_les_autres_filtres(root, db):
    scan = noter(db)
    rapport = noter(db, "report.downloaded", ip="198.51.100.7", outcome="denied", session_id="s2",
                    details_json='{"template": "Direction"}')

    assert ids(root, category="export") == [rapport]
    assert ids(root, event="scan.launched") == [scan]
    assert ids(root, outcome="denied") == [rapport]
    assert ids(root, ip="198.51") == [rapport]
    assert ids(root, session_id="s1") == [scan]
    assert ids(root, q="direction") == [rapport]
    assert ids(root, q="ERP.acme") == [rapport, scan]
    assert ids(root, q="%") == []  # pas un joker


def test_la_periode_prend_le_debut_et_laisse_la_fin_dans_tout_fuseau(root, db):
    avant, pile, apres = (noter(db, created_at=MIDI + timedelta(hours=h)) for h in (-1, 0, 1))

    assert ids(root, since="2026-12-20T13:00:00+01:00", until="2026-12-20T13:00:00Z") == [pile]
    assert ids(root, since="2026-12-20T13:00:00+01:00") == [apres, pile]
    assert ids(root, until="2026-12-20T12:00:00Z") == [avant]


@pytest.mark.parametrize("filtre", [{"client": "abc"}, {"outcome": "peut-être"}, {"category": "x"}, {"since": "hier"}, {"limit": 0}])
def test_un_filtre_illisible_est_refuse(root, filtre):
    assert root.get("/activity", params=filtre).status_code == 422


def test_un_caractere_nul_ne_fait_pas_tomber_la_recherche(root, db):
    noter(db)

    assert lire(root, q="erp\x00")["items"]


def test_les_choix_gardent_les_comptes_et_clients_supprimes(root, db):
    db.add(models.UserSession(id="s9", user_id=99, email="parti@msp.example", expires_at=MIDI))
    db.commit()
    noter(db, workspace_id=50, workspace_name="Ancien client")

    choix = root.get("/activity/choices").json()

    assert {"email": "parti@msp.example", "deleted": True} in choix["users"]
    assert {"email": "root@msp.example", "deleted": False} in choix["users"]
    assert choix["clients"] == [{"id": 1, "name": "main", "deleted": False}, {"id": 2, "name": "other", "deleted": False},
                                {"id": 50, "name": "Ancien client", "deleted": True}]
    assert {"event": "scan.launched", "label": "Launched a scan", "category": "scan"} in choix["actions"]


# ── Exporter ─────────────────────────────────────────────────────────────────

def exporter(http, **filtres):
    reponse = http.get("/activity/export", params=filtres)
    assert reponse.status_code == 200
    return list(csv.reader(io.StringIO(reponse.content.decode("utf-8-sig")), delimiter=";")), reponse


def test_l_export_suit_les_filtres_et_se_note_lui_meme(root, db):
    noter(db, details_json='{"profile": "Complet é"}')
    noter(db, outcome="failed")

    (entete, ligne), reponse = exporter(root, outcome="success")

    assert entete == list(journal.COLUMNS)
    lue = dict(zip(entete, ligne))
    assert (lue["Date (UTC)"], lue["Action"], lue["Client"], lue["Details"]) == (
        "2026-12-20 12:00:00", "Launched a scan", "main", '{"profile": "Complet é"}')
    assert "v0cday-activity-" in reponse.headers["content-disposition"]
    trace = db.query(models.AuditLog).filter_by(event="activity.exported").one()
    assert (trace.actor_email, json.loads(trace.details_json)) == ("root@msp.example", {"filters": {"outcome": "success"}})


def test_l_export_va_au_dela_d_une_page(root, db, monkeypatch):
    monkeypatch.setattr(journal, "_EXPORT_PAGE", 2)
    tous = [noter(db, resource_id=str(n)) for n in range(5)]

    lignes, _ = exporter(root, event="scan.launched")

    assert [ligne[8] for ligne in lignes[1:]] == ["4", "3", "2", "1", "0"] and len(tous) == 5


def test_un_compte_vise_ne_devient_pas_une_formule_dans_le_tableur(root, db):
    noter(db, "session.login", resource="=cmd()@x.example", actor_email="")

    lignes, _ = exporter(root)

    assert lignes[1][7] == "'=cmd()@x.example"


# ── Une session ──────────────────────────────────────────────────────────────

def test_une_session_se_lit_meme_terminee(root, db):
    db.add(models.UserSession(id="s1", user_id=70, email="tech@msp.example", ip="203.0.113.9", started_at=MIDI,
                              last_seen_at=MIDI, expires_at=MIDI + timedelta(hours=12), ended_at=MIDI + timedelta(hours=1),
                              end_reason="signed_out"))
    db.commit()

    session = root.get("/access/sessions/s1").json()

    assert (session["email"], session["active"], session["end_reason"], session["current"]) == (
        "tech@msp.example", False, "signed_out", False)
    assert session["started_at"] == "2026-12-20T12:00:00+00:00"
    assert root.get("/access/sessions/inconnue").status_code == 404
