"""
Requêtes en direct, de bout en bout : un technicien interroge les appareils
de son client par l'API, chaque appareil vient chercher sa question à la
passerelle et rend sa réponse.
"""
import csv
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_osquery, routes_osquery_live
from app.api.deps import get_db
from app.core.auth import require_auth
from app.db import models
from app.osquery import keys
from app.osquery.gateway import OsqueryGateway
from app.osquery.gateway_app import create_app
from app.osquery.limits import SlidingWindow
from app.osquery.live import delivery, service
from app.osquery.live.delivery import ACCELERATE_SECONDS, LiveDelivery
from app.osquery.live.limits import MAX_ANSWER_BYTES, MAX_ROWS
from app.osquery.live.service import MAX_OPEN, LiveQueryRetention
from tests.fakes import FakeClock

pytestmark = pytest.mark.integration

ADRESSES = {1: "clientAaaaaaaaa01", 2: "clientBbbbbbbbb02"}
# id → (client, nom, plateforme annoncée par osquery, état)
APPAREILS = {
    11: (1, "pc-compta", "windows", "active"),
    12: (1, "mac-direction", "darwin", "active"),
    13: (1, "srv-web", "ubuntu", "active"),
    14: (1, "pc-attente", "windows", "pending"),
    21: (2, "pc-voisin", "windows", "active"),
}


class Monde:
    """L'API d'un client, la passerelle et les appareils des deux clients."""

    def __init__(self, session_factory, session_de):
        self._session_factory, self._session_de = session_factory, session_de
        self.decalage = timedelta()
        self.passerelle = TestClient(create_app(
            OsqueryGateway(session_factory, self.maintenant, 100), SlidingWindow(1000, 60, FakeClock().monotonic),
            live=LiveDelivery(session_factory, self.maintenant)), base_url="https://testserver")

    def maintenant(self):
        return datetime.now(timezone.utc) + self.decalage

    def api(self, role="admin", ws=1):
        claims = self._session_de(ws, role)
        app = FastAPI()
        app.include_router(routes_osquery.router)
        app.include_router(routes_osquery_live.router)

        def test_db():
            with self._session_factory() as session:
                yield session

        app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims})
        return TestClient(app, raise_server_exceptions=False)

    def _poste(self, noeud, chemin, client=None, **corps):
        adresse = ADRESSES[client or APPAREILS[noeud][0]]
        return self.passerelle.post(f"/agent/{adresse}/v1/distributed/{chemin}", json={"node_key": f"cle-{noeud}", **corps})

    def questions(self, noeud, **k):
        reponse = self._poste(noeud, "read", **k)
        assert reponse.status_code == 200, reponse.text
        return reponse.json()["queries"]

    def lire(self, noeud, **k):
        return self._poste(noeud, "read", **k)

    def repondre(self, noeud, lignes, statuts=None, messages=None, **k):
        """``lignes`` : {nom de la question: lignes}."""
        return self._poste(noeud, "write", queries=lignes, statuses=statuts or {nom: 0 for nom in lignes},
                           messages=messages or {}, **k)


@pytest.fixture
def monde(db, workspace, session_factory, session_de, monkeypatch):
    for ws, adresse in ADRESSES.items():
        db.add(models.OsquerySettings(id=ws, workspace_id=ws, public_id=adresse, enroll_secret_hash=keys.digest(f"s{ws}"),
                                      enroll_secret_enc="x"))
    db.flush()
    for noeud, (ws, nom, plateforme, etat) in APPAREILS.items():
        db.add(models.OsqueryNode(id=noeud, workspace_id=ws, settings_id=ws, host_identifier=f"uuid-{noeud}", hostname=nom,
                                  platform=plateforme, status=etat, node_key_hash=keys.digest(f"cle-{noeud}")))
    db.commit()
    monde = Monde(session_factory, session_de)
    # L'API suit la même heure que la passerelle.
    monkeypatch.setattr(routes_osquery_live, "_live", lambda session: service.LiveQueries(session, monde.maintenant))
    return monde


def demander(api, catalog_id="uptime", **corps):
    reponse = api.post("/osquery/live/queries", json={"catalog_id": catalog_id, **corps})
    assert reponse.status_code == 200, reponse.text
    return reponse.json()


def demander_sql(api, sql, **corps):
    return api.post("/osquery/live/sql", json={"sql": sql, **corps})


def suivi(api, question):
    return api.get(f"/osquery/live/queries/{question['id']}").json()


def etats(api, question):
    return {a["name"]: a["state"] for a in suivi(api, question)["devices"]}


def en_base(db, modele):
    db.expire_all()
    return db.query(modele).order_by(modele.id).all()


# ── Le parcours ──────────────────────────────────────────────────────────────

def test_un_appareil_recoit_la_question_repond_et_sa_reponse_se_lit(monde):
    analyste = monde.api("analyst")
    question = demander(analyste, "software_by_name", value="openssl", target="linux")

    lecture = monde.lire(13).json()
    (nom, sql), = lecture["queries"].items()
    ecriture = monde.repondre(13, {nom: [{"name": "openssl", "version": "3.0.13"}]})
    resultat = suivi(analyste, question)

    assert "deb_packages" in sql and "'openssl'" in sql and sql.endswith(f"LIMIT {MAX_ROWS + 1};")
    assert lecture["accelerate"] == ACCELERATE_SECONDS and lecture["node_invalid"] is False
    assert ecriture.json() == {"node_invalid": False}
    assert resultat["rows"] == [{"node_id": 13, "device": "srv-web", "values": {"name": "openssl", "version": "3.0.13"}}]
    assert resultat["counts"] == {"answered": 1} and not resultat["open"] and resultat["row_count"] == 1
    assert resultat["title"] == "Find an application" and resultat["value"] == "openssl"


def test_toute_la_flotte_active_du_client_est_interrogee_et_elle_seule(monde):
    admin = monde.api()

    question = demander(admin)

    assert etats(admin, question) == {"pc-compta": "waiting", "mac-direction": "waiting", "srv-web": "waiting"}
    assert monde.questions(21) == {} and monde.questions(14) == {}
    assert all(len(monde.questions(n)) == 1 for n in (11, 12, 13))


@pytest.mark.parametrize("cible, noms", [
    ({"target": "windows"}, {"pc-compta"}), ({"target": "macos"}, {"mac-direction"}), ({"target": "linux"}, {"srv-web"}),
    ({"target": "devices", "node_ids": [11, 13, 13]}, {"pc-compta", "srv-web"}),
])
def test_un_groupe_ou_des_appareils_choisis_sont_interroges(monde, cible, noms):
    admin = monde.api()

    assert set(etats(admin, demander(admin, **cible))) == noms


def test_chaque_systeme_recoit_son_propre_sql(monde):
    demander(monde.api(), "disk_space")

    sql = {n: next(iter(monde.questions(n).values())) for n in (11, 12, 13)}

    assert "logical_drives" in sql[11] and "mounts" in sql[12] and "mounts" in sql[13]


def test_une_reponse_qui_arrive_pendant_la_lecture_ne_fige_pas_le_suivi(monde, monkeypatch):
    # Vu avec un vrai agent : « terminée », avec un appareil encore en attente.
    admin = monde.api()
    question = demander(admin, target="linux")
    lire_les_reponses = service.LiveQueries.answers

    def puis_l_appareil_repond(self, query):
        lues = [(reponse.status, reponse, noeud) for reponse, noeud in lire_les_reponses(self, query)]
        monde.repondre(13, {nom: [{"days": "3"}] for nom in monde.questions(13)})
        return [(reponse, noeud) for _statut, reponse, noeud in lues]

    monkeypatch.setattr(service.LiveQueries, "answers", puis_l_appareil_repond)
    pendant = suivi(admin, question)
    monkeypatch.undo()

    assert pendant["devices"][0]["state"] == "waiting" and pendant["open"] and pendant["counts"] == {"waiting": 1}


def test_un_appareil_dont_le_systeme_n_a_pas_la_requete_est_signale_et_non_interroge(monde):
    admin = monde.api()

    question = demander(admin, "windows_patches")

    assert etats(admin, question) == {"pc-compta": "waiting", "mac-direction": "unsupported", "srv-web": "unsupported"}
    assert monde.questions(13) == {}


def test_un_appareil_sans_question_ne_recoit_rien_et_n_accelere_pas(monde):
    assert monde.lire(11).json() == {"queries": {}, "node_invalid": False}


def test_la_plateforme_sait_quels_appareils_viennent_chercher_les_questions(monde):
    admin = monde.api()
    monde.questions(11)

    vus = {n["hostname"]: n["live_since"] is not None for n in admin.get("/osquery/nodes").json()}

    assert vus == {"pc-compta": True, "mac-direction": False, "srv-web": False, "pc-attente": False}


def test_la_date_de_premiere_venue_ne_change_plus(monde, db):
    monde.questions(11)
    premiere = db.get(models.OsqueryNode, 11).live_since
    monde.decalage = timedelta(hours=2)
    monde.questions(11)

    db.expire_all()
    assert db.get(models.OsqueryNode, 11).live_since == premiere


# ── Refus à la demande ───────────────────────────────────────────────────────

@pytest.mark.parametrize("corps, statut", [
    ({"catalog_id": "inconnue"}, 422),
    ({"catalog_id": "software_by_name"}, 422),
    ({"catalog_id": "connections_to_address", "value": "pas-une-ip"}, 422),
    ({"catalog_id": "uptime", "target": "devices", "node_ids": []}, 422),
    ({"catalog_id": "uptime", "target": "devices", "node_ids": [11, 21]}, 404),  # l'appareil du voisin
    ({"catalog_id": "uptime", "target": "devices", "node_ids": [11, 14]}, 404),  # en attente d'approbation
    ({"catalog_id": "windows_patches", "target": "linux"}, 422),
    ({"catalog_id": "uptime", "target": "autre"}, 422),
    ({"catalog_id": "uptime", "minutes": 4}, 422),
    ({"catalog_id": "uptime", "minutes": 7 * 24 * 60 + 1}, 422),
])
def test_une_demande_incorrecte_n_enregistre_rien(monde, db, corps, statut):
    reponse = monde.api().post("/osquery/live/queries", json=corps)

    assert reponse.status_code == statut
    assert en_base(db, models.OsqueryLiveQuery) == [] and en_base(db, models.OsqueryLiveAnswer) == []


def test_un_client_ne_garde_qu_un_nombre_limite_de_requetes_ouvertes(monde):
    admin = monde.api()
    premieres = [demander(admin, target="linux") for _ in range(MAX_OPEN)]
    refus = admin.post("/osquery/live/queries", json={"catalog_id": "uptime"})
    voisin = monde.api(ws=2).post("/osquery/live/queries", json={"catalog_id": "uptime"})

    admin.post(f"/osquery/live/queries/{premieres[0]['id']}/cancel")
    apres = admin.post("/osquery/live/queries", json={"catalog_id": "uptime"})

    assert refus.status_code == 409 and voisin.status_code == 200 and apres.status_code == 200


@pytest.mark.parametrize("duree", [timedelta(minutes=4), timedelta(days=7, seconds=1)])
def test_la_duree_d_ouverture_est_bornee_par_le_service_lui_meme(monde, db, duree):
    with pytest.raises(service.LiveQueryRefused):
        service.LiveQueries(db, monde.maintenant).ask_catalog(1, "uptime", None, service.Target(), duree, service.Author(None, "x"))


def test_une_requete_expiree_ne_compte_plus(monde):
    admin = monde.api()
    for _ in range(MAX_OPEN):
        demander(admin, minutes=5)
    monde.decalage = timedelta(minutes=6)

    assert admin.post("/osquery/live/queries", json={"catalog_id": "uptime"}).status_code == 200


def test_une_requete_dont_toutes_les_reponses_sont_arrivees_ne_compte_plus(monde):
    admin = monde.api()
    for _ in range(MAX_OPEN):
        demander(admin, target="linux")
    for _ in range(3):
        questions = monde.questions(13)
        monde.repondre(13, {nom: [] for nom in questions})

    assert admin.post("/osquery/live/queries", json={"catalog_id": "uptime"}).status_code == 200


# ── Rôles ────────────────────────────────────────────────────────────────────

def test_un_lecteur_lit_les_reponses_mais_ne_demande_ni_n_annule(monde):
    question = demander(monde.api())
    lecteur = monde.api("viewer")

    assert lecteur.get("/osquery/live/catalog").status_code == 200
    assert suivi(lecteur, question)["id"] == question["id"]
    assert lecteur.post("/osquery/live/queries", json={"catalog_id": "uptime"}).status_code == 403
    assert lecteur.post(f"/osquery/live/queries/{question['id']}/cancel").status_code == 403


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_le_sql_libre_est_reserve_aux_administrateurs(monde, db, role):
    assert demander_sql(monde.api(role), "select 1").status_code == 403
    assert en_base(db, models.OsqueryLiveQuery) == []


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_les_reponses_au_sql_libre_ne_se_lisent_que_par_un_administrateur(monde, role):
    admin = monde.api()
    question = demander_sql(admin, "select pid, cmdline from processes").json()
    autre = monde.api(role)

    chemin = f"/osquery/live/queries/{question['id']}"
    assert [q["id"] for q in admin.get("/osquery/live/queries").json()] == [question["id"]]
    assert autre.get("/osquery/live/queries").json() == []
    assert autre.get(chemin).status_code == autre.get(f"{chemin}/export").status_code == 404
    assert monde.api("analyst").post(f"{chemin}/cancel").status_code == 404


# ── SQL libre ────────────────────────────────────────────────────────────────

def test_le_sql_d_un_administrateur_n_est_envoye_qu_aux_systemes_qui_ont_ses_tables(monde):
    admin = monde.api()

    question = demander_sql(admin, "select name from deb_packages;", title="Paquets").json()

    assert question["title"] == "Paquets" and question["catalog_id"] is None
    assert etats(admin, question) == {"pc-compta": "unsupported", "mac-direction": "unsupported", "srv-web": "waiting"}
    assert list(monde.questions(13).values()) == [f"SELECT * FROM (\nselect name from deb_packages\n) LIMIT {MAX_ROWS + 1};"]


@pytest.mark.parametrize("sql", ["select * from curl", "select * from carves", "delete from users", "select 1; select 2", ""])
def test_un_sql_refuse_n_atteint_aucun_appareil(monde, db, sql):
    reponse = demander_sql(monde.api(), sql)

    assert reponse.status_code == 422 and reponse.json()["detail"]
    assert en_base(db, models.OsqueryLiveQuery) == [] and monde.questions(11) == {}


# ── Livraison aux appareils ──────────────────────────────────────────────────

def test_une_question_deja_remise_n_est_pas_remise_deux_fois_de_suite(monde):
    demander(monde.api(), target="linux")

    assert len(monde.questions(13)) == 1 and monde.questions(13) == {}


def test_un_appareil_muet_est_relance_une_seule_fois(monde):
    demander(monde.api(), target="linux", minutes=60)
    remises = []
    for _ in range(4):
        remises.append(len(monde.questions(13)))
        monde.decalage += timedelta(minutes=6)

    assert remises == [1, 1, 0, 0]


def test_une_question_expiree_n_est_plus_remise_et_se_lit_sans_reponse(monde):
    admin = monde.api()
    question = demander(admin, minutes=10)
    monde.decalage = timedelta(minutes=11)

    assert monde.questions(11) == {}
    assert set(etats(admin, question).values()) == {"no_answer"} and not suivi(admin, question)["open"]


def test_une_reponse_arrivee_juste_apres_l_expiration_est_gardee(monde):
    admin = monde.api()
    question = demander(admin, target="linux", minutes=10)
    (nom,) = monde.questions(13)
    monde.decalage = timedelta(minutes=11)

    monde.repondre(13, {nom: [{"days": "3"}]})

    assert etats(admin, question) == {"srv-web": "answered"}


def test_une_requete_annulee_n_est_plus_remise_et_ses_reponses_en_route_sont_jetees(monde):
    admin = monde.api()
    question = demander(admin)
    (nom,) = monde.questions(13)

    annulee = admin.post(f"/osquery/live/queries/{question['id']}/cancel").json()
    monde.repondre(13, {nom: [{"days": "3"}]})

    assert annulee["cancelled_at"] and not annulee["open"] and monde.questions(11) == {}
    assert suivi(admin, question)["rows"] == [] and set(etats(admin, question).values()) == {"cancelled"}


def test_annuler_une_requete_deja_finie_ne_la_change_pas(monde):
    admin = monde.api()
    question = demander(admin, minutes=5)
    monde.decalage = timedelta(minutes=6)

    assert admin.post(f"/osquery/live/queries/{question['id']}/cancel").json()["cancelled_at"] is None


@pytest.mark.parametrize("methode, suite", [("get", ""), ("get", "/export"), ("post", "/cancel")])
def test_la_requete_d_un_autre_client_est_introuvable(monde, methode, suite):
    question = demander(monde.api())
    voisin = monde.api(ws=2)

    assert getattr(voisin, methode)(f"/osquery/live/queries/{question['id']}{suite}").status_code == 404
    assert voisin.get("/osquery/live/queries").json() == []
    assert suivi(monde.api(), question)["cancelled_at"] is None


def test_un_appareil_bloque_apres_la_demande_ne_recoit_plus_rien(monde):
    admin = monde.api()
    demander(admin)
    admin.post("/osquery/nodes/13/block")

    assert monde.lire(13).status_code == 401


def test_les_questions_sont_remises_par_petits_paquets(monde):
    admin = monde.api()
    for _ in range(delivery._PER_READ + 2):
        demander(admin, target="linux")

    assert [len(monde.questions(13)) for _ in range(3)] == [delivery._PER_READ, 2, 0]


# ── Ce que les appareils renvoient ───────────────────────────────────────────

def test_un_appareil_ne_repond_pas_a_la_place_d_un_autre(monde):
    admin = monde.api()
    question = demander(admin)
    demander(monde.api(ws=2))
    (nom_13,), (nom_21,) = monde.questions(13), monde.questions(21)

    monde.repondre(12, {nom_13: [{"faux": "1"}]})
    monde.repondre(21, {nom_13: [{"faux": "1"}]})
    monde.repondre(13, {nom_21: [{"faux": "1"}]})

    assert suivi(admin, question)["rows"] == [] and etats(admin, question)["srv-web"] == "sent"


def test_une_reponse_a_une_question_jamais_remise_est_ignoree(monde, db):
    admin = monde.api()
    question = demander(admin, target="linux")
    (reponse,) = en_base(db, models.OsqueryLiveAnswer)

    monde.repondre(13, {f"v0live_{reponse.id}": [{"faux": "1"}]})

    assert suivi(admin, question)["rows"] == []


def test_seule_la_premiere_reponse_compte(monde):
    admin = monde.api()
    question = demander(admin, target="linux")
    (nom,) = monde.questions(13)

    monde.repondre(13, {nom: [{"days": "3"}]})
    monde.repondre(13, {nom: [{"days": "99"}]})

    assert [ligne["values"] for ligne in suivi(admin, question)["rows"]] == [{"days": "3"}]


def test_une_erreur_de_l_appareil_est_rapportee_avec_son_message(monde):
    admin = monde.api()
    question = demander(admin, target="linux")
    (nom,) = monde.questions(13)

    monde.repondre(13, {}, statuts={nom: 1}, messages={nom: "no such table: uptime\x00"})
    (appareil,) = suivi(admin, question)["devices"]

    assert appareil["state"] == "failed" and appareil["error"] == "no such table: uptime"


def test_trop_de_lignes_sont_coupees_et_signalees(monde):
    admin = monde.api()
    question = demander(admin, target="linux")
    (nom,) = monde.questions(13)

    monde.repondre(13, {nom: [{"n": str(i)} for i in range(MAX_ROWS + 1)]})
    (appareil,) = suivi(admin, question)["devices"]

    assert appareil["row_count"] == MAX_ROWS and appareil["truncated"]


def test_une_reponse_trop_lourde_est_coupee(monde, db):
    demander(monde.api(), target="linux")
    (nom,) = monde.questions(13)

    monde.repondre(13, {nom: [{f"c{c}": "x" * 1000 for c in range(5)} for _ in range(400)]})
    (reponse,) = en_base(db, models.OsqueryLiveAnswer)

    assert reponse.truncated and 100 < reponse.row_count < 400 and len(reponse.rows_json) <= MAX_ANSWER_BYTES * 1.01


@pytest.mark.parametrize("corps", [
    {}, {"queries": []}, {"queries": {"v0live_1": "texte"}, "statuses": []}, {"queries": {"v0live_1": [1, None, "x"]}},
    {"queries": {"v0live_1": {"a": 1}}}, {"queries": {"v0live_1": 5}}, {"queries": {"v0live_1": [{"a": {"b": [1]}}]}},
    {"queries": {"autre": [{"a": "b"}], "v0live_x": [], "v0live_99999999999": []}}, {"statuses": {"v0live_999999999": 0}},
])
def test_un_corps_inattendu_ne_casse_rien(monde, corps):
    demander(monde.api(), target="linux")
    monde.questions(13)

    assert monde._poste(13, "write", **corps).status_code == 200


def test_un_numero_de_question_impossible_est_ecarte_avant_la_base():
    # PostgreSQL refuserait un entier de plus de 4 octets.
    assert delivery.read_answers({"queries": {"v0live_99999999999": [], "v0live_7": []}}) == [delivery.Answer(7, [], False, None)]


def test_un_appareil_remis_en_attente_d_approbation_ne_lit_ni_ne_repond(monde, db):
    admin = monde.api()
    question = demander(admin, target="linux")
    demander(admin, target="linux")
    (nom, _) = monde.questions(13)
    demander(admin, target="linux")
    db.query(models.OsqueryNode).filter_by(id=13).update({"status": "pending"})
    db.commit()

    assert monde.questions(13) == {}
    monde.repondre(13, {nom: [{"days": "3"}]})
    assert suivi(admin, question)["rows"] == []


def test_la_cle_d_un_appareil_ne_vaut_rien_a_l_adresse_d_un_autre_client(monde):
    demander(monde.api())

    assert monde.lire(13, client=2).status_code == 401
    assert monde.repondre(13, {"v0live_1": []}, client=2).status_code == 401


# ── Export ───────────────────────────────────────────────────────────────────

def test_l_export_reprend_toutes_les_lignes_sans_formule_active(monde):
    admin = monde.api()
    question = demander(admin)
    for noeud, ligne in ((11, {"name": "=cmd|'/c calc'!A1"}), (13, {"name": "openssl", "version": "3"})):
        (nom,) = monde.questions(noeud)
        monde.repondre(noeud, {nom: [ligne]})

    reponse = admin.get(f"/osquery/live/queries/{question['id']}/export")
    lignes = list(csv.reader(io.StringIO(reponse.content.decode("utf-8-sig")), delimiter=";"))

    assert lignes == [["device", "name", "version"], ["pc-compta", "'=cmd|'/c calc'!A1", ""], ["srv-web", "openssl", "3"]]
    assert "attachment" in reponse.headers["content-disposition"] and ".csv" in reponse.headers["content-disposition"]


# ── Durée de conservation, oubli d'un appareil ───────────────────────────────

def test_les_requetes_anciennes_sont_supprimees_avec_leurs_reponses(monde, db, session_factory):
    admin = monde.api()
    ancienne = demander(admin, minutes=5)
    monde.decalage = timedelta(days=31)
    recente = demander(admin)
    retention = LiveQueryRetention(session_factory, monde.maintenant, keep_days=30)

    supprimees = (retention.run_if_due(), retention.run_if_due())

    assert supprimees == (1, 0)
    assert [q.id for q in en_base(db, models.OsqueryLiveQuery)] == [recente["id"]] != [ancienne["id"]]
    assert {r.query_id for r in en_base(db, models.OsqueryLiveAnswer)} == {recente["id"]}


def test_les_reponses_sont_gardees_toute_la_duree_et_le_menage_ne_passe_qu_une_fois_par_jour(monde, db, session_factory):
    demander(monde.api(), minutes=5)
    retention = LiveQueryRetention(session_factory, monde.maintenant, keep_days=30)
    supprimees = []
    for jours in (29.5, 30.2, 30.6):
        monde.decalage = timedelta(days=jours)
        supprimees.append(retention.run_if_due())

    assert supprimees == [0, 0, 1]


def test_sans_duree_de_conservation_rien_n_est_supprime(monde, db, session_factory):
    demander(monde.api(), minutes=5)
    monde.decalage = timedelta(days=4000)

    assert LiveQueryRetention(session_factory, monde.maintenant, keep_days=0).run_if_due() == 0
    assert len(en_base(db, models.OsqueryLiveQuery)) == 1


def test_oublier_un_appareil_supprime_ses_reponses(monde, db):
    admin = monde.api()
    question = demander(admin)
    admin.post("/osquery/nodes/13/block")

    assert admin.delete("/osquery/nodes/13").status_code == 200
    assert {r.node_id for r in en_base(db, models.OsqueryLiveAnswer)} == {11, 12}
    assert "srv-web" not in etats(admin, question)
