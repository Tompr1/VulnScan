"""
Passerelle des agents osquery : inscription des appareils, client par client.

Deux clients ont chacun leur adresse et leur secret. Le client vient
toujours de l'adresse, jamais du corps : un secret, une clé ou un
identifiant d'hôte d'un client ne vaut rien à l'adresse d'un autre.
"""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db import models
from app.osquery import keys
from app.osquery.gateway import OsqueryGateway
from app.osquery.gateway_app import create_app
from app.osquery.limits import SlidingWindow
from tests.fakes import FakeClock

pytestmark = pytest.mark.integration

ADRESSE_A, ADRESSE_B = "clientAaaaaaaaa01", "clientBbbbbbbbb02"
SECRET_A, SECRET_B = "secret-du-client-a", "secret-du-client-b"
UUID = "4C4C4544-0042-3510-8051-B4C04F4A4D32"


def details(hostname: str = "PC-COMPTA-01") -> dict:
    return {
        "system_info": {"hostname": hostname, "uuid": UUID, "hardware_serial": "5CG1234XYZ"},
        "os_version": {"name": "Microsoft Windows 11 Pro", "version": "10.0.26100", "platform": "windows"},
        "osquery_info": {"version": "5.24.1"},
    }


@pytest.fixture
def horloge():
    return FakeClock()


@pytest.fixture
def clients(db, workspace):
    """Le client 1 (adresse A) et le client 2 (adresse B), sans approbation."""
    db.add_all([
        models.OsquerySettings(id=1, workspace_id=1, public_id=ADRESSE_A, enroll_secret_hash=keys.digest(SECRET_A),
                               enroll_secret_enc="x"),
        models.OsquerySettings(id=2, workspace_id=2, public_id=ADRESSE_B, enroll_secret_hash=keys.digest(SECRET_B),
                               enroll_secret_enc="x"),
    ])
    db.commit()


@pytest.fixture
def passerelle(session_factory, horloge):
    return OsqueryGateway(session_factory, horloge.utc_now, default_max_devices=100)


@pytest.fixture
def agent(passerelle, clients, horloge):
    app = create_app(passerelle, SlidingWindow(1000, 60, horloge.monotonic))
    return TestClient(app, base_url="https://testserver")


def inscrire(agent, adresse=ADRESSE_A, secret=SECRET_A, hote=UUID, **corps):
    return agent.post(f"/agent/{adresse}/v1/enroll",
                      json={"enroll_secret": secret, "host_identifier": hote, "host_details": details(), **corps})


def noeuds(db, workspace_id=None):
    db.expire_all()
    query = db.query(models.OsqueryNode)
    if workspace_id is not None:
        query = query.filter(models.OsqueryNode.workspace_id == workspace_id)
    return query.order_by(models.OsqueryNode.id).all()


def evenements(db, workspace_id):
    db.expire_all()
    rows = db.query(models.OsqueryNodeEvent).filter(models.OsqueryNodeEvent.workspace_id == workspace_id)
    return [(e.kind, e.detail) for e in rows.order_by(models.OsqueryNodeEvent.id)]


# ── Inscription ──────────────────────────────────────────────────────────────

def test_un_appareil_s_inscrit_avec_le_secret_de_son_client_et_recoit_sa_cle(agent, db):
    reponse = inscrire(agent)

    assert reponse.status_code == 200
    assert reponse.json()["node_invalid"] is False
    [noeud] = noeuds(db)
    assert (noeud.workspace_id, noeud.settings_id, noeud.status) == (1, 1, "active")
    assert noeud.node_key_hash == keys.digest(reponse.json()["node_key"])
    assert (noeud.host_identifier, noeud.hostname, noeud.hardware_serial, noeud.os_version, noeud.osquery_version) == (
        UUID.lower(), "PC-COMPTA-01", "5CG1234XYZ", "10.0.26100", "5.24.1")
    assert evenements(db, 1) == [("enrolled", "status=active")]


def test_un_appareil_attend_l_approbation_quand_son_client_l_exige(agent, db):
    db.get(models.OsquerySettings, 1).require_approval = True
    db.commit()

    reponse = inscrire(agent)

    assert reponse.status_code == 200 and reponse.json()["node_key"]
    assert [n.status for n in noeuds(db)] == ["pending"]


def test_l_approbation_d_un_client_ne_concerne_pas_l_autre(agent, db):
    db.get(models.OsquerySettings, 1).require_approval = True
    db.commit()

    inscrire(agent, ADRESSE_B, SECRET_B)

    assert [n.status for n in noeuds(db, 2)] == ["active"]


def test_un_mauvais_secret_est_refuse_et_note(agent, db):
    reponse = inscrire(agent, secret="devine")

    assert reponse.status_code == 401
    assert reponse.json() == {"node_invalid": True, "error": "wrong_secret"}
    assert noeuds(db) == []
    assert evenements(db, 1) == [("refused", "wrong_secret")]


def test_le_secret_d_un_client_ne_vaut_rien_a_l_adresse_d_un_autre(agent, db):
    reponse = inscrire(agent, ADRESSE_B, SECRET_A)

    assert reponse.status_code == 401
    assert noeuds(db) == []
    assert evenements(db, 1) == []  # rien n'est écrit chez le client du secret
    assert evenements(db, 2) == [("refused", "wrong_secret")]


def test_le_client_ne_peut_pas_etre_choisi_par_le_corps_de_la_requete(agent, db):
    reponse = inscrire(agent, ADRESSE_A, SECRET_A, workspace_id=2, settings_id=2, public_id=ADRESSE_B)

    assert reponse.status_code == 200
    assert [(n.workspace_id, n.settings_id) for n in noeuds(db)] == [(1, 1)]


@pytest.mark.parametrize("adresse", ["inconnue00000000", "court", "avec-tiret-000000", "a" * 65])
def test_une_adresse_inconnue_ou_mal_formee_est_refusee(agent, db, adresse):
    reponse = inscrire(agent, adresse)

    assert reponse.status_code == 404 and reponse.json()["node_invalid"] is True
    assert noeuds(db) == []


def test_un_client_qui_a_coupe_osquery_n_inscrit_plus_rien(agent, db):
    db.get(models.OsquerySettings, 1).enabled = False
    db.commit()

    assert inscrire(agent).status_code == 404
    assert noeuds(db) == []


def test_un_appareil_sans_identifiant_d_hote_est_refuse(agent, db):
    reponse = inscrire(agent, hote="   ")

    assert reponse.status_code == 400 and reponse.json()["error"] == "no_identifier"
    assert evenements(db, 1) == [("refused", "no_identifier")]


def test_des_details_d_hote_incoherents_n_empechent_pas_l_inscription(agent, db):
    reponse = agent.post(f"/agent/{ADRESSE_A}/v1/enroll",
                         json={"enroll_secret": SECRET_A, "host_identifier": UUID, "host_details": [1, 2]})

    assert reponse.status_code == 200
    assert noeuds(db)[0].hostname is None


@pytest.mark.parametrize("corps", [b"pas du json", b"[1, 2]", b'"texte"'])
def test_un_corps_illisible_est_refuse(agent, corps):
    reponse = agent.post(f"/agent/{ADRESSE_A}/v1/enroll", content=corps)

    assert reponse.status_code == 400


# ── Réinscription ────────────────────────────────────────────────────────────

def test_un_appareil_qui_se_reinscrit_garde_sa_ligne_et_change_de_cle(agent, passerelle, db):
    premiere = inscrire(agent).json()["node_key"]

    seconde = inscrire(agent).json()["node_key"]

    [noeud] = noeuds(db)
    assert seconde != premiere and noeud.enroll_count == 2
    assert passerelle.authenticate(ADRESSE_A, premiere, "10.0.0.5") is None
    assert passerelle.authenticate(ADRESSE_A, seconde, "10.0.0.5").id == noeud.id
    assert [k for k, _ in evenements(db, 1)] == ["enrolled", "re_enrolled"]


def test_un_appareil_approuve_qui_se_reinscrit_attend_de_nouveau_l_approbation(agent, db):
    db.get(models.OsquerySettings, 1).require_approval = True
    db.commit()
    inscrire(agent)
    noeud = noeuds(db)[0]
    noeud.status = "active"
    db.commit()

    inscrire(agent)

    assert [n.status for n in noeuds(db)] == ["pending"]


def test_un_appareil_bloque_ne_peut_pas_se_reinscrire(agent, db):
    inscrire(agent)
    noeud = noeuds(db)[0]
    noeud.status, noeud.node_key_hash = "blocked", None
    db.commit()

    reponse = inscrire(agent)

    assert reponse.status_code == 403 and reponse.json()["error"] == "blocked"
    assert [(n.status, n.node_key_hash) for n in noeuds(db)] == [("blocked", None)]


def test_le_meme_appareil_chez_deux_clients_donne_deux_appareils_distincts(agent, db):
    inscrire(agent, ADRESSE_A, SECRET_A)
    inscrire(agent, ADRESSE_B, SECRET_B)

    assert [(n.workspace_id, n.host_identifier) for n in noeuds(db)] == [(1, UUID.lower()), (2, UUID.lower())]


# ── Limite d'appareils ───────────────────────────────────────────────────────

def test_un_nouvel_appareil_est_refuse_au_dela_de_la_limite_du_client(agent, db):
    db.get(models.OsquerySettings, 1).max_devices = 1
    db.commit()
    inscrire(agent, hote="uuid-1")

    reponse = inscrire(agent, hote="uuid-2")

    assert reponse.status_code == 403 and reponse.json()["error"] == "too_many_devices"
    assert [n.host_identifier for n in noeuds(db)] == ["uuid-1"]


def test_les_appareils_bloques_ne_comptent_pas_dans_la_limite(agent, db):
    db.get(models.OsquerySettings, 1).max_devices = 1
    db.commit()
    inscrire(agent, hote="uuid-1")
    noeuds(db)[0].status = "blocked"
    db.commit()

    assert inscrire(agent, hote="uuid-2").status_code == 200


def test_la_limite_d_un_client_ne_compte_pas_les_appareils_de_l_autre(agent, db):
    db.get(models.OsquerySettings, 1).max_devices = 1
    db.commit()
    inscrire(agent, ADRESSE_B, SECRET_B, hote="uuid-b")

    assert inscrire(agent, hote="uuid-a").status_code == 200


# ── Secret renouvelé ─────────────────────────────────────────────────────────

def test_l_ancien_secret_reste_accepte_pendant_le_delai_de_grace_seulement(agent, db, horloge):
    reglages = db.get(models.OsquerySettings, 1)
    reglages.previous_secret_hash = reglages.enroll_secret_hash
    reglages.previous_secret_expires_at = horloge.utc + timedelta(hours=1)
    reglages.enroll_secret_hash = keys.digest("nouveau-secret")
    db.commit()

    pendant = inscrire(agent, hote="uuid-1")
    horloge.advance(3600)
    apres = inscrire(agent, hote="uuid-2")

    assert pendant.status_code == 200
    assert apres.status_code == 401
    assert inscrire(agent, secret="nouveau-secret", hote="uuid-2").status_code == 200


# ── Clés des appareils ───────────────────────────────────────────────────────

def test_la_cle_d_un_appareil_ne_vaut_rien_a_l_adresse_d_un_autre_client(agent, passerelle):
    cle = inscrire(agent).json()["node_key"]

    assert passerelle.authenticate(ADRESSE_A, cle, "10.0.0.5") is not None
    assert passerelle.authenticate(ADRESSE_B, cle, "10.0.0.5") is None


def test_un_appareil_bloque_n_est_plus_reconnu(agent, passerelle, db):
    cle = inscrire(agent).json()["node_key"]
    noeuds(db)[0].status = "blocked"
    db.commit()

    assert passerelle.authenticate(ADRESSE_A, cle, "10.0.0.5") is None


def test_un_appareil_en_attente_est_reconnu_avec_son_statut(agent, passerelle, db):
    db.get(models.OsquerySettings, 1).require_approval = True
    db.commit()
    cle = inscrire(agent).json()["node_key"]

    identite = passerelle.authenticate(ADRESSE_A, cle, "10.0.0.5")

    assert (identite.workspace_id, identite.status.value) == (1, "pending")


@pytest.mark.parametrize("cle", [None, "", "inconnue"])
def test_une_cle_absente_ou_inconnue_n_est_pas_reconnue(agent, passerelle, cle):
    inscrire(agent)

    assert passerelle.authenticate(ADRESSE_A, cle, "10.0.0.5") is None


def test_un_appareil_reconnu_est_marque_vu(agent, passerelle, db, horloge):
    cle = inscrire(agent).json()["node_key"]
    horloge.advance(120)

    passerelle.authenticate(ADRESSE_A, cle, "10.0.0.9")

    noeud = noeuds(db)[0]
    assert noeud.last_seen_ip == "10.0.0.9"


# ── Protections du canal ─────────────────────────────────────────────────────

def test_l_api_des_agents_est_refusee_en_http(passerelle, clients, horloge):
    agent_http = TestClient(create_app(passerelle, SlidingWindow(10, 60, horloge.monotonic)), base_url="http://testserver")

    assert inscrire(agent_http).status_code == 403


def test_l_api_des_agents_reste_ouverte_en_http_quand_le_lab_le_demande(passerelle, clients, horloge, monkeypatch):
    monkeypatch.setattr(settings, "OSQUERY_REQUIRE_HTTPS", False)
    agent_http = TestClient(create_app(passerelle, SlidingWindow(10, 60, horloge.monotonic)), base_url="http://testserver")

    assert inscrire(agent_http).status_code == 200


def test_les_inscriptions_d_une_meme_adresse_sont_limitees(passerelle, clients, horloge, db):
    agent = TestClient(create_app(passerelle, SlidingWindow(2, 60, horloge.monotonic)), base_url="https://testserver")

    statuts = [inscrire(agent, hote=f"uuid-{i}").status_code for i in range(3)]

    assert statuts == [200, 200, 429]
    assert len(noeuds(db)) == 2


def test_un_corps_trop_gros_est_refuse_avant_d_etre_lu(agent, db):
    reponse = inscrire(agent, bourrage="x" * (9 * 1024 * 1024))

    assert reponse.status_code == 413
    assert noeuds(db) == []


def test_la_passerelle_ne_publie_pas_de_documentation(agent):
    assert [agent.get(chemin).status_code for chemin in ("/docs", "/openapi.json", "/redoc")] == [404, 404, 404]


def test_un_meme_refus_repete_n_est_note_qu_une_fois_par_heure(agent, db, horloge):
    # osquery retente sans fin l'inscription refusée d'un appareil bloqué.
    for _ in range(5):
        inscrire(agent, secret="mauvais")
    horloge.advance(30 * 60)
    inscrire(agent, secret="mauvais")
    horloge.advance(31 * 60)
    inscrire(agent, secret="mauvais")
    inscrire(agent, hote="autre-appareil", secret="mauvais")

    # la première, une heure plus tard, et celle d'un autre appareil
    assert evenements(db, 1).count(("refused", "wrong_secret")) == 3
