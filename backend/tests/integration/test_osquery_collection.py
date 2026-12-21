"""
Collecte osquery : un appareil actif reçoit ses requêtes, envoie ses
instantanés, et l'administrateur de son client (lui seul) les lit.

Bout à bout : inscription par la passerelle avec le secret donné par l'API,
puis configuration et journaux par la passerelle, lecture par l'API.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.db import models
from app.osquery.enrollment import NodeStatus
from app.osquery.gateway import NodeIdentity
from app.osquery.gateway_app import create_app
from app.osquery.limits import SlidingWindow
from tests.fakes import FakeClock
from tests.integration.test_osquery_admin_api import UUID, Plateforme, activer, secret

pytestmark = pytest.mark.integration

MAINTENANT = datetime.now(timezone.utc)


@pytest.fixture
def plateforme(session_factory, session_de, workspace, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://192.168.2.11")
    return Plateforme(session_factory, session_de)


@pytest.fixture
def admin(plateforme):
    return plateforme.api("admin")


class Appareil:
    """Un appareil inscrit, qui parle à la passerelle avec sa clé."""

    def __init__(self, plateforme, reglages, cle):
        self.agent = plateforme.agent
        self.adresse = reglages["public_id"]
        self.cle = cle

    def config(self, adresse=None):
        return self.agent.post(f"/agent/{adresse or self.adresse}/v1/config", json={"node_key": self.cle})

    def envoyer(self, *entrees, log_type="result", adresse=None):
        return self.agent.post(f"/agent/{adresse or self.adresse}/v1/log",
                               json={"node_key": self.cle, "log_type": log_type, "data": list(entrees)})


def inscrit(plateforme, admin, **reglages) -> tuple[Appareil, dict]:
    config = activer(admin, **reglages)
    reponse = plateforme.inscrire(config, secret(admin))
    assert reponse.status_code == 200, reponse.text
    return Appareil(plateforme, config, reponse.json()["node_key"]), config


def instantane(nom, lignes, quand=None):
    quand = quand or MAINTENANT
    return {"name": nom, "action": "snapshot", "snapshot": lignes, "unixTime": int(quand.timestamp())}


def noeud_id(admin):
    return admin.get("/osquery/nodes").json()[0]["id"]


WINDOWS = [
    instantane("v0_os_version", [{"name": "Microsoft Windows 11 Pro", "version": "10.0.26100", "build": "26100",
                                  "platform": "windows", "arch": "64-bit"}]),
    instantane("v0_windows_build", [{"name": "CurrentBuild", "data": "26100"}, {"name": "UBR", "data": "2605"},
                                    {"name": "DisplayVersion", "data": "24H2"}]),
    instantane("v0_system_info", [{"hostname": "PC-COMPTA-01", "hardware_serial": "5CG1234XYZ", "hardware_vendor": "HP",
                                   "hardware_model": "EliteBook 840"}]),
    instantane("v0_disk_windows", [{"drive_letter": "C:", "protection_status": "1"}]),
    instantane("v0_programs", [{"name": "7-Zip 24.08", "version": "24.08", "publisher": "Igor Pavlov"},
                               {"name": "Google Chrome", "version": "131.0.6778.205", "publisher": "Google LLC"}]),
    instantane("v0_chrome_extensions", [{"username": "alice", "browser_type": "chrome", "name": "uBlock Origin",
                                         "identifier": "cjpalhdlnbpafiamejdnhcphjbkeiagm", "version": "1.61.0"}]),
]


# ── Configuration ────────────────────────────────────────────────────────────

def test_un_appareil_actif_recoit_les_requetes_d_inventaire(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)

    reponse = appareil.config()

    assert reponse.status_code == 200
    assert {"v0_os_version", "v0_programs", "v0_deb_packages", "v0_chrome_extensions"} <= set(reponse.json()["schedule"])


def test_un_appareil_en_attente_ne_recoit_rien_a_executer_avant_son_approbation(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin, require_approval=True)

    avant = appareil.config().json()
    admin.post(f"/osquery/nodes/{noeud_id(admin)}/approve")
    apres = appareil.config().json()

    assert avant == {"schedule": {}}
    assert "v0_os_version" in apres["schedule"]


@pytest.mark.parametrize("cle", [None, "", "cle-inventee"])
def test_une_cle_inconnue_fait_reinscrire_l_appareil(plateforme, admin, cle):
    appareil, _ = inscrit(plateforme, admin)
    appareil.cle = cle

    for reponse in (appareil.config(), appareil.envoyer(*WINDOWS)):
        assert reponse.status_code == 401 and reponse.json()["node_invalid"] is True


def test_un_appareil_bloque_ne_recoit_plus_rien_et_ne_peut_pas_revenir(plateforme, admin):
    appareil, config = inscrit(plateforme, admin)
    admin.post(f"/osquery/nodes/{noeud_id(admin)}/block")

    reponse = appareil.config()
    retour = plateforme.inscrire(config, secret(admin))

    assert reponse.status_code == 401 and reponse.json()["node_invalid"] is True
    assert retour.status_code == 403 and retour.json()["error"] == "blocked"


# ── Résultats ────────────────────────────────────────────────────────────────

def test_les_instantanes_d_un_poste_windows_sont_lisibles_par_son_administrateur(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)

    reponse = appareil.envoyer(*WINDOWS)
    fiche = admin.get(f"/osquery/nodes/{noeud_id(admin)}").json()

    assert reponse.status_code == 200 and reponse.json() == {"node_invalid": False}
    assert (fiche["os_name"], fiche["os_build"], fiche["os_release"]) == ("Microsoft Windows 11 Pro", "26100.2605", "24H2")
    assert (fiche["hostname"], fiche["hardware_serial"], fiche["hardware_model"]) == ("PC-COMPTA-01", "5CG1234XYZ", "HP EliteBook 840")
    assert fiche["disk_encryption"] == "encrypted" and fiche["encryption_rows"] == [{"drive_letter": "C:", "protection_status": "1"}]
    assert [(s["name"], s["version"]) for s in fiche["software"]] == [("7-Zip 24.08", "24.08"), ("Google Chrome", "131.0.6778.205")]
    assert [(e["browser"], e["name"], e["user"]) for e in fiche["extensions"]] == [("chrome", "uBlock Origin", "alice")]
    assert fiche["last_result_at"] is not None
    assert {s["name"]: s["row_count"] for s in fiche["snapshots"]}["v0_programs"] == 2


def test_un_nouvel_instantane_remplace_le_precedent(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)
    appareil.envoyer(instantane("v0_programs", [{"name": "Ancien", "version": "1"}], MAINTENANT - timedelta(hours=1)))

    appareil.envoyer(instantane("v0_programs", [{"name": "Nouveau", "version": "2"}]))

    assert [s["name"] for s in admin.get(f"/osquery/nodes/{noeud_id(admin)}").json()["software"]] == ["Nouveau"]


def test_un_instantane_plus_ancien_arrive_en_retard_est_ignore(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)
    appareil.envoyer(instantane("v0_programs", [{"name": "Recent", "version": "2"}]))

    appareil.envoyer(instantane("v0_programs", [{"name": "Ancien", "version": "1"}], MAINTENANT - timedelta(hours=3)))

    assert [s["name"] for s in admin.get(f"/osquery/nodes/{noeud_id(admin)}").json()["software"]] == ["Recent"]


def test_les_resultats_d_un_appareil_en_attente_ne_sont_pas_gardes(plateforme, admin, db):
    appareil, _ = inscrit(plateforme, admin, require_approval=True)

    reponse = appareil.envoyer(*WINDOWS)

    assert reponse.status_code == 200
    assert db.query(models.OsqueryResult).count() == 0


def test_une_requete_inconnue_n_est_pas_gardee(plateforme, admin, db):
    appareil, _ = inscrit(plateforme, admin)

    appareil.envoyer(instantane("SELECT * FROM users", [{"username": "root"}]))

    assert db.query(models.OsqueryResult).count() == 0


def test_la_derniere_erreur_d_osquery_s_affiche_sur_l_appareil(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)

    appareil.envoyer({"severity": "2", "message": "Error executing scheduled query v0_apps: no such table"},
                     log_type="status")

    noeud = admin.get("/osquery/nodes").json()[0]
    assert noeud["last_error"] == "Error executing scheduled query v0_apps: no such table"
    assert noeud["last_error_at"] is not None


@pytest.mark.parametrize("corps", [[1, 2], "texte"])
def test_un_journal_qui_n_est_pas_un_objet_est_refuse(plateforme, admin, corps):
    appareil, config = inscrit(plateforme, admin)

    reponse = plateforme.agent.post(f"/agent/{config['public_id']}/v1/log", json=corps)

    assert reponse.status_code == 400


# ── Segmentation ─────────────────────────────────────────────────────────────

def test_la_cle_d_un_appareil_ne_vaut_rien_a_l_adresse_d_un_autre_client(plateforme, admin, db):
    appareil, _ = inscrit(plateforme, admin)
    voisin = activer(plateforme.api("admin", ws=2))

    config = appareil.config(adresse=voisin["public_id"])
    envoi = appareil.envoyer(*WINDOWS, adresse=voisin["public_id"])

    assert config.status_code == 401 and envoi.status_code == 401
    assert db.query(models.OsqueryResult).count() == 0


def test_l_administrateur_d_un_autre_client_ne_lit_pas_l_appareil(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)
    appareil.envoyer(*WINDOWS)
    voisin = plateforme.api("admin", ws=2)
    activer(voisin)

    assert voisin.get(f"/osquery/nodes/{noeud_id(admin)}").status_code == 404
    assert voisin.get("/osquery/nodes").json() == []


def test_un_lecteur_du_client_lit_la_fiche_de_l_appareil(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)
    appareil.envoyer(*WINDOWS)

    fiche = plateforme.api("viewer").get(f"/osquery/nodes/{noeud_id(admin)}")

    assert fiche.status_code == 200 and fiche.json()["os_build"] == "26100.2605"


def test_oublier_un_appareil_efface_ce_qu_il_avait_envoye(plateforme, admin, db):
    appareil, _ = inscrit(plateforme, admin)
    appareil.envoyer(*WINDOWS)
    noeud = noeud_id(admin)
    admin.post(f"/osquery/nodes/{noeud}/block")

    reponse = admin.delete(f"/osquery/nodes/{noeud}")

    assert reponse.status_code == 200
    assert db.query(models.OsqueryResult).count() == 0


# ── Limites ──────────────────────────────────────────────────────────────────

def test_les_cles_fausses_d_une_meme_adresse_ip_sont_limitees(plateforme, admin):
    _, config = inscrit(plateforme, admin)
    horloge = FakeClock()
    agent = TestClient(create_app(plateforme.passerelle, failure_limit=SlidingWindow(3, 60, horloge.monotonic)),
                       base_url="https://testserver")

    statuts = [agent.post(f"/agent/{config['public_id']}/v1/config", json={"node_key": "faux"}).status_code
               for _ in range(4)]
    horloge.advance(61)
    apres = agent.post(f"/agent/{config['public_id']}/v1/config", json={"node_key": "faux"}).status_code

    assert statuts == [401, 401, 401, 429] and apres == 401


def test_les_requetes_d_un_meme_appareil_sont_limitees(plateforme, admin):
    appareil, config = inscrit(plateforme, admin)
    horloge = FakeClock()
    agent = TestClient(create_app(plateforme.passerelle, node_limit=SlidingWindow(2, 60, horloge.monotonic)),
                       base_url="https://testserver")

    statuts = [agent.post(f"/agent/{config['public_id']}/v1/config", json={"node_key": appareil.cle}).status_code
               for _ in range(3)]

    assert statuts == [200, 200, 429]


# ── En ligne ou silencieux ───────────────────────────────────────────────────

def test_un_appareil_qui_ne_se_manifeste_plus_devient_silencieux(plateforme, admin, db):
    inscrit(plateforme, admin)
    noeud = db.query(models.OsqueryNode).one()

    en_ligne = admin.get("/osquery/settings").json()["devices"]
    noeud.last_seen_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db.commit()
    silencieux = admin.get("/osquery/settings").json()["devices"]

    assert (en_ligne["online"], en_ligne["silent"]) == (1, 0)
    assert (silencieux["online"], silencieux["silent"]) == (0, 1)
    assert admin.get("/osquery/nodes").json()[0]["connectivity"] == "silent"


def test_le_resume_d_un_appareil_ne_reprend_rien_d_un_autre_appareil_du_client(plateforme, admin):
    premier, config = inscrit(plateforme, admin)
    second = Appareil(plateforme, config, plateforme.inscrire(config, secret(admin), hote="autre-uuid").json()["node_key"])
    second.envoyer(*WINDOWS)

    premier.envoyer(instantane("v0_kernel", [{"version": "6.8.0-51-generic"}]))

    fiches = {n["host_identifier"]: n for n in admin.get("/osquery/nodes").json()}
    assert fiches[UUID]["kernel_version"] == "6.8.0-51-generic"
    assert (fiches[UUID]["os_build"], fiches[UUID]["disk_encryption"]) == (None, None)
    assert fiches["autre-uuid"]["os_build"] == "26100.2605"


# ── Premier inventaire ───────────────────────────────────────────────────────

def rythmes(appareil):
    return {nom: e["interval"] for nom, e in appareil.config().json()["schedule"].items()}


def vieillir(db, **dates):
    db.query(models.OsqueryNode).update(dates)
    db.commit()


def test_un_nouvel_appareil_envoie_tout_a_la_minute_puis_ralentit_requete_par_requete(plateforme, admin):
    appareil, _ = inscrit(plateforme, admin)

    avant = rythmes(appareil)
    appareil.envoyer(instantane("v0_os_version", [{"name": "Windows 11", "platform": "windows"}]), instantane("v0_programs", []))
    apres = rythmes(appareil)

    assert set(avant.values()) == {60}
    # Une réponse vide est une réponse ; les requêtes d'un autre système ne sont pas attendues.
    assert (apres["v0_programs"], apres["v0_os_version"], apres["v0_deb_packages"]) == (3600, 3600, 3600)
    assert (apres["v0_disk_windows"], apres["v0_system_info"]) == (60, 60)


def test_une_requete_qui_echoue_ne_tourne_pas_chaque_minute_pour_toujours(plateforme, admin, db):
    appareil, _ = inscrit(plateforme, admin)
    vieillir(db, last_enrolled_at=datetime.now(timezone.utc) - timedelta(minutes=61))

    assert set(rythmes(appareil).values()) == {3600}


def test_un_appareil_approuve_longtemps_apres_son_inscription_envoie_aussi_son_inventaire_vite(plateforme, admin, db):
    appareil, _ = inscrit(plateforme, admin, require_approval=True)
    vieillir(db, last_enrolled_at=datetime.now(timezone.utc) - timedelta(days=3))

    admin.post(f"/osquery/nodes/{noeud_id(admin)}/approve")

    assert set(rythmes(appareil).values()) == {60}


def test_l_inventaire_d_un_autre_appareil_ne_ralentit_pas_un_nouveau(plateforme, admin):
    ancien, config = inscrit(plateforme, admin)
    ancien.envoyer(*WINDOWS)
    reponse = plateforme.inscrire(config, secret(admin), hote="99999999-0042-3510-8051-b4c04f4a4d32")

    nouveau = Appareil(plateforme, config, reponse.json()["node_key"])

    assert set(rythmes(nouveau).values()) == {60}


def test_rien_n_est_attendu_d_un_appareil_non_approuve(plateforme, admin, db):
    inscrit(plateforme, admin, require_approval=True)
    row = db.query(models.OsqueryNode).one()

    identite = NodeIdentity(row.id, row.workspace_id, row.settings_id, row.host_identifier, NodeStatus.PENDING)

    assert plateforme.passerelle.awaited_queries(identite) == frozenset()
