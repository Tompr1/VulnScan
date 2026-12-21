"""
API /osquery : un administrateur active osquery pour son client, lit et
renouvelle le secret d'inscription, exige ou non l'approbation des nouveaux
appareils, et décide de leur sort (approuver, bloquer, oublier).

Bout à bout : un appareil s'inscrit par la passerelle avec le secret que
l'API a donné, et ce que l'administrateur décide s'applique à la passerelle.
"""
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_osquery
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.core.config import settings
from app.db import models
from app.osquery.gateway import OsqueryGateway
from app.osquery.gateway_app import create_app
from app.osquery.limits import SlidingWindow
from tests.fakes import FakeClock

pytestmark = pytest.mark.integration

UUID = "4c4c4544-0042-3510-8051-b4c04f4a4d32"


class Plateforme:
    """L'API de la plateforme (une session par rôle) et la passerelle."""

    def __init__(self, session_factory, session_de):
        self._session_factory = session_factory
        self._session_de = session_de
        horloge = FakeClock()
        # La même horloge que l'API : l'historique mêle leurs événements.
        self.passerelle = OsqueryGateway(session_factory, lambda: datetime.now(timezone.utc), default_max_devices=100)
        self.agent = TestClient(create_app(self.passerelle, SlidingWindow(1000, 60, horloge.monotonic)),
                                base_url="https://testserver")

    def api(self, role="admin", ws=1) -> TestClient:
        claims = self._session_de(ws, role)
        app = FastAPI()
        install_validation_error_handler(app)
        app.include_router(routes_osquery.router)

        def test_db():
            with self._session_factory() as session:
                yield session

        app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims})
        return TestClient(app, raise_server_exceptions=False)

    def inscrire(self, reglages, secret, hote=UUID):
        return self.agent.post(f"/agent/{reglages['public_id']}/v1/enroll",
                               json={"enroll_secret": secret, "host_identifier": hote,
                                     "host_details": {"system_info": {"hostname": f"PC-{hote[:4]}"}}})


@pytest.fixture
def plateforme(session_factory, session_de, workspace, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://192.168.2.11")
    return Plateforme(session_factory, session_de)


@pytest.fixture
def admin(plateforme):
    return plateforme.api("admin")


def activer(admin, **reglages):
    reponse = admin.put("/osquery/settings", json={"enabled": True, **reglages})
    assert reponse.status_code == 200, reponse.text
    return reponse.json()


def secret(admin):
    return admin.get("/osquery/settings/enroll-secret").json()["enroll_secret"]


# ── Réglages ─────────────────────────────────────────────────────────────────

def test_un_client_sans_osquery_le_voit_non_configure(admin):
    reponse = admin.get("/osquery/settings")

    assert reponse.status_code == 200
    assert reponse.json() == {"configured": False, "enabled": False, "devices": {"pending": 0, "active": 0, "blocked": 0, "uninstalled": 0, "trashed": 0, "online": 0, "silent": 0}}


def test_activer_osquery_donne_au_client_son_adresse(admin):
    reglages = activer(admin)

    assert reglages["configured"] and reglages["enabled"] and reglages["require_approval"] is False
    assert reglages["address"] == {
        "url": f"https://192.168.2.11/agent/{reglages['public_id']}",
        "tls_hostname": "192.168.2.11",
        "path_prefix": f"/agent/{reglages['public_id']}/v1",
    }


def test_les_reglages_ne_contiennent_jamais_le_secret(admin):
    activer(admin)
    valeur = secret(admin)

    assert valeur not in admin.get("/osquery/settings").text
    assert valeur not in admin.put("/osquery/settings", json={"require_approval": True}).text


def test_chaque_client_a_sa_propre_adresse_et_son_propre_secret(plateforme):
    admin_1, admin_2 = plateforme.api("admin", 1), plateforme.api("admin", 2)

    a, b = activer(admin_1), activer(admin_2)

    assert a["public_id"] != b["public_id"]
    assert secret(admin_1) != secret(admin_2)


def test_exiger_l_approbation_se_regle_par_client(plateforme):
    admin_1, admin_2 = plateforme.api("admin", 1), plateforme.api("admin", 2)
    activer(admin_1)
    activer(admin_2)

    reponse = admin_1.put("/osquery/settings", json={"require_approval": True})

    assert reponse.json()["require_approval"] is True
    assert admin_2.get("/osquery/settings").json()["require_approval"] is False


def test_regler_l_approbation_avant_d_activer_est_refuse(admin):
    reponse = admin.put("/osquery/settings", json={"require_approval": True})

    assert reponse.status_code == 409


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_seul_un_administrateur_change_les_reglages_ou_lit_le_secret(plateforme, role):
    activer(plateforme.api("admin"))
    lecteur = plateforme.api(role)

    assert lecteur.get("/osquery/settings").status_code == 200
    assert lecteur.put("/osquery/settings", json={"require_approval": True}).status_code == 403
    assert lecteur.get("/osquery/settings/enroll-secret").status_code == 403
    assert lecteur.post("/osquery/settings/rotate-secret", json={}).status_code == 403


def test_lire_le_secret_d_un_client_sans_osquery_repond_introuvable(admin):
    assert admin.get("/osquery/settings/enroll-secret").status_code == 404


# ── Bout à bout avec la passerelle ───────────────────────────────────────────

def test_un_appareil_s_inscrit_avec_le_secret_donne_par_l_api(plateforme, admin):
    reglages = activer(admin)

    reponse = plateforme.inscrire(reglages, secret(admin))

    assert reponse.status_code == 200
    [noeud] = admin.get("/osquery/nodes").json()
    assert (noeud["host_identifier"], noeud["status"], noeud["hostname"]) == (UUID, "active", "PC-4c4c")
    assert admin.get("/osquery/settings").json()["devices"] == {"pending": 0, "active": 1, "blocked": 0, "uninstalled": 0, "trashed": 0, "online": 1, "silent": 0}


def test_le_secret_renouvele_remplace_l_ancien_apres_le_delai_de_grace(plateforme, admin):
    reglages = activer(admin)
    ancien = secret(admin)

    renouvele = admin.post("/osquery/settings/rotate-secret", json={"grace_hours": 0})

    assert renouvele.status_code == 200 and renouvele.json()["previous_secret_valid_until"] is None
    assert secret(admin) != ancien
    assert plateforme.inscrire(reglages, ancien).status_code == 401
    assert plateforme.inscrire(reglages, secret(admin)).status_code == 200


def test_l_ancien_secret_reste_valable_pendant_le_delai_demande(plateforme, admin):
    reglages = activer(admin)
    ancien = secret(admin)

    renouvele = admin.post("/osquery/settings/rotate-secret", json={"grace_hours": 24}).json()

    assert renouvele["previous_secret_valid_until"] is not None
    assert plateforme.inscrire(reglages, ancien).status_code == 200


@pytest.mark.parametrize("delai", [-1, 169])
def test_un_delai_de_grace_hors_limites_est_refuse(admin, delai):
    activer(admin)

    assert admin.post("/osquery/settings/rotate-secret", json={"grace_hours": delai}).status_code == 422


def test_desactiver_osquery_coupe_les_inscriptions(plateforme, admin):
    reglages = activer(admin)
    valeur = secret(admin)

    admin.put("/osquery/settings", json={"enabled": False})

    assert plateforme.inscrire(reglages, valeur).status_code == 404


# ── Décisions sur les appareils ──────────────────────────────────────────────

def test_un_appareil_en_attente_est_approuve(plateforme, admin):
    reglages = activer(admin, require_approval=True)
    plateforme.inscrire(reglages, secret(admin))
    [noeud] = admin.get("/osquery/nodes", params={"status": "pending"}).json()

    reponse = admin.post(f"/osquery/nodes/{noeud['id']}/approve")

    assert reponse.status_code == 200 and reponse.json()["status"] == "active"
    assert reponse.json()["decided_at"] is not None
    assert [e["kind"] for e in admin.get("/osquery/events").json()] == ["approved", "enrolled"]


def test_un_appareil_deja_actif_ne_s_approuve_pas(plateforme, admin):
    reglages = activer(admin)
    plateforme.inscrire(reglages, secret(admin))
    [noeud] = admin.get("/osquery/nodes").json()

    assert admin.post(f"/osquery/nodes/{noeud['id']}/approve").status_code == 409


def test_un_appareil_bloque_perd_sa_cle_et_ne_peut_plus_se_reinscrire(plateforme, admin, db):
    reglages = activer(admin)
    cle = plateforme.inscrire(reglages, secret(admin)).json()["node_key"]
    [noeud] = admin.get("/osquery/nodes").json()

    bloque = admin.post(f"/osquery/nodes/{noeud['id']}/block")

    assert bloque.status_code == 200 and bloque.json()["status"] == "blocked"
    assert db.get(models.OsqueryNode, noeud["id"]).node_key_hash is None  # effacée, pas seulement refusée
    assert plateforme.passerelle.authenticate(reglages["public_id"], cle, "10.0.0.5") is None
    assert plateforme.inscrire(reglages, secret(admin)).status_code == 403


def test_un_appareil_oublie_peut_se_reinscrire_comme_un_nouveau(plateforme, admin):
    reglages = activer(admin, require_approval=True)
    plateforme.inscrire(reglages, secret(admin))
    [noeud] = admin.get("/osquery/nodes").json()
    admin.post(f"/osquery/nodes/{noeud['id']}/block")

    oubli = admin.delete(f"/osquery/nodes/{noeud['id']}")
    reinscription = plateforme.inscrire(reglages, secret(admin))

    assert oubli.status_code == 200 and reinscription.status_code == 200
    [nouveau] = admin.get("/osquery/nodes").json()
    assert nouveau["enroll_count"] == 1 and nouveau["status"] == "pending"
    historique = admin.get("/osquery/events").json()
    assert [e["kind"] for e in historique] == ["enrolled", "forgotten", "blocked", "enrolled"]
    assert historique[1]["node_id"] is None and historique[1]["host_identifier"] == UUID


def test_on_n_oublie_qu_un_appareil_bloque(plateforme, admin):
    reglages = activer(admin)
    plateforme.inscrire(reglages, secret(admin))
    [noeud] = admin.get("/osquery/nodes").json()

    assert admin.delete(f"/osquery/nodes/{noeud['id']}").status_code == 409


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_seul_un_administrateur_decide_du_sort_d_un_appareil(plateforme, role):
    admin = plateforme.api("admin")
    reglages = activer(admin, require_approval=True)
    plateforme.inscrire(reglages, secret(admin))
    [noeud] = admin.get("/osquery/nodes").json()
    lecteur = plateforme.api(role)

    statuts = [lecteur.post(f"/osquery/nodes/{noeud['id']}/approve").status_code,
               lecteur.post(f"/osquery/nodes/{noeud['id']}/block").status_code,
               lecteur.delete(f"/osquery/nodes/{noeud['id']}").status_code]

    assert statuts == [403, 403, 403]
    assert lecteur.get("/osquery/nodes").json()[0]["status"] == "pending"


def test_un_administrateur_ne_decide_pas_pour_l_appareil_d_un_autre_client(plateforme):
    admin_1, admin_2 = plateforme.api("admin", 1), plateforme.api("admin", 2)
    reglages = activer(admin_1, require_approval=True)
    plateforme.inscrire(reglages, secret(admin_1))
    [noeud] = admin_1.get("/osquery/nodes").json()
    activer(admin_2)

    statuts = [admin_2.post(f"/osquery/nodes/{noeud['id']}/approve").status_code,
               admin_2.post(f"/osquery/nodes/{noeud['id']}/block").status_code,
               admin_2.delete(f"/osquery/nodes/{noeud['id']}").status_code]

    assert statuts == [404, 404, 404]
    assert admin_2.get("/osquery/nodes").json() == []
    assert admin_2.get("/osquery/events", params={"node_id": noeud["id"]}).json() == []
    assert admin_1.get("/osquery/nodes").json()[0]["status"] == "pending"
