"""Mise en place du contexte métier d'un client : son profil (CMDB ou non),
ses services critiques (des dossiers porteurs de contexte) et ses zones
réseau, dont héritent les cibles scannées qui s'y trouvent."""

from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_assets, routes_business_context
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.db import models

pytestmark = pytest.mark.integration

DOSSIER, JOB_DMZ, JOB_NOM = 60, 80, 81
HAUTE_DMZ, HAUTE_NOM = 90, 91
MAINTENANT = datetime(2026, 12, 1, tzinfo=timezone.utc)


@pytest.fixture
def parc(db, workspace):
    db.add(models.Asset(id=DOSSIER, workspace_id=1, name="Web"))
    db.flush()
    db.add_all([
        models.ScanJob(id=JOB_DMZ, workspace_id=1, target="192.168.10.20", profile_id=5, status="done",
                       created_at=MAINTENANT),
        models.ScanJob(id=JOB_NOM, workspace_id=1, target="intranet.corp.local", profile_id=5, status="done",
                       created_at=MAINTENANT),
    ])
    db.flush()
    db.add_all([
        models.Finding(id=HAUTE_DMZ, workspace_id=1, job_id=JOB_DMZ, target="192.168.10.20", plugin_id="p",
                       title="haute dmz", severity="high", fingerprint="fp-dmz", priority="P2", sla_days=7),
        models.Finding(id=HAUTE_NOM, workspace_id=1, job_id=JOB_NOM, target="intranet.corp.local", plugin_id="p",
                       title="haute nom", severity="high", fingerprint="fp-nom", priority="P2", sla_days=7),
    ])
    db.commit()


def _api(session_factory, claims):
    app = FastAPI()
    install_validation_error_handler(app)
    app.include_router(routes_business_context.router)
    app.include_router(routes_assets.router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims})
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def client(session_factory, parc, session_de):
    return _api(session_factory, session_de(1, "analyst"))


def priorite(session_factory, finding_id):
    with session_factory() as session:
        f = session.get(models.Finding, finding_id)
        return f.priority, f.sla_days


# ── Profil ────────────────────────────────────────────────────────────────────

def test_un_nouveau_client_attend_la_mise_en_place_de_son_contexte(client):
    assert client.get("/business-context/profile").json() == {
        "onboarding": "pending", "has_cmdb": None, "cmdb_tool": None, "sector": None, "regulations": [],
        "updated_at": None,
    }


def test_le_profil_d_un_client_avec_glpi_s_enregistre(client):
    reponse = client.put("/business-context/profile", json={
        "has_cmdb": True, "cmdb_tool": "glpi", "sector": "health", "regulations": ["hds", "nis2_important"],
    })

    assert reponse.status_code == 200, reponse.text
    relu = client.get("/business-context/profile").json()
    assert {k: relu[k] for k in ("onboarding", "has_cmdb", "cmdb_tool", "sector", "regulations")} == {
        "onboarding": "pending", "has_cmdb": True, "cmdb_tool": "glpi", "sector": "health",
        "regulations": ["hds", "nis2_important"],
    }
    assert relu["updated_at"] is not None


def test_seuls_les_champs_envoyes_changent(client):
    client.put("/business-context/profile", json={"sector": "finance", "regulations": ["dora"]})

    client.put("/business-context/profile", json={"onboarding": "done"})

    relu = client.get("/business-context/profile").json()
    assert (relu["onboarding"], relu["sector"], relu["regulations"]) == ("done", "finance", ["dora"])


def test_nommer_l_outil_dit_que_le_client_a_une_cmdb(client):
    assert client.put("/business-context/profile", json={"cmdb_tool": "itop"}).json()["has_cmdb"] is True


def test_dire_qu_il_n_y_a_pas_de_cmdb_oublie_l_outil(client):
    client.put("/business-context/profile", json={"cmdb_tool": "servicenow"})

    assert client.put("/business-context/profile", json={"has_cmdb": False}).json()["cmdb_tool"] is None


@pytest.mark.parametrize("corps", [
    {"has_cmdb": False, "cmdb_tool": "glpi"}, {"sector": "spatial"}, {"regulations": ["sox"]},
    {"onboarding": "fini"}, {"cmdb_tool": "excel"},
])
def test_un_profil_invalide_est_refuse(client, corps):
    assert client.put("/business-context/profile", json=corps).status_code == 422


def test_un_lecteur_voit_le_profil_sans_pouvoir_le_changer(session_factory, parc, session_de):
    lecteur = _api(session_factory, session_de(1, "viewer"))

    assert lecteur.get("/business-context/profile").status_code == 200
    assert lecteur.put("/business-context/profile", json={"onboarding": "skipped"}).status_code == 403
    assert lecteur.post("/business-context/zones", json={"name": "DMZ", "cidr": "10.0.0.0/8"}).status_code == 403
    assert lecteur.post("/business-context/services", json={"name": "ERP", "criticality": 5}).status_code == 403


# ── Zones réseau ──────────────────────────────────────────────────────────────

def test_une_zone_exposee_rend_plus_urgents_les_constats_des_cibles_qui_y_sont(client, session_factory):
    reponse = client.post("/business-context/zones", json={
        "name": "DMZ", "cidr": "192.168.10.77/24", "exposure": "internet", "environment": "production",
    })

    assert reponse.status_code == 201, reponse.text
    zone = reponse.json()
    assert (zone["name"], zone["cidr"], zone["findings_updated"]) == ("DMZ", "192.168.10.0/24", 1)
    assert zone["context"]["exposure"] == "internet"
    assert priorite(session_factory, HAUTE_DMZ) == ("P1", 2)
    assert priorite(session_factory, HAUTE_NOM) == ("P2", 7), "un nom d'hôte n'est dans aucune zone"


def test_le_contexte_d_une_zone_se_change_comme_celui_des_autres_sujets(client, session_factory):
    zone = client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24"}).json()
    assert priorite(session_factory, HAUTE_DMZ) == ("P2", 7)

    reponse = client.put(f"/business-context/zone/{zone['id']}", json={"criticality": 5})

    assert reponse.status_code == 200, reponse.text
    assert reponse.json()["subject"]["name"] == "DMZ (192.168.10.0/24)"
    assert priorite(session_factory, HAUTE_DMZ) == ("P1", 2)
    assert client.get("/business-context/zones").json()[0]["context"]["criticality"] == 5


def test_deplacer_ou_supprimer_une_zone_recalcule_les_priorites(client, session_factory):
    zone = client.post("/business-context/zones", json={
        "name": "DMZ", "cidr": "192.168.10.0/24", "exposure": "internet",
    }).json()

    deplacee = client.patch(f"/business-context/zones/{zone['id']}", json={"cidr": "192.168.20.0/24", "name": "DMZ 2"})

    assert deplacee.status_code == 200, deplacee.text
    assert (deplacee.json()["name"], deplacee.json()["cidr"]) == ("DMZ 2", "192.168.20.0/24")
    assert priorite(session_factory, HAUTE_DMZ) == ("P2", 7)
    client.patch(f"/business-context/zones/{zone['id']}", json={"cidr": "192.168.10.0/24"})
    assert priorite(session_factory, HAUTE_DMZ) == ("P1", 2)

    assert client.delete(f"/business-context/zones/{zone['id']}").json() == {"ok": True, "findings_updated": 1}
    assert priorite(session_factory, HAUTE_DMZ) == ("P2", 7)
    assert client.get("/business-context/zones").json() == []


def test_supprimer_une_zone_supprime_son_contexte(client, db):
    zone = client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24", "criticality": 4}).json()

    client.delete(f"/business-context/zones/{zone['id']}")

    assert db.query(models.BusinessContext).count() == 0


def test_deux_zones_ne_peuvent_pas_couvrir_la_meme_plage(client):
    client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24"})
    autre = client.post("/business-context/zones", json={"name": "LAN", "cidr": "10.0.0.0/8"}).json()

    assert client.post("/business-context/zones", json={"name": "bis", "cidr": "192.168.10.9/24"}).status_code == 409
    assert client.patch(f"/business-context/zones/{autre['id']}", json={"cidr": "192.168.10.0/24"}).status_code == 409


def test_la_meme_plage_chez_un_autre_client_ne_gene_pas(client, db):
    db.add(models.NetworkZone(workspace_id=2, name="DMZ voisine", cidr="192.168.10.0/24"))
    db.commit()

    assert client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24"}).status_code == 201


def test_la_reponse_decrit_la_zone_creee_ou_modifiee(client):
    client.post("/business-context/zones", json={"name": "LAN", "cidr": "10.0.0.0/8"})

    cree = client.post("/business-context/zones", json={"name": "Labo", "cidr": "172.16.0.0/12", "environment": "test"}).json()
    modifie = client.patch(f"/business-context/zones/{cree['id']}", json={"name": "Labo 2"}).json()

    assert (cree["name"], cree["context"]["environment"], modifie["name"]) == ("Labo", "test", "Labo 2")


def test_les_zones_sont_rangees_dans_l_ordre_des_adresses(client):
    for nom, plage in [("Public", "192.168.0.0/16"), ("Petit", "2.0.0.0/8"), ("V6", "2001:db8::/32"), ("Large", "10.0.0.0/8"),
                       ("Dedans", "10.1.0.0/16")]:
        client.post("/business-context/zones", json={"name": nom, "cidr": plage})

    assert [z["name"] for z in client.get("/business-context/zones").json()] == ["Petit", "Large", "Dedans", "Public", "V6"]


def test_une_zone_peut_en_contenir_une_autre(client):
    client.post("/business-context/zones", json={"name": "LAN", "cidr": "10.0.0.0/8"})

    assert client.post("/business-context/zones", json={"name": "Prod", "cidr": "10.1.0.0/16"}).status_code == 201


@pytest.mark.parametrize("corps", [
    {"name": "DMZ", "cidr": "dmz"}, {"name": "DMZ", "cidr": "300.1.1.0/24"}, {"name": "  ", "cidr": "10.0.0.0/8"},
    {"cidr": "10.0.0.0/8"}, {"name": "DMZ", "cidr": "10.0.0.0/8", "exposure": "public"},
])
def test_une_zone_invalide_est_refusee(client, corps):
    assert client.post("/business-context/zones", json=corps).status_code == 422


@pytest.mark.parametrize("corps", [{"cidr": "rien"}, {"name": " "}, {"name": None}])
def test_une_modification_de_zone_invalide_est_refusee_ou_ignoree(client, corps):
    zone = client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24"}).json()

    reponse = client.patch(f"/business-context/zones/{zone['id']}", json=corps)

    assert reponse.status_code in (200, 422)
    assert client.get("/business-context/zones").json()[0]["name"] == "DMZ"


def test_une_zone_inconnue_est_introuvable(client):
    assert client.patch("/business-context/zones/999", json={"name": "x"}).status_code == 404
    assert client.delete("/business-context/zones/999").status_code == 404
    assert client.get("/business-context/zone/999").status_code == 404


# ── Services critiques ────────────────────────────────────────────────────────

def test_un_service_critique_devient_un_dossier_porteur_de_son_contexte(client, db):
    reponse = client.post("/business-context/services", json={
        "name": " ERP ", "criticality": 5, "environment": "production", "owner": "DAF",
    })

    assert reponse.status_code == 201, reponse.text
    corps = reponse.json()
    dossier = db.get(models.Asset, corps["asset_id"])
    assert (dossier.name, dossier.owner, dossier.workspace_id) == ("ERP", "DAF", 1)
    assert corps["entries"]["manual"] | {"updated_at": None} == {
        "criticality": 5, "exposure": None, "environment": "production", "business_service": "ERP", "owner": "DAF",
        "status": "validated", "updated_at": None,
    }


def test_un_service_peut_etre_range_dans_un_dossier_et_nommer_son_service(client, db):
    reponse = client.post("/business-context/services", json={
        "name": "Paie", "criticality": 4, "parent_id": DOSSIER, "business_service": "RH",
    })

    assert reponse.status_code == 201, reponse.text
    assert db.get(models.Asset, reponse.json()["asset_id"]).parent_id == DOSSIER
    assert reponse.json()["effective"]["business_service"] == "RH"


def test_ce_qui_est_range_dans_un_service_herite_de_sa_criticite(client, session_factory, db):
    service = client.post("/business-context/services", json={"name": "Site web", "criticality": 5}).json()
    db.query(models.ScanJob).filter_by(id=JOB_NOM).update({"asset_id": service["asset_id"]})
    db.commit()

    client.put(f"/business-context/asset/{service['asset_id']}", json={"criticality": 5, "business_service": "Site web"})

    assert priorite(session_factory, HAUTE_NOM) == ("P1", 2)


@pytest.mark.parametrize("corps", [{"name": "ERP"}, {"name": "", "criticality": 5}, {"name": "ERP", "criticality": 9}])
def test_un_service_invalide_est_refuse(client, corps):
    assert client.post("/business-context/services", json=corps).status_code == 422


def test_un_service_dans_un_dossier_inconnu_est_refuse(client, db):
    assert client.post("/business-context/services", json={"name": "x", "criticality": 3, "parent_id": 999}).status_code == 404
    assert db.query(models.Asset).count() == 1


# ── Serveurs et URLs d'un service ─────────────────────────────────────────────

def cibles_du_dossier(db, dossier):
    return sorted(t.target for t in db.query(models.AssetTarget).filter_by(asset_id=dossier))


def test_les_serveurs_tapes_a_la_creation_deviennent_les_cibles_du_service(client, db):
    reponse = client.post("/business-context/services", json={
        "name": "ERP", "criticality": 5, "targets": ["192.168.3.254", "", "https://erp.corp.local/", "192.168.3.254"],
    })

    assert reponse.status_code == 201, reponse.text
    corps = reponse.json()
    assert cibles_du_dossier(db, corps["asset_id"]) == ["192.168.3.254", "https://erp.corp.local/"]
    assert (corps["targets"]["added"], corps["targets"]["elsewhere"]) == (["192.168.3.254", "https://erp.corp.local/"], [])
    services = client.get("/business-context/overview").json()["described"]
    assert [(d["name"], d["targets"]) for d in services] == [("ERP", 2)]


def test_un_service_cree_avec_un_serveur_deja_scanne_change_la_priorite_de_ses_findings(client, session_factory):
    reponse = client.post("/business-context/services", json={"name": "ERP", "criticality": 5, "targets": ["192.168.10.20"]})

    assert reponse.json()["findings_updated"] == 1
    assert priorite(session_factory, HAUTE_DMZ) == ("P1", 2)


def test_un_serveur_illisible_ou_une_plage_ne_cree_rien(client, db):
    reponse = client.post("/business-context/services", json={
        "name": "ERP", "criticality": 5, "targets": ["10.0.0.5", "serveur de paie", "10.0.0.0/24"],
    })

    assert reponse.status_code == 422
    assert reponse.json()["detail"] == ("Not a server or a URL: serveur de paie. "
                                        "A range is a network zone, not a server: 10.0.0.0/24.")
    assert (db.query(models.Asset).count(), db.query(models.AssetTarget).count()) == (1, 0)


def test_un_serveur_ajoute_a_un_service_prend_sa_criticite(client, session_factory):
    service = client.post("/business-context/services", json={"name": "ERP", "criticality": 5}).json()

    reponse = client.post(f"/business-context/services/{service['asset_id']}/targets", json={"targets": ["192.168.10.20"]})

    assert reponse.status_code == 200, reponse.text
    assert reponse.json()["findings_updated"] == 1
    assert priorite(session_factory, HAUTE_DMZ) == ("P1", 2)


def test_un_serveur_peut_garder_son_propre_contexte_dans_un_service(client, db):
    service = client.post("/business-context/services", json={
        "name": "ERP", "criticality": 5, "exposure": "internet",
    }).json()

    corps = client.post(f"/business-context/services/{service['asset_id']}/targets", json={
        "targets": ["192.168.3.254"], "context": {"criticality": 4, "exposure": "isolated"},
    }).json()

    cible = corps["ids"]["192.168.3.254"]
    effectif = client.get(f"/business-context/target/{cible}").json()["effective"]
    assert (effectif["criticality"], effectif["exposure"], effectif["business_service"]) == (4, "isolated", "ERP")
    decrits = {d["kind"]: d for d in client.get("/business-context/overview").json()["described"]}
    assert (decrits["asset"]["targets"], "targets" in decrits["target"]) == (1, False)


def test_un_serveur_deja_dans_le_service_ou_dans_un_autre_dossier_n_est_pas_duplique(client, db):
    db.query(models.ScanJob).filter_by(id=JOB_NOM).update({"asset_id": DOSSIER})
    db.commit()
    service = client.post("/business-context/services", json={
        "name": "ERP", "criticality": 5, "targets": ["10.0.0.5"],
    }).json()

    corps = client.post(f"/business-context/services/{service['asset_id']}/targets", json={
        "targets": ["10.0.0.5", "INTRANET.corp.local", "10.0.0.6"],
    }).json()

    assert (corps["added"], corps["already_here"]) == (["10.0.0.6"], ["10.0.0.5"])
    assert corps["elsewhere"] == [{"target": "intranet.corp.local", "folder_id": DOSSIER, "folder": "Web"}]
    assert cibles_du_dossier(db, service["asset_id"]) == ["10.0.0.5", "10.0.0.6"]
    assert cibles_du_dossier(db, DOSSIER) == []


def test_un_serveur_seulement_scanne_dans_le_service_y_est_enregistre_avec_son_contexte(client, db):
    db.query(models.ScanJob).filter_by(id=JOB_DMZ).update({"asset_id": DOSSIER})
    db.commit()

    corps = client.post(f"/business-context/services/{DOSSIER}/targets", json={
        "targets": ["192.168.10.20"], "context": {"criticality": 2},
    }).json()

    assert (corps["added"], corps["already_here"]) == ([], ["192.168.10.20"])
    assert cibles_du_dossier(db, DOSSIER) == ["192.168.10.20"]
    assert client.get(f"/business-context/target/{corps['ids']['192.168.10.20']}").json()["effective"]["criticality"] == 2


def test_renvoyer_un_serveur_sans_contexte_garde_celui_qu_il_a(client):
    corps = client.post(f"/business-context/services/{DOSSIER}/targets", json={
        "targets": ["10.0.0.7"], "context": {"criticality": 2},
    }).json()

    client.post(f"/business-context/services/{DOSSIER}/targets", json={"targets": ["10.0.0.7"], "context": {}})

    assert client.get(f"/business-context/target/{corps['ids']['10.0.0.7']}").json()["effective"]["criticality"] == 2


def test_sans_contexte_les_serveurs_ajoutes_n_ont_que_celui_du_service(client, db):
    client.post(f"/business-context/services/{DOSSIER}/targets", json={"targets": ["10.0.0.7"], "context": {}})

    assert db.query(models.BusinessContext).filter(models.BusinessContext.asset_target_id.is_not(None)).count() == 0


def test_ajouter_des_serveurs_a_un_dossier_inconnu_ou_sans_droit_est_refuse(client, session_factory, session_de):
    assert client.post("/business-context/services/999/targets", json={"targets": ["10.0.0.5"]}).status_code == 404
    assert client.post(f"/business-context/services/{DOSSIER}/targets", json={"targets": []}).status_code == 422
    lecteur = _api(session_factory, session_de(1, "viewer"))
    assert lecteur.post(f"/business-context/services/{DOSSIER}/targets", json={"targets": ["10.0.0.5"]}).status_code == 403


def test_les_cibles_d_un_service_comptent_celles_de_ses_sous_dossiers_et_ses_scans(client, db):
    service = client.post("/business-context/services", json={"name": "ERP", "criticality": 5, "targets": ["10.0.0.5"]}).json()
    client.post("/business-context/services", json={
        "name": "ERP base", "criticality": 5, "parent_id": service["asset_id"], "targets": ["10.0.0.6", "10.0.0.5"],
    })
    db.query(models.ScanJob).filter_by(id=JOB_DMZ).update({"asset_id": service["asset_id"]})
    db.add(models.AssetTarget(workspace_id=1, asset_id=service["asset_id"], target="192.168.10.20 "))
    db.commit()

    services = {d["name"]: d["targets"] for d in client.get("/business-context/overview").json()["described"]}

    assert services == {"ERP": 3, "ERP base": 1}


# ── Vue d'ensemble ────────────────────────────────────────────────────────────

def test_la_vue_d_ensemble_reunit_profil_zones_et_sujets_decrits(client):
    client.put("/business-context/profile", json={"has_cmdb": False, "sector": "public"})
    client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24", "exposure": "internet"})
    client.post("/business-context/zones", json={"name": "Vide", "cidr": "10.0.0.0/8"})
    service = client.post("/business-context/services", json={"name": "ERP", "criticality": 5}).json()
    client.put(f"/business-context/asset/{DOSSIER}", json={"owner": "Web team"})

    vue = client.get("/business-context/overview").json()

    assert (vue["profile"]["has_cmdb"], vue["profile"]["sector"]) == (False, "public")
    assert [(z["name"], z["context"] and z["context"]["exposure"]) for z in vue["zones"]] == [
        ("Vide", None), ("DMZ", "internet"),
    ]
    assert [(d["kind"], d["id"], d["name"], d["criticality"], d["owner"]) for d in vue["described"]] == [
        ("asset", service["asset_id"], "ERP", 5, None), ("asset", DOSSIER, "Web", None, "Web team"),
    ]
    assert [d["targets"] for d in vue["described"]] == [0, 0]


def test_la_vue_d_ensemble_ne_montre_que_ce_qu_une_personne_a_dit(client, db):
    db.add(models.BusinessContext(workspace_id=1, asset_id=DOSSIER, source="cmdb", criticality=4))
    db.commit()

    assert client.get("/business-context/overview").json()["described"] == []


# ── Cibles des assets ─────────────────────────────────────────────────────────

def test_les_cibles_d_un_asset_montrent_leur_contexte_herite(client, db):
    db.query(models.ScanJob).filter_by(id=JOB_DMZ).update({"asset_id": DOSSIER})
    db.commit()
    client.post("/business-context/zones", json={"name": "DMZ", "cidr": "192.168.10.0/24", "exposure": "internet"})
    client.put(f"/business-context/asset/{DOSSIER}", json={"criticality": 4})

    cibles = client.get(f"/assets/{DOSSIER}/targets").json()

    assert [(c["target"], c["id"], c["context"]) for c in cibles] == [("192.168.10.20", None, {
        "criticality": 4, "criticality_known": True, "exposure": "internet", "environment": None,
    })]


def test_enregistrer_une_cible_scannee_donne_l_identifiant_de_son_contexte(client, db):
    db.query(models.ScanJob).filter_by(id=JOB_DMZ).update({"asset_id": DOSSIER})
    db.commit()

    reponse = client.patch(f"/assets/{DOSSIER}/targets", json={"target": "192.168.10.20"})

    assert reponse.status_code == 200, reponse.text
    ident = reponse.json()["id"]
    assert client.get(f"/assets/{DOSSIER}/targets").json()[0]["id"] == ident
    assert client.put(f"/business-context/target/{ident}", json={"criticality": 5}).status_code == 200
