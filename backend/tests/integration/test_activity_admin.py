"""
Le journal d'activité dit ce que l'administration a changé (avant → après),
quels fichiers sont sortis de la plateforme et quelles fiches ont été lues,
sans jamais garder un mot de passe, une clé ou un jeton.
"""
import inspect
import json
from datetime import timedelta

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app import main
from app.activity.catalog import ACTIONS
from app.activity.middleware import VIEW_PERIOD
from app.activity.record import changed, some
from app.api.deps import get_db
from app.api.routes_identities import get_directory_read_model
from app.api.routes_inventory import get_inventory_read_model
from app.core.auth import sign_jwt
from app.core.config import settings
from app.core.sessions import UserSessions
from app.db import models
from app.identity.repository import SqlDirectoryReadModel
from app.inventory.repository import SqlInventoryReadModel

pytestmark = pytest.mark.integration

SECRET = "Tr3s-S3cret-Valeur!"


class Api:
    """Un compte connecté ; chaque appel rend la dernière ligne du journal."""

    def __init__(self, http, db, claims):
        self.http, self.db, self.claims = http, db, claims
        self.headers = {"Authorization": f"Bearer {sign_jwt(claims)}"}

    def appel(self, methode, chemin, attendu=200, **suite):
        self.reponse = self.http.request(methode, chemin, headers=self.headers, **suite)
        assert self.reponse.status_code == attendu, self.reponse.text
        return self.derniere()

    def lignes(self, event=None):
        self.db.expire_all()
        rows = self.db.query(models.AuditLog).order_by(models.AuditLog.id)
        return [r for r in rows if event is None or r.event == event]

    def derniere(self):
        e = self.lignes()[-1]
        return e, json.loads(e.details_json)


@pytest.fixture
def http(session_factory, workspace, monkeypatch):
    monkeypatch.setattr(main, "SessionLocal", session_factory)
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")

    def test_db():
        with session_factory() as s:
            yield s

    remplacements = {
        get_db: test_db,
        get_inventory_read_model: lambda: SqlInventoryReadModel(session_factory),
        get_directory_read_model: lambda: SqlDirectoryReadModel(session_factory),
    }
    main.app.dependency_overrides.update(remplacements)
    yield TestClient(main.app)
    for cle in remplacements:
        main.app.dependency_overrides.pop(cle, None)


def ouvrir_session(db, claims):
    user = db.get(models.User, claims["uid"])
    claims["sid"] = UserSessions(db).open(user, "203.0.113.9", None, "").id
    db.commit()
    return claims


@pytest.fixture
def api(http, db, session_de):
    return Api(http, db, ouvrir_session(db, session_de(1, "admin", email="chef@msp.example")))


@pytest.fixture
def root(http, db):
    user = models.User(email="root@msp.example", password_hash="x", is_global_admin=True)
    db.add(user)
    db.commit()
    return Api(http, db, ouvrir_session(db, {"ws": None, "uid": user.id, "sub": user.email, "role": "admin"}))


# ── Garde-fous ───────────────────────────────────────────────────────────────

def test_chaque_action_qui_a_un_objet_recoit_la_requete_pour_le_nommer():
    routes = {(m, r.path): r.endpoint for r in main.app.routes if isinstance(r, APIRoute) for m in r.methods}
    # Les rapports des sondes n'ont pas d'auteur humain : sonde et numéro suffisent.
    muettes = [cle for cle, action in ACTIONS.items()
               if action.subject and "request" not in inspect.signature(routes[cle]).parameters
               and not cle[1].startswith("/probe/v1/")]

    assert not muettes, f"Routes qui ne nomment pas leur objet : {muettes}"


def test_changed_ne_garde_que_ce_qui_differe():
    assert changed({"a": 1, "b": 2}, {"a": 1, "b": 3, "c": 4}) == {"b": {"from": 2, "to": 3}, "c": {"from": None, "to": 4}}


def test_une_longue_liste_est_resumee_et_ses_adresses_perdent_leur_mot_de_passe():
    assert some(["a", "b", "c"], limit=2) == ["a", "b", "… and 1 more"]
    assert some([f"https://jean:{SECRET}@erp.example/"]) == ["https://erp.example/"]


# ── Comptes, groupes et droits ───────────────────────────────────────────────

def test_un_changement_de_role_dit_qui_sur_quoi_avant_et_apres(root, db):
    db.add(models.User(id=70, email="tech@msp.example", password_hash="x"))
    db.commit()

    e, details = root.appel("POST", "/access/grants", 201, json={"role": "viewer", "user_id": 70, "client_id": 1})
    droit = root.reponse.json()["id"]
    assert (e.event, e.resource_id, e.resource, details) == (
        "grant.created", str(droit), "tech@msp.example → main", {"role": "viewer"})

    e, details = root.appel("PATCH", f"/access/grants/{droit}", json={"role": "admin"})
    assert (e.resource, details["changes"]) == ("tech@msp.example → main", {"role": {"from": "viewer", "to": "admin"}})

    e, details = root.appel("DELETE", f"/access/grants/{droit}")
    assert (e.event, e.resource, details) == ("grant.deleted", "tech@msp.example → main", {"role": "admin"})


def test_supprimer_un_groupe_dit_qui_perd_quel_acces(root, db):
    db.add_all([models.User(id=70, email="tech@msp.example", password_hash="x"),
                models.User(id=71, email="autre@msp.example", password_hash="x")])
    db.commit()
    root.appel("POST", "/access/user-groups", 201, json={"name": "Astreinte", "user_ids": [70]})
    groupe = root.reponse.json()["id"]

    _, details = root.appel("PATCH", f"/access/user-groups/{groupe}", json={"name": "Nuit", "user_ids": [71]})
    assert details == {"changes": {"name": {"from": "Astreinte", "to": "Nuit"}},
                       "users_added": ["autre@msp.example"], "users_removed": ["tech@msp.example"]}

    root.appel("POST", "/access/grants", 201, json={"role": "analyst", "user_group_id": groupe, "client_id": 2})
    e, details = root.appel("DELETE", f"/access/user-groups/{groupe}")
    assert (e.resource, details) == (
        "Nuit", {"access_removed": ["group Nuit → other (analyst)"], "users": ["autre@msp.example"]})


def test_un_groupe_de_clients_dit_ses_clients(root):
    e, details = root.appel("POST", "/access/client-groups", 201, json={"name": "Santé", "client_ids": [1, 2]})

    assert (e.event, e.resource, e.resource_id) == ("client_group.created", "Santé", str(root.reponse.json()["id"]))
    assert details == {"clients": ["main", "other"]}


def test_un_compte_promu_dont_le_mot_de_passe_change_ne_laisse_pas_ce_mot_de_passe(root, db):
    e, _ = root.appel("POST", "/access/users", 201, json={"email": "neuf@msp.example", "password": SECRET})
    compte = root.reponse.json()["id"]
    assert (e.resource_id, e.resource) == (str(compte), "neuf@msp.example")

    e, details = root.appel("PATCH", f"/access/users/{compte}", json={"is_global_admin": True, "password": SECRET + "2"})
    assert e.resource == "neuf@msp.example"
    assert details == {"replaced": ["password"], "changes": {"super_admin": {"from": False, "to": True}}}

    e, details = root.appel("DELETE", f"/access/users/{compte}")
    assert (e.event, e.resource, details["super_admin"]) == ("user.deleted", "neuf@msp.example", True)
    assert SECRET not in "".join(r.details_json + r.resource for r in root.lignes())


def test_une_tentative_refusee_dit_ce_qui_etait_vise(root):
    e, _ = root.appel("DELETE", f"/access/users/{root.claims['uid']}", 409)

    assert (e.event, e.outcome, e.resource) == ("user.deleted", "failed", "root@msp.example")


def test_renommer_un_client_garde_l_ancien_nom(root):
    e, details = root.appel("PATCH", "/access/clients/2", json={"name": "Globex"})

    assert (e.resource, details["changes"]) == ("other", {"name": {"from": "other", "to": "Globex"}})


def test_un_compte_cree_par_l_admin_d_un_client_dit_son_role(api):
    e, details = api.appel("POST", "/settings/users", json={"email": "n@acme.example", "password": SECRET, "role": "viewer"})
    assert (e.event, e.resource, e.workspace_name, details) == ("user.created", "n@acme.example", "main", {"role": "viewer"})

    e, details = api.appel("PUT", "/settings/users/me/password", 403,
                           json={"current_password": "faux", "new_password": SECRET})
    assert (e.outcome, e.resource, details) == ("denied", "chef@msp.example", {"reason": "wrong current password"})


# ── Réglages ─────────────────────────────────────────────────────────────────

def test_un_reglage_dit_sa_valeur_avant_et_apres(api):
    api.appel("PUT", "/settings/sla-alert", json={"enabled": True, "interval_minutes": 30})
    _, details = api.appel("PUT", "/settings/sla-alert", json={"interval_minutes": 90})

    assert details == {"changes": {"interval_minutes": {"from": 30, "to": 90}}}


def test_les_delais_disent_quelle_severite_a_bouge(api):
    politiques = [{"sev": "critical", "priority": "P1", "days": 1, "hours": 4, "escalate": True, "notify": ["@security-leads"]}]

    _, details = api.appel("PUT", "/settings/sla", json={"policies": politiques})

    assert details["changes"]["critical findings"]["from"]["days"] == 2
    assert details["changes"]["critical findings"]["to"]["days"] == 1


def test_l_allowlist_dit_les_reseaux_ajoutes(api):
    _, details = api.appel("PUT", "/settings/allowlist", json={"allowlist": "10.1.0.0/16"})

    assert details == {"changes": {"allowlist": {"from": None, "to": ["10.1.0.0/16"]}}}


@pytest.mark.parametrize("chemin, corps", [
    ("/settings/sla-alert", {"enabled": True}), ("/settings/auto-ai", {"enabled": True}),
    ("/settings/auto-report", {"enabled": True}),
])
def test_un_reglage_d_un_client_ne_devient_pas_celui_des_autres(api, http, db, session_de, chemin, corps):
    voisin = Api(http, db, ouvrir_session(db, session_de(2, "admin")))

    api.appel("PUT", chemin, json=corps)

    assert http.get(chemin, headers=api.headers).json()["enabled"] is True
    assert http.get(chemin, headers=voisin.headers).json()["enabled"] is False


# ── Secrets ──────────────────────────────────────────────────────────────────

def test_un_identifiant_de_scan_se_raconte_sans_son_secret(api):
    e, details = api.appel("POST", "/credentials", json={"name": "Admin AD", "username": "svc", "secret": SECRET})
    assert (e.resource, details) == (
        "Admin AD", {"name": "Admin AD", "kind": "ssh", "username": "svc", "signs_in_with": "password"})

    _, details = api.appel("PUT", f"/credentials/{e.resource_id}", json={"username": "svc2", "secret": SECRET + "2"})
    assert details == {"changes": {"username": {"from": "svc", "to": "svc2"}}, "replaced": ["secret"]}

    e, _ = api.appel("DELETE", f"/credentials/{e.resource_id}")
    assert (e.event, e.resource) == ("credential.deleted", "Admin AD")


def test_aucune_configuration_ne_laisse_de_secret_dans_le_journal(api, root):
    webhook = f"https://hooks.slack.com/services/{SECRET}"
    _, details = api.appel("POST", "/integrations/slack", json={"enabled": True, "config": {"url": webhook}})
    assert details == {"fields_changed": ["url"], "changes": {"enabled": {"from": None, "to": True}}}

    e, details = api.appel("POST", "/ai/providers", json={
        "provider_type": "openai_compat", "name": "Local", "model": "m", "api_key": SECRET,
        "endpoint": f"https://u:{SECRET}@ia.example/v1?key={SECRET}"})
    assert (e.resource, details["endpoint"]) == ("Local", "https://ia.example/v1?…")
    _, details = api.appel("PUT", f"/ai/providers/{e.resource_id}", json={"model": "m2", "api_key": SECRET})
    assert details == {"changes": {"model": {"from": "m", "to": "m2"}}, "replaced": ["api_key"]}

    connexion = {"name": "Tenant", "tenant_id": "11111111-1111-1111-1111-111111111111",
                 "client_id": "22222222-2222-2222-2222-222222222222", "client_secret": SECRET}
    e, _ = api.appel("POST", "/inventory/connections", 201, json=connexion)
    _, details = api.appel("PUT", f"/inventory/connections/{e.resource_id}",
                           json={"check_leaks": True, "collect_identities": True, "client_secret": SECRET})
    assert details["replaced"] == ["client_secret"] and details["changes"]["collect_identities"] == {"from": False, "to": True}

    _, details = api.appel("PUT", "/business-context/cmdb/glpi", json={
        "url": "https://glpi.example", "user_token": SECRET, "app_token": SECRET, "mapping": {"name": "Nom"}})
    assert details["replaced"] == ["user_token", "app_token"]

    _, details = root.appel("PUT", "/settings/leak-sources", json={"xposedornot_api_key": SECRET, "dehashed_key": ""})
    assert details == {"replaced": ["xposedornot_api_key"], "removed": ["dehashed_key"]}

    assert SECRET not in "".join(r.details_json + r.resource + r.action for r in api.lignes())


# ── Données d'un client ──────────────────────────────────────────────────────

def test_un_dossier_dit_ses_changements_par_noms(api):
    parent = api.appel("POST", "/assets", json={"name": "Siège"})[0].resource_id
    e, details = api.appel("POST", "/assets", json={"name": "ERP", "parent_id": int(parent)})
    assert (e.resource, details) == ("ERP", {"name": "ERP", "parent": "Siège"})

    _, details = api.appel("PATCH", f"/assets/{e.resource_id}", json={"parent_id": None, "owner": "DSI"})
    assert details == {"changes": {"owner": {"from": "", "to": "DSI"}, "parent": {"from": "Siège", "to": None}}}


def test_supprimer_un_dossier_garde_son_nom_et_ses_cibles(api, db):
    db.add_all([models.Asset(id=30, workspace_id=1, name="DMZ"),
                models.AssetTarget(workspace_id=1, asset_id=30, target="10.0.0.5")])
    db.commit()

    e, details = api.appel("PATCH", "/assets/30/targets", json={"target": "10.0.0.5", "name": "Proxy"})
    assert (e.resource, details) == ("10.0.0.5", {"folder": "DMZ", "changes": {"name": {"from": None, "to": "Proxy"}}})

    e, details = api.appel("DELETE", "/assets/30")
    assert (e.resource, details) == ("DMZ", {"targets": ["10.0.0.5"]})


def test_un_constat_ecarte_dit_lequel_et_pourquoi(api, scan):
    e, details = api.appel("POST", "/scan/suppress", json={"fingerprint": "fp", "reason": "faux positif"})

    assert (e.event, e.resource) == ("finding.suppressed", "TLS faible")
    assert details == {"justification": "faux positif", "target": "erp.acme.example", "severity": "high"}


def test_un_contexte_metier_dit_sa_valeur_avant_et_apres(api, db):
    db.add(models.Asset(id=30, workspace_id=1, name="DMZ"))
    db.commit()
    api.appel("PUT", "/business-context/asset/30", json={"criticality": 3})
    e, details = api.appel("PUT", "/business-context/asset/30", json={"criticality": 5})

    assert (e.resource_id, e.resource) == ("asset/30", "DMZ")
    assert details == {"kind": "asset", "changes": {"criticality": {"from": 3, "to": 5}}}


def test_un_import_de_cmdb_dit_le_fichier_et_ce_qu_il_contenait(api):
    e, details = api.appel("POST", "/business-context/cmdb/import",
                           files={"file": ("parc.csv", b"nom;ip\nerp;10.0.0.5\nweb;10.0.0.6\n")},
                           data={"mapping": json.dumps({"name": 0, "address": 1})})
    assert (e.event, e.resource, details["items"]) == ("cmdb.imported", "parc.csv", 2)

    e, details = api.appel("DELETE", "/business-context/cmdb")
    assert (e.event, e.resource, details) == ("cmdb.deleted", "parc.csv", {"items": 2})


def test_une_sonde_dit_son_client_et_jamais_son_jeton(root):
    e, details = root.appel("POST", "/probes", 201, json={"workspace_id": 2, "name": "pve-1"})
    assert (e.resource, details) == ("pve-1", {"client": "other"})
    jetons = [v for v in root.reponse.json()["enrollment"].values() if isinstance(v, str) and len(v) > 30]
    assert jetons and not any(j in e.details_json for j in jetons)

    _, details = root.appel("PUT", "/probes/clients/2/allowlist", json={"allowlist": "10.2.0.0/16"})
    assert details["changes"] == {"networks": {"from": None, "to": ["10.2.0.0/16"]}}

    e, _ = root.appel("DELETE", f"/probes/{e.resource_id}")
    assert (e.event, e.resource) == ("probe.deleted", "pve-1")


# ── Fichiers sortis de la plateforme ─────────────────────────────────────────

@pytest.fixture
def scan(db, workspace):
    db.add_all([
        models.ScanJob(id=40, workspace_id=1, profile_id=5, target="erp.acme.example", status="done", scan_type="external"),
        models.Finding(workspace_id=1, job_id=40, target="erp.acme.example", plugin_id="p", title="TLS faible",
                       severity="high", risk_score=7.0, fingerprint="fp"),
    ])
    db.commit()


def test_un_rapport_telecharge_dit_de_quel_scan_et_dans_quel_format(api, scan):
    for _ in range(2):
        e, details = api.appel("GET", "/reports/40/download?format=csv")

    assert len(api.lignes("report.downloaded")) == 2  # chaque téléchargement compte
    assert (e.resource_id, e.resource) == ("40", "erp.acme.example")
    assert (details["format"], details["findings"], details["template"]) == ("csv", 1, "Default")


def test_un_rapport_d_un_autre_client_est_une_tentative_journalisee(http, db, session_de, scan):
    voisin = Api(http, db, ouvrir_session(db, session_de(2, "admin")))

    e, details = voisin.appel("GET", "/reports/40/download?format=pdf", 404)

    assert (e.workspace_name, e.outcome, e.resource_id, e.resource, details) == ("other", "failed", "40", "", {"format": "pdf"})


def test_les_exports_de_cmdb_et_de_service_sont_journalises(api, db):
    db.add_all([models.Asset(id=30, workspace_id=1, name="DMZ"),
                models.AssetTarget(workspace_id=1, asset_id=30, target="10.0.0.5")])
    db.commit()

    e, details = api.appel("GET", "/business-context/cmdb/export?format=csv")
    assert (e.event, details) == ("cmdb.exported", {"format": "csv", "items": 1})

    e, details = api.appel("GET", "/business-context/services/report?format=md&service=Paie")
    assert (e.event, e.resource, details) == ("business.service_report_downloaded", "Paie", {"format": "md", "findings": 0})


# ── Fiches consultées ────────────────────────────────────────────────────────

@pytest.fixture
def fiches(db, scan):
    db.add_all([
        models.InventoryConnection(id=3, workspace_id=1, provider="intune", name="T", tenant_id="t", client_id="c", client_secret_enc=""),
        models.InventoryDevice(id=50, workspace_id=1, connection_id=3, external_id="d", name="PC-042", platform="windows",
                               user_principal_name="jean@acme.example"),
        models.DirectoryAccount(id=60, workspace_id=1, connection_id=3, external_id="a", display_name="Jean",
                                user_principal_name="jean@acme.example"),
    ])
    db.commit()


@pytest.mark.parametrize("chemin, event, numero, nom", [
    ("/scan/jobs/40", "scan.viewed", "40", "erp.acme.example"),
    ("/assets/targets/overview?target=erp.acme.example", "target.viewed", "", "erp.acme.example"),
    ("/inventory/devices/50", "device.viewed", "50", "PC-042"),
    ("/inventory/identities/60", "identity.viewed", "60", "jean@acme.example"),
])
def test_une_fiche_qui_se_rafraichit_est_notee_une_fois_par_periode(api, db, fiches, chemin, event, numero, nom):
    for _ in range(3):
        e, _ = api.appel("GET", chemin)

    assert [(r.resource_id, r.resource, r.outcome) for r in api.lignes(event)] == [(numero, nom, "success")]

    e.created_at = e.created_at - VIEW_PERIOD - timedelta(minutes=1)
    db.commit()
    api.appel("GET", chemin)
    assert len(api.lignes(event)) == 2


def test_chaque_session_et_chaque_fiche_compte_a_part(api, http, db, session_de, scan):
    db.add(models.ScanJob(id=41, workspace_id=1, profile_id=5, target="web.acme.example", status="done"))
    db.commit()
    collegue = Api(http, db, ouvrir_session(db, session_de(1, "viewer")))

    api.appel("GET", "/scan/jobs/40")
    api.appel("GET", "/scan/jobs/41")
    collegue.appel("GET", "/scan/jobs/40")

    assert [(r.actor_email, r.resource_id) for r in api.lignes("scan.viewed")] == [
        ("chef@msp.example", "40"), ("chef@msp.example", "41"), ("viewer-1@corp.local", "40")]


def test_viser_la_fiche_d_un_autre_client_est_note(http, db, session_de, scan):
    voisin = Api(http, db, ouvrir_session(db, session_de(2, "admin")))

    e, _ = voisin.appel("GET", "/scan/jobs/40", 404)

    assert (e.event, e.outcome, e.workspace_name, e.resource) == ("scan.viewed", "failed", "other", "")


def test_lire_une_fiche_sans_session_ne_remplit_pas_le_journal(http, api, scan):
    assert http.get("/scan/jobs/40").status_code == 401

    assert api.lignes() == []


def test_le_tableau_de_bord_ne_passe_pas_pour_la_consultation_d_un_scan(api, http, db, session_de, scan):
    reponse = http.get("/scan/latest-findings", headers=api.headers).json()

    assert (reponse["target"], [f["title"] for f in reponse["findings"]]) == ("erp.acme.example", ["TLS faible"])
    voisin = Api(http, db, ouvrir_session(db, session_de(2, "admin")))
    assert http.get("/scan/latest-findings", headers=voisin.headers).json() == {"target": None, "findings": []}
    assert api.lignes() == []
