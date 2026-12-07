"""Suggestions de contexte métier : lues dans les scans, l'inventaire et
l'annuaire du client, appliquées d'elles-mêmes sous la criticité 4,
validées ou refusées par une personne au-delà, et tenues à jour sans
défaire ses décisions."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_business_context
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.business_context.suggestions import refresh_suggestions
from app.core.auth import require_auth
from app.core.crypto import encrypt_str
from app.db import models

pytestmark = pytest.mark.integration

SERVEURS, CONNEXION = 60, 30
DC, BASE, PUBLIC, PLAGE, HORS_DOSSIER = 80, 81, 82, 83, 84
BASE_ANCIEN = 85
HAUTE_DC = 90
PC_ADMIN, SERVEUR_INTUNE, PC = 40, 41, 42
ADMIN, LECTEUR = 50, 51
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
ADMIN_GLOBAL = {"name": "Global Administrator", "template_id": "62e90394-69f5-4237-9190-012177145e10"}
LECTURE = {"name": "Global Reader", "template_id": "f2ef992c-3afb-46b9-b7cf-a126ee74c451"}


def job(ident, target, *, asset=SERVEURS, scan_type="internal", age=0):
    return models.ScanJob(id=ident, workspace_id=1, target=target, asset_id=asset, profile_id=5, status="done",
                          scan_type=scan_type, created_at=T0 - timedelta(days=age))


def ports(ident, job_id, target, liste):
    return models.Finding(id=ident, workspace_id=1, job_id=job_id, target=target, plugin_id="net.port.discovery.v2",
                          title="Open ports", severity="info", fingerprint=f"ports-{ident}",
                          evidence=f"open_ports={liste}", sla_days=365)


@pytest.fixture
def client_parc(db, workspace):
    db.add_all([
        models.Asset(id=SERVEURS, workspace_id=1, name="Serveurs"),
        models.InventoryConnection(id=CONNEXION, workspace_id=1, name="intune", tenant_id="t", client_id="c",
                                   client_secret_enc=encrypt_str("s")),
    ])
    db.flush()
    db.add_all([
        job(DC, "10.0.0.10"),
        job(BASE_ANCIEN, "10.0.0.20", age=10),
        job(BASE, "10.0.0.20"),
        job(PUBLIC, "51.15.20.30", scan_type="external"),
        job(PLAGE, "10.0.1.0/24"),
        job(HORS_DOSSIER, "srv-dc02", asset=None),
        models.InventoryDevice(id=PC_ADMIN, workspace_id=1, connection_id=CONNEXION, external_id="d1", name="PC-IT",
                               platform="windows", os_name="Windows", user_principal_name="IT@client.fr"),
        models.InventoryDevice(id=SERVEUR_INTUNE, workspace_id=1, connection_id=CONNEXION, external_id="d2",
                               name="SRV-APP", platform="windows", os_name="Windows Server 2022"),
        models.InventoryDevice(id=PC, workspace_id=1, connection_id=CONNEXION, external_id="d3", name="PC-COMPTA",
                               platform="windows", os_name="Windows", user_principal_name="compta@client.fr"),
        models.DirectoryAccount(id=ADMIN, workspace_id=1, connection_id=CONNEXION, external_id="u1",
                                user_principal_name="it@client.fr", roles_json=json.dumps([ADMIN_GLOBAL])),
        models.DirectoryAccount(id=LECTEUR, workspace_id=1, connection_id=CONNEXION, external_id="u2",
                                user_principal_name="compta@client.fr", roles_json=json.dumps([LECTURE])),
    ])
    db.flush()
    db.add_all([
        ports(1, DC, "10.0.0.10", [53, 88, 389, 445]),
        ports(2, BASE_ANCIEN, "10.0.0.20", [22, 5432]),
        ports(3, BASE, "10.0.0.20", [22]),
        ports(4, PLAGE, "10.0.1.0/24", [88, 389]),
        ports(5, HORS_DOSSIER, "srv-dc02", [88, 389]),
        models.Finding(id=HAUTE_DC, workspace_id=1, job_id=DC, target="10.0.0.10", plugin_id="p", title="haute",
                       severity="high", fingerprint="fp-haute", priority="P2", sla_days=7),
    ])
    db.commit()


def _api(session_factory, claims):
    app = FastAPI()
    install_validation_error_handler(app)
    app.include_router(routes_business_context.router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims})
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def api(session_factory, client_parc, session_de):
    return _api(session_factory, session_de(1, "analyst"))


def suggestions(api):
    return {(i["kind"], i["name"]): i for i in api.get("/business-context/suggestions").json()["items"]}


def priorite(session_factory, finding_id=HAUTE_DC):
    with session_factory() as session:
        f = session.get(models.Finding, finding_id)
        return f.priority, f.sla_days


def decider(api, decision, *sujets):
    return api.post("/business-context/suggestions/decide",
                    json={"decision": decision, "subjects": [{"kind": k, "id": i} for k, i in sujets]})


# ── Ce qui est suggéré ────────────────────────────────────────────────────────

def test_la_lecture_du_client_suggere_ce_que_ses_scans_et_son_annuaire_revelent(api):
    resultat = api.post("/business-context/suggestions/refresh")

    assert resultat.status_code == 200, resultat.text
    assert resultat.json() == {"suggested": 4, "applied": 1, "removed": 0, "unchanged": 0, "findings_updated": 0}
    vues = suggestions(api)
    assert {cle: (s["status"], s["criticality"], s["exposure"]) for cle, s in vues.items()} == {
        ("target", "10.0.0.10"): ("suggested", 5, None),
        ("target", "51.15.20.30"): ("validated", None, "internet"),
        ("device", "PC-IT"): ("suggested", 4, None),
        ("device", "SRV-APP"): ("suggested", 4, None),
        ("account", "it@client.fr"): ("suggested", 5, None),
    }
    assert vues[("target", "10.0.0.10")]["reasons"] == [
        "Ports 88 (Kerberos), 389 (LDAP) open: looks like a domain controller.",
    ]
    assert api.get("/business-context/suggestions").json()["pending"] == 4


def test_les_ports_sont_ceux_du_dernier_scan_qui_en_a_trouve(api):
    api.post("/business-context/suggestions/refresh")

    assert ("target", "10.0.0.20") not in suggestions(api), "la base n'écoute plus sur 5432"


def test_une_plage_scannee_ou_une_cible_hors_dossier_ne_recoit_rien(api, db):
    api.post("/business-context/suggestions/refresh")

    assert {t for (k, t) in suggestions(api) if k == "target"} == {"10.0.0.10", "51.15.20.30"}
    assert {row.target for row in db.query(models.AssetTarget)} == {"10.0.0.10", "51.15.20.30"}


def test_un_appareil_retire_de_l_inventaire_ne_recoit_rien(api, db):
    db.query(models.InventoryDevice).filter_by(id=SERVEUR_INTUNE).update({"removed_at": T0})
    db.commit()

    refresh_suggestions(db, 1)

    assert ("device", "SRV-APP") not in suggestions(api)


def test_une_decision_garde_son_auteur_et_ne_compte_qu_une_fois(api, db, session_factory, session_de):
    claims = session_de(1, "analyst")
    api = _api(session_factory, claims)
    api.post("/business-context/suggestions/refresh")
    compte = suggestions(api)[("account", "it@client.fr")]

    assert decider(api, "accept", ("account", compte["id"])).json()["updated"] == 1
    assert decider(api, "accept", ("account", compte["id"])).json()["updated"] == 0
    assert suggestions(api)[("account", "it@client.fr")]["decided_by_user_id"] == claims["uid"]


def test_une_criticite_suggeree_n_agit_qu_une_fois_acceptee(api, session_factory):
    api.post("/business-context/suggestions/refresh")
    assert priorite(session_factory) == ("P2", 7)
    cible = suggestions(api)[("target", "10.0.0.10")]

    reponse = decider(api, "accept", ("target", cible["id"]))

    assert reponse.json() == {"updated": 1, "findings_updated": 1}
    assert priorite(session_factory) == ("P1", 2)
    assert suggestions(api)[("target", "10.0.0.10")]["status"] == "validated"
    assert api.get(f"/business-context/target/{cible['id']}").json()["effective"]["origins"]["criticality"]["source"] == "inferred"


def test_une_suggestion_refusee_n_agit_pas_et_peut_etre_reprise(api, session_factory):
    api.post("/business-context/suggestions/refresh")
    cible = suggestions(api)[("target", "10.0.0.10")]

    assert decider(api, "reject", ("target", cible["id"])).json() == {"updated": 1, "findings_updated": 0}
    assert suggestions(api)[("target", "10.0.0.10")]["status"] == "rejected"
    assert api.get("/business-context/suggestions").json()["pending"] == 3

    decider(api, "accept", ("target", cible["id"]))
    assert priorite(session_factory) == ("P1", 2)


def test_plusieurs_suggestions_se_decident_d_un_coup(api):
    api.post("/business-context/suggestions/refresh")
    vues = suggestions(api)

    reponse = decider(api, "accept", *[(s["kind"], s["id"]) for s in vues.values() if s["status"] == "suggested"])

    assert reponse.json()["updated"] == 4
    assert api.get("/business-context/suggestions").json()["pending"] == 0


def test_decider_ce_qui_n_est_pas_suggere_ne_change_rien(api):
    api.post("/business-context/suggestions/refresh")

    assert decider(api, "accept", ("target", 999), ("asset", SERVEURS)).json() == {"updated": 0, "findings_updated": 0}


@pytest.mark.parametrize("corps", [
    {"decision": "maybe", "subjects": [{"kind": "target", "id": 1}]},
    {"decision": "accept", "subjects": []},
    {"decision": "accept", "subjects": [{"kind": "planet", "id": 1}]},
])
def test_une_decision_mal_formee_est_refusee(api, corps):
    assert api.post("/business-context/suggestions/decide", json=corps).status_code == 422


def test_une_saisie_manuelle_de_criticite_retire_la_suggestion_de_la_file(api):
    api.post("/business-context/suggestions/refresh")
    compte = suggestions(api)[("account", "it@client.fr")]

    api.put(f"/business-context/account/{compte['id']}", json={"criticality": 3})

    assert suggestions(api)[("account", "it@client.fr")]["overridden"] is True
    assert api.get("/business-context/suggestions").json()["pending"] == 3
    assert api.get("/business-context/overview").json()["suggestions_pending"] == 3


def test_une_saisie_manuelle_sans_criticite_laisse_la_suggestion_dans_la_file(api):
    api.post("/business-context/suggestions/refresh")
    compte = suggestions(api)[("account", "it@client.fr")]

    api.put(f"/business-context/account/{compte['id']}", json={"owner": "DSI"})

    assert suggestions(api)[("account", "it@client.fr")]["overridden"] is False
    assert api.get("/business-context/suggestions").json()["pending"] == 4


def test_un_lecteur_voit_les_suggestions_sans_pouvoir_decider(session_factory, client_parc, session_de):
    lecteur = _api(session_factory, session_de(1, "viewer"))

    assert lecteur.get("/business-context/suggestions").status_code == 200
    assert lecteur.post("/business-context/suggestions/refresh").status_code == 403
    assert decider(lecteur, "accept", ("target", 1)).status_code == 403


# ── Tenue à jour ──────────────────────────────────────────────────────────────

def test_relire_sans_changement_ne_change_rien_et_garde_les_decisions(api, db):
    api.post("/business-context/suggestions/refresh")
    vues = suggestions(api)
    decider(api, "accept", ("account", vues[("account", "it@client.fr")]["id"]))
    decider(api, "reject", ("device", vues[("device", "SRV-APP")]["id"]))

    resultat = refresh_suggestions(db, 1)

    assert (resultat.suggested, resultat.applied, resultat.removed, resultat.unchanged) == (0, 0, 0, 5)
    statuts = {cle: s["status"] for cle, s in suggestions(api).items()}
    assert (statuts[("account", "it@client.fr")], statuts[("device", "SRV-APP")]) == ("validated", "rejected")


def test_quand_les_faits_changent_la_suggestion_revient_devant_une_personne(api, db):
    api.post("/business-context/suggestions/refresh")
    cible = suggestions(api)[("target", "10.0.0.10")]
    decider(api, "reject", ("target", cible["id"]))
    db.add(job(86, "10.0.0.10", age=-1))
    db.flush()
    db.add(ports(6, 86, "10.0.0.10", [22, 1433]))
    db.commit()

    resultat = refresh_suggestions(db, 1)

    assert resultat.suggested == 1
    revue = suggestions(api)[("target", "10.0.0.10")]
    assert (revue["status"], revue["criticality"], revue["decided_by_user_id"]) == ("suggested", 4, None)


def test_quand_les_faits_disparaissent_la_suggestion_aussi(api, db, session_factory):
    api.post("/business-context/suggestions/refresh")
    cible = suggestions(api)[("target", "10.0.0.10")]
    decider(api, "accept", ("target", cible["id"]))
    db.query(models.DirectoryAccount).filter_by(id=ADMIN).update({"removed_at": T0})
    db.add(job(87, "10.0.0.10", age=-1))
    db.flush()
    db.add(ports(7, 87, "10.0.0.10", [22]))
    db.commit()

    resultat = refresh_suggestions(db, 1)

    assert (resultat.removed, resultat.findings_updated) == (3, 1)  # DC, compte, et le poste de son utilisateur
    assert set(suggestions(api)) == {("target", "51.15.20.30"), ("device", "SRV-APP")}
    assert priorite(session_factory) == ("P2", 7)


def test_l_alias_d_une_cible_compte_comme_son_nom(api, db):
    db.add(models.AssetTarget(workspace_id=1, asset_id=SERVEURS, target="10.0.0.30", name="Veeam B&R"))
    db.commit()

    refresh_suggestions(db, 1)

    assert suggestions(api)[("target", "Veeam B&R (10.0.0.30)")]["criticality"] == 5


def test_les_suggestions_d_un_client_ne_touchent_pas_l_autre(api, db):
    db.add_all([
        models.Asset(id=70, workspace_id=2, name="Voisin"),
        models.ScanJob(id=88, workspace_id=2, target="10.0.0.10", asset_id=70, profile_id=6, status="done",
                       created_at=T0),
        models.ScanJob(id=89, workspace_id=2, target="51.15.9.9", asset_id=70, profile_id=6, status="done",
                       scan_type="external", created_at=T0),
    ])
    db.flush()
    db.add(models.Finding(id=8, workspace_id=2, job_id=88, target="10.0.0.10", plugin_id="net.port.discovery.v2",
                          title="p", severity="info", fingerprint="v", evidence="open_ports=[88, 389]"))
    db.commit()

    refresh_suggestions(db, 1)

    assert db.query(models.BusinessContext).filter_by(workspace_id=2).count() == 0
    assert db.query(models.AssetTarget).filter_by(asset_id=70).count() == 0
