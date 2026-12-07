"""Import de la CMDB d'un client : aperçu, import, contexte donné aux cibles
et appareils reconnus, rapprochement des deux côtés, réimport et oubli."""

import io
import json
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import Workbook

from app.api import routes_business_context
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.business_context.refresh import refresh_after_job
from app.core.auth import require_auth
from app.core.crypto import encrypt_str
from app.db import models

pytestmark = pytest.mark.integration

SERVEURS, AUTRE_DOSSIER, CONNEXION = 60, 61, 30
JOB_DC, JOB_WEB, JOB_PLAGE = 80, 81, 82
HAUTE_DC = 90
CIBLE_HORS_CMDB = 70
PC = 40
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)

EXPORT_GLPI = (
    "Nom;Adresse IP;Criticité;Environnement;Service;Responsable;Numéro de série\n"
    "SRV-DC01;10.0.0.10;Très haute;Production;Annuaire;DSI;\n"
    "SRV-WEB;;Moyenne;Recette;Site web;;\n"
    "PC-COMPTA;;Faible;;;;SN-42\n"
    "SRV-BACKUP;10.0.0.99;Critique;;;;\n"
    ";;Haute;;;;\n"
).encode("cp1252")
COLONNES_GLPI = {"name": 0, "address": 1, "criticality": 2, "environment": 3, "business_service": 4, "owner": 5,
                 "serial": 6, "exposure": None}


@pytest.fixture
def parc(db, workspace):
    db.add_all([
        models.Asset(id=SERVEURS, workspace_id=1, name="Serveurs"),
        models.Asset(id=AUTRE_DOSSIER, workspace_id=1, name="Autre"),
        models.InventoryConnection(id=CONNEXION, workspace_id=1, name="intune", tenant_id="t", client_id="c",
                                   client_secret_enc=encrypt_str("s")),
    ])
    db.flush()
    db.add_all([
        models.ScanJob(id=JOB_DC, workspace_id=1, target="10.0.0.10", asset_id=SERVEURS, profile_id=5,
                       status="done", created_at=T0),
        models.ScanJob(id=JOB_WEB, workspace_id=1, target="srv-web.corp.local", asset_id=SERVEURS, profile_id=5,
                       status="done", created_at=T0),
        models.ScanJob(id=JOB_PLAGE, workspace_id=1, target="10.0.0.0/24", asset_id=SERVEURS, profile_id=5,
                       status="done", created_at=T0),
        models.AssetTarget(id=CIBLE_HORS_CMDB, workspace_id=1, asset_id=SERVEURS, target="10.0.0.20"),
        models.InventoryDevice(id=PC, workspace_id=1, connection_id=CONNEXION, external_id="d1", name="LAPTOP-7",
                               platform="windows", os_name="Windows", serial_number="SN-42"),
    ])
    db.flush()
    db.add(models.Finding(id=HAUTE_DC, workspace_id=1, job_id=JOB_DC, target="10.0.0.10", plugin_id="p",
                          title="haute", severity="high", fingerprint="fp", priority="P2", sla_days=7))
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
def api(session_factory, parc, session_de):
    return _api(session_factory, session_de(1, "analyst"))


def envoyer(api, chemin, contenu=EXPORT_GLPI, nom="glpi.csv", **champs):
    data = {k: json.dumps(v) if isinstance(v, dict) else v for k, v in champs.items()}
    return api.post(chemin, files={"file": (nom, contenu)}, data=data)


def importer(api, contenu=EXPORT_GLPI, nom="glpi.csv", colonnes=COLONNES_GLPI, **champs):
    return envoyer(api, "/business-context/cmdb/import", contenu, nom, mapping=colonnes, **champs)


def priorite(session_factory, finding_id=HAUTE_DC):
    with session_factory() as session:
        f = session.get(models.Finding, finding_id)
        return f.priority, f.sla_days


def contexte_cible(api, db, target):
    ident = db.query(models.AssetTarget).filter_by(target=target).one().id
    return api.get(f"/business-context/target/{ident}").json()


# ── Aperçu ────────────────────────────────────────────────────────────────────

def test_l_apercu_devine_les_colonnes_et_lit_les_premiers_elements_sans_rien_garder(api, db):
    reponse = envoyer(api, "/business-context/cmdb/preview")

    assert reponse.status_code == 200, reponse.text
    apercu = reponse.json()
    assert (apercu["file_name"], apercu["rows"], apercu["scale"], apercu["can_import"]) == ("glpi.csv", 5, "ascending", True)
    assert apercu["mapping"] == COLONNES_GLPI
    assert apercu["preview"][0] == {
        "row": 1, "name": "SRV-DC01", "addresses": ["10.0.0.10"], "serial": None, "criticality": 5, "exposure": None,
        "environment": "production", "business_service": "Annuaire", "owner": "DSI", "problems": [],
    }
    assert len(apercu["preview"]) == 4
    assert db.query(models.CmdbItem).count() == 0


def test_l_apercu_relit_avec_la_correspondance_et_l_echelle_choisies(api):
    apercu = envoyer(api, "/business-context/cmdb/preview", mapping={"name": 0, "criticality": 2},
                     scale="descending").json()

    assert apercu["mapping"]["address"] is None
    assert [(p["name"], p["criticality"], p["addresses"]) for p in apercu["preview"][:2]] == [
        ("SRV-DC01", 5, []), ("SRV-WEB", 3, []),
    ]


def test_l_apercu_d_un_export_servicenow_en_excel_devine_l_echelle_inversee(api):
    classeur = Workbook()
    for ligne in (["name", "ip_address", "business_criticality"], ["erp01", "10.0.0.5", "1 - most critical"],
                  ["intranet", "10.0.0.6", "3 - less critical"], ["kiosk", "10.0.0.7", "4"]):
        classeur.active.append(ligne)
    tampon = io.BytesIO()
    classeur.save(tampon)

    apercu = envoyer(api, "/business-context/cmdb/preview", tampon.getvalue(), "cmdb_ci.xlsx").json()

    assert apercu["scale"] == "descending"
    assert [p["criticality"] for p in apercu["preview"]] == [5, 3, 2]


# ── Import ────────────────────────────────────────────────────────────────────

def test_l_import_donne_leur_contexte_aux_cibles_et_appareils_reconnus(api, db, session_factory):
    reponse = importer(api)

    assert reponse.status_code == 200, reponse.text
    corps = reponse.json()
    assert {k: corps[k] for k in ("items", "matched_items", "written", "removed", "findings_updated")} == {
        "items": 4, "matched_items": 3, "written": 3, "removed": 0, "findings_updated": 1,
    }
    assert (corps["import"]["file_name"], corps["import"]["rows"], corps["import"]["skipped_count"]) == ("glpi.csv", 5, 1)
    assert priorite(session_factory) == ("P1", 2)
    dc = contexte_cible(api, db, "10.0.0.10")
    assert dc["entries"]["cmdb"]["criticality"] == 5
    assert dc["effective"]["business_service"] == "Annuaire"
    assert contexte_cible(api, db, "srv-web.corp.local")["effective"]["environment"] == "staging"
    assert api.get(f"/business-context/device/{PC}").json()["effective"]["criticality"] == 2
    assert api.get("/business-context/profile").json()["has_cmdb"] is True


def test_une_saisie_manuelle_l_emporte_sur_la_cmdb(api, db, session_factory):
    importer(api)
    ident = db.query(models.AssetTarget).filter_by(target="10.0.0.10").one().id

    api.put(f"/business-context/target/{ident}", json={"criticality": 2})

    assert api.get(f"/business-context/target/{ident}").json()["effective"]["criticality"] == 2
    assert priorite(session_factory) == ("P3", 30)


def test_le_rapprochement_montre_les_deux_cotes(api):
    importer(api)

    vue = api.get("/business-context/cmdb").json()

    assert vue["counts"] == {"items": 4, "matched": 3, "never_scanned": 1, "not_in_cmdb": 1}
    elements = {e["name"]: e for e in vue["items"]}
    assert elements["SRV-BACKUP"]["matches"] == []
    assert [(m["kind"], m["name"], m["folder"]) for m in elements["SRV-DC01"]["matches"]] == [
        ("target", "10.0.0.10", "Serveurs"),
    ]
    assert [(m["kind"], m["name"]) for m in elements["PC-COMPTA"]["matches"]] == [("device", "LAPTOP-7")]
    assert [(m["kind"], m["id"], m["name"], m["folder"]) for m in vue["not_in_cmdb"]] == [
        ("target", CIBLE_HORS_CMDB, "10.0.0.20", "Serveurs"),
    ]


def test_sans_import_le_rapprochement_est_vide(api):
    assert api.get("/business-context/cmdb").json() == {
        "import": None, "items": [], "counts": {"items": 0, "matched": 0, "never_scanned": 0, "not_in_cmdb": 0},
        "not_in_cmdb": [],
    }


def test_un_reimport_remplace_le_precedent(api, session_factory):
    importer(api)

    reponse = importer(api, "Nom;IP\nSRV-WEB;\n".encode(), colonnes={"name": 0, "address": 1})

    corps = reponse.json()
    assert (corps["items"], corps["removed"], corps["findings_updated"]) == (1, 3, 1)
    assert priorite(session_factory) == ("P2", 7)
    assert [e["name"] for e in api.get("/business-context/cmdb").json()["items"]] == ["SRV-WEB"]


def test_oublier_l_import_retire_ce_qu_il_avait_donne(api, db, session_factory):
    importer(api)

    reponse = api.delete("/business-context/cmdb")

    assert (reponse.json()["removed"], reponse.json()["findings_updated"]) == (3, 1)
    assert priorite(session_factory) == ("P2", 7)
    assert db.query(models.CmdbItem).count() == 0
    assert api.get("/business-context/cmdb").json()["import"] is None


def test_un_element_jamais_scanne_peut_devenir_une_cible_d_un_dossier(api, db):
    importer(api)
    sauvegarde = next(e for e in api.get("/business-context/cmdb").json()["items"] if e["name"] == "SRV-BACKUP")

    reponse = api.post("/business-context/cmdb/add-targets", json={"item_ids": [sauvegarde["id"]], "asset_id": AUTRE_DOSSIER})

    assert reponse.status_code == 200, reponse.text
    assert (reponse.json()["added"], reponse.json()["written"]) == (1, 1)
    assert contexte_cible(api, db, "10.0.0.99")["effective"]["criticality"] == 5
    assert api.post("/business-context/cmdb/add-targets",
                    json={"item_ids": [sauvegarde["id"]], "asset_id": AUTRE_DOSSIER}).json()["added"] == 0


def test_ajouter_dans_un_dossier_inconnu_est_refuse(api):
    importer(api)

    assert api.post("/business-context/cmdb/add-targets", json={"item_ids": [1], "asset_id": 999}).status_code == 404


def test_une_cible_scannee_apres_l_import_recoit_son_contexte_en_fin_de_job(api, db, session_factory):
    importer(api)
    db.add(models.ScanJob(id=83, workspace_id=1, target="10.0.0.99", asset_id=AUTRE_DOSSIER, profile_id=5,
                          status="done", created_at=T0))
    db.commit()

    refresh_after_job(session_factory, 1)

    assert contexte_cible(api, db, "10.0.0.99")["entries"]["cmdb"]["criticality"] == 5


def test_un_appareil_retire_de_l_inventaire_n_est_plus_reconnu(api, db):
    db.get(models.InventoryDevice, PC).removed_at = T0
    db.commit()

    importer(api)

    jamais = [e["name"] for e in api.get("/business-context/cmdb").json()["items"] if not e["matches"]]
    assert jamais == ["PC-COMPTA", "SRV-BACKUP"]


def test_un_element_sans_contexte_ne_cree_pas_de_cible(api, db):
    importer(api, "Nom\nsrv-web\n".encode(), colonnes={"name": 0})

    assert {t.target for t in db.query(models.AssetTarget)} == {"10.0.0.20"}
    assert api.get("/business-context/cmdb").json()["counts"]["matched"] == 1


# ── Refus ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("champs", "contenu", "message"),
    [
        ({"mapping": "pas du json"}, EXPORT_GLPI, "JSON object"),
        ({"mapping": "[1]"}, EXPORT_GLPI, "JSON object"),
        ({"mapping": {"criticality": 2}}, EXPORT_GLPI, "name, the IP address or the serial"),
        ({"mapping": {"name": 12}}, EXPORT_GLPI, "not in the file"),
        ({"mapping": COLONNES_GLPI, "scale": "sideways"}, EXPORT_GLPI, "scale"),
        ({"mapping": COLONNES_GLPI}, b"", "empty"),
        ({"mapping": {"name": 0}}, b"Nom;IP\n;\n ; \n", "No item could be read"),
        ({"mapping": {"name": 0}}, b";\n ; \n", "no rows"),
        ({"mapping": {"name": 1}}, b"Nom;IP\nx;\n", "No item could be read"),
    ],
)
def test_un_import_invalide_est_refuse_sans_rien_changer(api, db, champs, contenu, message):
    reponse = envoyer(api, "/business-context/cmdb/import", contenu, **champs)

    assert reponse.status_code == 422
    assert message in reponse.text
    assert db.query(models.CmdbItem).count() == 0


def test_un_lecteur_voit_le_rapprochement_sans_pouvoir_importer(session_factory, parc, session_de):
    lecteur = _api(session_factory, session_de(1, "viewer"))

    assert lecteur.get("/business-context/cmdb").status_code == 200
    assert importer(lecteur).status_code == 403
    assert envoyer(lecteur, "/business-context/cmdb/preview").status_code == 403
    assert lecteur.delete("/business-context/cmdb").status_code == 403
