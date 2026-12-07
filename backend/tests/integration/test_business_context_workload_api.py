"""Ce qu'un client doit traiter en premier : ses findings ouverts tels
qu'ils sont aujourd'hui (dernier scan de chaque cible, une fois par
empreinte, ni masqués ni fermés), par priorité métier puis échéance
comptée depuis la première détection ; la synthèse par service métier ; le
rapport d'un service ; l'export de la CMDB légère, relisible par l'import."""

import csv
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app.api import routes_business_context
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.core.crypto import encrypt_str
from app.db import models

pytestmark = pytest.mark.integration

NOW = datetime.now(timezone.utc)
SERVEURS, POSTES, CONNEXION, PC, CIBLE_DC = 60, 61, 30, 40, 70
ANCIEN, DERNIER, WEB, INVENTAIRE, AUTRE_CLIENT = 80, 81, 82, 83, 84


def finding(id, job, fp, severity, priority, sla, opened, target="10.0.0.10", **autres):
    return models.Finding(id=id, workspace_id=autres.pop("ws", 1), job_id=job, target=target, plugin_id="p",
                          title=autres.pop("title", f"Finding {fp}"), severity=severity, fingerprint=fp,
                          priority=priority, sla_days=sla, opened_at=opened, remediation=autres.pop("remediation", f"Fix {fp}."),
                          **autres)


@pytest.fixture
def parc(db, workspace):
    db.add_all([
        models.Asset(id=SERVEURS, workspace_id=1, name="Serveurs"),
        models.Asset(id=POSTES, workspace_id=1, name="Postes"),
        models.InventoryConnection(id=CONNEXION, workspace_id=1, name="intune", tenant_id="t", client_id="c",
                                   client_secret_enc=encrypt_str("s")),
    ])
    db.flush()
    db.add_all([
        models.AssetTarget(id=CIBLE_DC, workspace_id=1, asset_id=SERVEURS, target="10.0.0.10", name="DC"),
        models.InventoryDevice(id=PC, workspace_id=1, connection_id=CONNEXION, external_id="d1", name="PC-COMPTA",
                               platform="windows", os_name="Windows", os_version="11", serial_number="SN-42"),
        models.ScanJob(id=ANCIEN, workspace_id=1, target="10.0.0.10", asset_id=SERVEURS, profile_id=5, status="done",
                       scan_type="internal", created_at=NOW - timedelta(days=30)),
        models.ScanJob(id=DERNIER, workspace_id=1, target="10.0.0.10", asset_id=SERVEURS, profile_id=5, status="done",
                       scan_type="internal", created_at=NOW - timedelta(days=1)),
        models.ScanJob(id=WEB, workspace_id=1, target="https://srv-web.corp.local/", asset_id=SERVEURS, profile_id=5,
                       status="done", scan_type="internal", created_at=NOW),
        models.ScanJob(id=INVENTAIRE, workspace_id=1, target="intune", profile_id=5, status="done",
                       scan_type="inventory", created_at=NOW),
        models.ScanJob(id=AUTRE_CLIENT, workspace_id=2, target="10.0.0.10", profile_id=6, status="done",
                       scan_type="internal", created_at=NOW),
        models.BusinessContext(workspace_id=1, asset_target_id=CIBLE_DC, source="manual", status="validated", criticality=5,
                               business_service="Annuaire", owner="DSI"),
        models.BusinessContext(workspace_id=1, device_id=PC, source="manual", status="validated", criticality=2,
                               business_service="Comptabilité", owner="DAF"),
        models.SuppressedFinding(workspace_id=1, fingerprint="masque"),
    ])
    db.flush()
    db.add_all([
        finding(1, ANCIEN, "persiste", "high", "P1", 2, NOW - timedelta(days=30)),
        finding(2, DERNIER, "persiste", "high", "P1", 2, NOW - timedelta(days=1), title="Vieille faille"),
        finding(3, ANCIEN, "corrige", "medium", "P2", 7, NOW - timedelta(days=30)),
        finding(4, DERNIER, "masque", "low", "P1", 2, NOW - timedelta(days=1)),
        finding(5, DERNIER, "ferme", "critical", "P1", 2, NOW - timedelta(days=1), closed_at=NOW, status="closed"),
        finding(6, WEB, "web-simple", "high", "P2", 7, NOW, target="https://srv-web.corp.local/"),
        finding(7, WEB, "web-kev", "high", "P2", 7, NOW, target="https://srv-web.corp.local/", is_kev=True,
                title="=HYPERLINK(\"x\")", remediation="- patch"),
        finding(8, INVENTAIRE, "poste", "medium", "P3", 30, NOW - timedelta(days=40), target="PC-COMPTA", device_id=PC),
        finding(9, DERNIER, "info", "info", None, 365, NOW - timedelta(days=1)),
        finding(10, AUTRE_CLIENT, "voisin", "critical", "P1", 2, NOW, ws=2),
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
def api(session_factory, parc, session_de):
    return _api(session_factory, session_de(1, "viewer"))


def vue(api, **filtres):
    reponse = api.get("/business-context/workload", params=filtres)
    assert reponse.status_code == 200, reponse.text
    return reponse.json()


# ── À traiter en premier ──────────────────────────────────────────────────────

def test_seuls_les_findings_actuels_sont_listes_du_plus_urgent_au_moins_urgent(api):
    items = vue(api)["items"]

    assert [i["id"] for i in items] == [2, 7, 6, 8, 9]


def test_l_echeance_court_depuis_la_premiere_detection(api):
    premier = vue(api)["items"][0]

    assert (premier["days_left"], premier["overdue"]) == (-28, True)
    assert premier["first_seen"].startswith((NOW - timedelta(days=30)).date().isoformat())
    assert premier["due_at"].startswith((NOW - timedelta(days=28)).date().isoformat())


def test_chaque_finding_dit_ce_qu_il_touche(api):
    items = {i["id"]: i for i in vue(api)["items"]}

    assert {k: items[2][k] for k in ("subject", "business_service", "owner", "criticality", "criticality_known")} == {
        "subject": "DC (10.0.0.10)", "business_service": "Annuaire", "owner": "DSI", "criticality": 5, "criticality_known": True,
    }
    assert (items[8]["subject"], items[8]["business_service"], items[8]["days_left"]) == ("PC-COMPTA", "Comptabilité", -10)
    assert (items[6]["business_service"], items[6]["criticality"], items[6]["criticality_known"]) == (None, 3, False)
    assert items[6]["remediation"] == "Fix web-simple."
    assert items[9]["priority"] is None


def test_les_compteurs_sont_ceux_de_tous_les_findings_actuels(api):
    corps = vue(api, priority="P2")

    assert corps["counts"] == {"P1": {"open": 1, "overdue": 1}, "P2": {"open": 2, "overdue": 0},
                               "P3": {"open": 1, "overdue": 1}, "P4": {"open": 0, "overdue": 0},
                               "none": {"open": 1, "overdue": 0}}
    assert corps["total"] == 2


def test_la_synthese_par_service_met_le_plus_urgent_en_tete(api):
    services = vue(api)["services"]

    assert [(s["name"], s["worst"], s["open"], s["overdue"], s["owners"], s["criticality"]) for s in services] == [
        ("Annuaire", "P1", 2, 1, ["DSI"], 5),
        ("Comptabilité", "P3", 1, 1, ["DAF"], 2),
        (None, "P2", 2, 0, [], 3),
    ]
    assert services[0]["by_priority"] == {"P1": 1, "P2": 0, "P3": 0, "P4": 0, "none": 1}


@pytest.mark.parametrize(
    ("filtres", "ids"),
    [
        ({"service": "annuaire"}, [2, 9]),
        ({"without_service": True}, [7, 6]),
        ({"priority": "none"}, [9]),
        ({"overdue": True}, [2, 8]),
        ({"limit": 2}, [2, 7]),
        ({"service": "Inconnu"}, []),
    ],
)
def test_la_liste_suit_les_filtres(api, filtres, ids):
    assert [i["id"] for i in vue(api, **filtres)["items"]] == ids


def test_un_filtre_invalide_est_refuse(api):
    assert api.get("/business-context/workload", params={"priority": "P9"}).status_code == 422
    assert api.get("/business-context/workload", params={"limit": 0}).status_code == 422


def test_un_client_sans_finding_n_a_rien_a_traiter(session_factory, workspace, session_de):
    corps = vue(_api(session_factory, session_de(1, "viewer")))

    assert (corps["items"], corps["services"], corps["counts"]["P1"]) == ([], [], {"open": 0, "overdue": 0})


# ── Rapport d'un service métier ───────────────────────────────────────────────

def rapport(api, fmt, **params):
    reponse = api.get("/business-context/services/report", params={"format": fmt, **params})
    assert reponse.status_code == 200, reponse.text
    return reponse


def test_le_rapport_csv_d_un_service_liste_ses_findings_par_priorite(api):
    reponse = rapport(api, "csv", service="Annuaire")

    assert 'filename="v0cday-service-annuaire-' in reponse.headers["content-disposition"]
    lignes = list(csv.reader(io.StringIO(reponse.content.decode("utf-8-sig")), delimiter=";"))
    assert lignes[0][:4] == ["Priority", "Deadline", "Severity", "Finding"]
    assert [l[0] for l in lignes[1:]] == ["P1", "No priority"]
    assert lignes[1][1].endswith("(28 days late)")
    assert lignes[1][3:6] == ["Vieille faille", "DC (10.0.0.10)", "DSI"]


def test_le_rapport_neutralise_les_formules_des_tableurs(api):
    lignes = list(csv.reader(io.StringIO(rapport(api, "csv").content.decode("utf-8-sig")), delimiter=";"))

    kev = next(l for l in lignes if "HYPERLINK" in l[3])
    assert (kev[3], kev[6], kev[8]) == ("'=HYPERLINK(\"x\")", "yes", "'- patch")


def test_le_rapport_markdown_resume_puis_explique_comment_corriger(api):
    texte = rapport(api, "md", service="Annuaire").content.decode()

    assert texte.startswith("# Annuaire\n")
    assert "Owner: DSI" in texte and "Criticality: 5/5" in texte
    assert "2 open findings, 1 past their deadline.\nP1: 1 (1 late), No priority: 1." in texte
    assert "### 1. [P1] Vieille faille" in texte and "Fix persiste." in texte
    assert "[No priority]" not in texte and "Fix info." not in texte


def test_le_rapport_des_findings_sans_service(api):
    texte = rapport(api, "md").content.decode()

    assert texte.startswith("# Without a business service\n")
    assert "2 open findings, none past its deadline." in texte


def test_le_rapport_excel_et_pdf_se_lisent(api):
    classeur = load_workbook(io.BytesIO(rapport(api, "xlsx", service="Comptabilité").content))
    valeurs = [[c for c in ligne if c is not None] for ligne in classeur.active.iter_rows(values_only=True)]
    assert valeurs[0] == ["Comptabilité"]
    assert valeurs[-1][0] == "P3" and valeurs[-1][1].endswith("(10 days late)")
    assert valeurs[-1][2:6] == ["medium", "Finding poste", "PC-COMPTA", "DAF"]
    assert valeurs[-1][-1] == "Fix poste."

    pdf = rapport(api, "pdf", service="Annuaire")
    assert pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"


def test_un_format_inconnu_est_refuse(api):
    assert api.get("/business-context/services/report", params={"format": "docx"}).status_code == 422


# ── Export de la CMDB légère ──────────────────────────────────────────────────

def export(api, fmt="csv"):
    reponse = api.get("/business-context/cmdb/export", params={"format": fmt})
    assert reponse.status_code == 200, reponse.text
    return reponse


def lignes_csv(api):
    lignes = list(csv.DictReader(io.StringIO(export(api).content.decode("utf-8-sig")), delimiter=";"))
    return {l["Name"]: l for l in lignes}


def test_l_export_liste_les_hotes_scannes_et_les_appareils_avec_leur_contexte(api):
    lignes = lignes_csv(api)

    assert set(lignes) == {"10.0.0.10", "srv-web.corp.local", "PC-COMPTA"}
    dc = lignes["10.0.0.10"]
    assert {k: dc[k] for k in ("IP address", "Type", "Folder", "Label", "Criticality", "Business service", "Owner",
                               "Criticality from", "Open findings", "Highest priority")} == {
        "IP address": "10.0.0.10", "Type": "Scan target", "Folder": "Serveurs", "Label": "DC", "Criticality": "5",
        "Business service": "Annuaire", "Owner": "DSI", "Criticality from": "manual, target DC (10.0.0.10)",
        "Open findings": "2", "Highest priority": "P1",
    }
    web = lignes["srv-web.corp.local"]
    assert (web["IP address"], web["Criticality"], web["Criticality from"], web["Open findings"], web["Highest priority"]) == (
        "", "", "not set (3 by default)", "2", "P2",
    )
    pc = lignes["PC-COMPTA"]
    assert (pc["Serial number"], pc["Type"], pc["Operating system"], pc["Criticality"], pc["Highest priority"]) == (
        "SN-42", "Managed device", "Windows 11", "2", "P3",
    )


def test_un_appareil_retire_ou_une_plage_ne_sont_pas_exportes(api, db):
    db.get(models.InventoryDevice, PC).removed_at = NOW
    db.add(models.AssetTarget(workspace_id=1, asset_id=POSTES, target="10.0.1.0/24"))
    db.commit()

    assert set(lignes_csv(api)) == {"10.0.0.10", "srv-web.corp.local"}


def test_l_export_excel_porte_les_memes_colonnes(api):
    feuille = load_workbook(io.BytesIO(export(api, "xlsx").content)).active

    entetes = [c.value for c in feuille[1]]
    assert entetes[:3] == ["Name", "IP address", "Serial number"]
    assert feuille.max_row == 4


def test_l_export_se_reimporte_tel_quel_comme_cmdb(api, session_factory, session_de, db):
    contenu = export(api, "xlsx").content
    analyste = _api(session_factory, session_de(1, "analyst"))
    apercu = analyste.post("/business-context/cmdb/preview", files={"file": ("cmdb.xlsx", contenu)}).json()
    assert {k: apercu["headers"][v] for k, v in apercu["mapping"].items() if v is not None} == {
        "name": "Name", "address": "IP address", "serial": "Serial number", "criticality": "Criticality",
        "environment": "Environment", "exposure": "Exposure", "business_service": "Business service", "owner": "Owner",
    }

    reponse = analyste.post("/business-context/cmdb/import", files={"file": ("cmdb.xlsx", contenu)},
                            data={"mapping": json.dumps(apercu["mapping"])})

    assert reponse.status_code == 200, reponse.text
    assert (reponse.json()["items"], reponse.json()["matched_items"]) == (3, 3)
    rapprochement = analyste.get("/business-context/cmdb").json()
    assert rapprochement["counts"]["not_in_cmdb"] == 0
    assert lignes_csv(api)["PC-COMPTA"]["Criticality"] == "2"


def test_le_nom_du_fichier_reste_lisible_pour_un_client_au_nom_accentue(api, db):
    db.get(models.Workspace, 1).name = "Société Łódź"
    db.commit()

    assert 'filename="v0cday-cmdb-societe-odz-' in export(api).headers["content-disposition"]
    assert 'filename="v0cday-service-comptabilite-' in rapport(api, "md", service="Comptabilité").headers["content-disposition"]


# ── Règles fines ──────────────────────────────────────────────────────────────

SECONDE = 85  # une deuxième cible du dossier Serveurs, scannée aujourd'hui


def seconde_cible(db, *findings):
    db.add(models.ScanJob(id=SECONDE, workspace_id=1, target="10.0.0.20", asset_id=SERVEURS, profile_id=5,
                          status="done", scan_type="internal", created_at=NOW))
    db.flush()
    db.add_all(findings)
    db.commit()


def test_a_priorite_egale_l_echeance_puis_le_kev_puis_le_risque_departagent(api, db):
    seconde_cible(
        db,
        finding(20, SECONDE, "tot", "medium", "P4", 1, NOW, target="10.0.0.20"),
        finding(21, SECONDE, "risque", "medium", "P4", 30, NOW, target="10.0.0.20", risk_score=8.0),
        finding(22, SECONDE, "kev", "medium", "P4", 30, NOW, target="10.0.0.20", is_kev=True),
        finding(23, SECONDE, "tard", "medium", "P4", 30, NOW, target="10.0.0.20"),
    )

    assert [i["id"] for i in vue(api, priority="P4")["items"]] == [20, 22, 21, 23]


def test_l_echeance_du_jour_n_est_pas_depassee_celle_d_hier_l_est(api, db):
    seconde_cible(
        db,
        finding(20, SECONDE, "aujourdhui", "high", "P2", 7, NOW - timedelta(days=7), target="10.0.0.20"),
        finding(21, SECONDE, "hier", "high", "P2", 7, NOW - timedelta(days=8), target="10.0.0.20"),
        finding(22, SECONDE, "sans-delai", "high", "P2", None, NOW - timedelta(days=400), target="10.0.0.20"),
    )
    items = {i["id"]: i for i in vue(api)["items"]}

    assert [(items[n]["days_left"], items[n]["overdue"]) for n in (20, 21, 22)] == [(0, False), (-1, True), (None, False)]
    assert items[22]["due_at"] is None
    lignes = list(csv.reader(io.StringIO(rapport(api, "csv").content.decode("utf-8-sig")), delimiter=";"))
    echeances = {l[3]: l[1] for l in lignes[1:]}
    assert echeances["Finding aujourdhui"].endswith("(today)")
    assert echeances["Finding hier"].endswith("(1 day late)")
    assert echeances["Finding sans-delai"] == "—"


def test_un_finding_ferme_d_une_facon_ou_de_l_autre_n_est_plus_a_traiter(api, db):
    db.get(models.Finding, 2).closed_at = NOW
    db.get(models.Finding, 9).status = "closed"
    db.commit()

    assert [i["id"] for i in vue(api)["items"]] == [7, 6, 8]


def test_un_scan_qui_n_a_pas_abouti_ne_rend_pas_les_findings_obsoletes(api, db):
    db.add(models.ScanJob(id=86, workspace_id=1, target="10.0.0.10", asset_id=SERVEURS, profile_id=5,
                          status="failed", scan_type="internal", created_at=NOW))
    db.commit()

    assert [i["id"] for i in vue(api)["items"]] == [2, 7, 6, 8, 9]


def test_une_empreinte_vue_par_deux_scans_actuels_n_est_listee_qu_une_fois_la_plus_recente(api, db):
    seconde_cible(db, finding(20, SECONDE, "persiste", "high", "P1", 2, NOW, target="10.0.0.20", title="Revue"))

    p1 = vue(api, priority="P1")["items"]

    assert [(i["id"], i["title"]) for i in p1] == [(20, "Revue")]
    assert p1[0]["days_left"] == -28  # la première détection reste celle du client


def test_la_premiere_detection_est_celle_du_client_pas_d_un_autre(api, db):
    db.add(finding(11, AUTRE_CLIENT, "persiste", "high", "P1", 2, NOW - timedelta(days=90), ws=2))
    db.commit()

    assert vue(api)["items"][0]["days_left"] == -28


def test_une_priorite_inconnue_compte_comme_sans_priorite(api, db):
    db.get(models.Finding, 6).priority = "P9"
    db.commit()

    corps = vue(api)

    assert corps["counts"]["none"]["open"] == 2
    assert [i["id"] for i in corps["items"]][-2:] == [6, 9]


def test_la_criticite_d_un_service_est_celle_de_son_bien_le_plus_critique(api, db):
    db.query(models.BusinessContext).filter_by(device_id=PC).one().business_service = "Annuaire"
    db.get(models.Finding, 9).closed_at = NOW
    db.commit()

    annuaire = vue(api)["services"][0]

    assert (annuaire["name"], annuaire["open"], annuaire["criticality"], annuaire["owners"]) == ("Annuaire", 2, 5, ["DAF", "DSI"])


def test_sans_service_l_emporte_sur_un_service_demande(api):
    assert [i["id"] for i in vue(api, service="Annuaire", without_service=True)["items"]] == [7, 6]


def test_le_rapport_markdown_echappe_les_barres_verticales(api, db):
    db.get(models.Finding, 2).title = "A | B"
    db.commit()

    texte = rapport(api, "md", service="Annuaire").content.decode()

    assert "| A \\| B |" in texte


def test_l_export_tient_compte_du_dossier_et_des_seuls_scans_d_hotes(api, db):
    db.add_all([
        models.AssetTarget(workspace_id=1, asset_id=SERVEURS, target="10.0.0.30", name="FICHIERS"),
        models.BusinessContext(workspace_id=1, asset_id=SERVEURS, source="manual", status="validated", criticality=4),
        models.ScanJob(id=87, workspace_id=1, target="corp.onmicrosoft.com", asset_id=SERVEURS, profile_id=5,
                       status="done", scan_type="identity", created_at=NOW),
    ])
    db.commit()

    lignes = lignes_csv(api)

    assert "corp.onmicrosoft.com" not in lignes
    assert (lignes["10.0.0.30"]["Label"], lignes["10.0.0.30"]["Criticality"], lignes["10.0.0.30"]["Open findings"]) == (
        "FICHIERS", "4", "0")
    assert lignes["10.0.0.30"]["Criticality from"] == "manual, folder Serveurs"


def test_un_hote_qui_n_a_que_des_informations_n_a_pas_de_priorite(api, db):
    db.get(models.Finding, 2).closed_at = NOW
    db.commit()

    dc = lignes_csv(api)["10.0.0.10"]

    assert (dc["Open findings"], dc["Highest priority"]) == ("1", "")


def test_l_export_neutralise_les_formules_des_tableurs(api, db):
    db.get(models.InventoryDevice, PC).name = "=CMD()"
    db.commit()

    assert "'=CMD()" in lignes_csv(api)
