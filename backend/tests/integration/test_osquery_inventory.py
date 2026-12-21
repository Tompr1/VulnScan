"""
osquery, source d'inventaire à côté d'Intune : ce que les agents ont envoyé
devient des appareils, fusionnés avec ceux d'Intune par numéro de série, et
audités comme eux.
"""
import json
from datetime import date, datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_inventory, routes_osquery
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.business_context.workload import open_findings
from app.core.auth import require_auth
from app.db import models
from app.inventory.audit.auditor import DeviceAuditor
from app.inventory.audit.rules import default_rules
from app.inventory.audit.service import InventoryAudit
from app.inventory.collector import InventoryCollector
from app.inventory.domain import Device, InstalledApp, InventorySnapshot, Platform
from app.inventory.osquery.source import OsquerySource, unlisted_devices
from app.inventory.repository import SqlAlertHistory, SqlInventoryReadModel, SqlInventoryRepository
from app.inventory.scheduling import queue_due_syncs
from app.osquery.collection import missing_queries
from app.threat_intel.exposure import affected_counts
from tests.unit.inventory.eol_fixtures import reference_data
from tests.unit.inventory.source_contract import assert_satisfies_inventory_source_contract

pytestmark = pytest.mark.integration

J0 = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
SERIE = "5CG1234XYZ"
UUID = "4c4c4544-0042-3510-8051-b4c04f4a4d32"
INTUNE, OSQUERY = 30, 31

LOGICIELS_WINDOWS = [{"name": "7-Zip 24.08", "version": "24.08", "publisher": "Igor Pavlov"},
                     {"name": "Google Chrome", "version": "131.0.6778.205", "publisher": "Google LLC"}]


@pytest.fixture
def client_1(db, workspace):
    """Le client 1 a un Intune et osquery."""
    db.add_all([
        models.InventoryConnection(id=INTUNE, workspace_id=1, provider="intune", name="Tenant", tenant_id="t", client_id="c",
                                   client_secret_enc="x"),
        models.InventoryConnection(id=OSQUERY, workspace_id=1, provider="osquery", name="osquery agents", tenant_id="",
                                   client_id="", client_secret_enc=""),
        models.OsquerySettings(id=1, workspace_id=1, public_id="p1", enroll_secret_hash="1", enroll_secret_enc="x"),
    ])
    db.commit()


def noeud(db, *, uuid=UUID, ws=1, vu=J0, resultats=None, **champs):
    """Un appareil inscrit, avec ses instantanés."""
    valeurs = {"hostname": "PC-COMPTA-01", "platform": "windows", "os_name": "Microsoft Windows 11 Professionnel",
               "os_version": "10.0.26100", "os_build": "26100.2605", "hardware_serial": SERIE, "disk_encryption": "encrypted",
               "status": "active", "first_enrolled_at": J0 - timedelta(hours=2), **champs}
    row = models.OsqueryNode(workspace_id=ws, settings_id=1, host_identifier=uuid, last_seen_at=vu, last_result_at=vu, **valeurs)
    db.add(row)
    db.flush()
    if resultats is None:
        resultats = {
            "v0_system_info": [{"hardware_vendor": "HP", "hardware_model": "EliteBook 840"}],
            "v0_windows_build": [{"name": "EditionID", "data": "Professional"}],
            "v0_programs": LOGICIELS_WINDOWS,
        }
        # Le reste du premier inventaire : reçu, vide.
        resultats |= {q.name: [] for q in missing_queries(valeurs["platform"], resultats)}
    db.add_all(models.OsqueryResult(workspace_id=ws, node_id=row.id, query_name=n, rows_json=json.dumps(l)) for n, l in resultats.items())
    db.commit()
    return row


class FauxIntune:
    name = "intune"

    def __init__(self, *devices, le=J0):
        self.devices, self.le = devices, le

    def collect(self):
        return InventorySnapshot("intune", self.devices, self.le)


def poste_intune(serie=SERIE, id="intune-1", nom="PC-COMPTA-01", **champs):
    valeurs = {"os_name": "Windows", "os_version": "10.0.26100.2605", "user_principal_name": "j.martin@corp.example",
               "ownership": "company", "compliance_state": "compliant", "last_check_in_at": J0,
               "apps": (InstalledApp("7-Zip 24.08", "24.08"),), **champs}
    return Device(id, nom, champs.pop("platform", None) or Platform.WINDOWS, serial_number=serie,
                  **{k: v for k, v in valeurs.items() if k != "platform"})


def synchroniser(session_factory, connexion, *devices, le=J0):
    InventoryCollector(session_factory, source_factory=lambda _: FauxIntune(*devices, le=le), decrypt=lambda s: s,
                       clock=lambda: le).collect(connexion, 1)


def liste(session_factory, ws=1):
    return SqlInventoryReadModel(session_factory).list_devices(ws)


def appareil(db, connexion):
    db.expire_all()
    return db.query(models.InventoryDevice).filter_by(connection_id=connexion).one()


# ── La source ────────────────────────────────────────────────────────────────

def test_la_source_osquery_respecte_le_contrat_des_sources(session_factory, client_1, db):
    noeud(db)

    releve = assert_satisfies_inventory_source_contract(OsquerySource(session_factory, 1, lambda: J0))

    assert len(releve.devices) == 1 and releve.source == "osquery"


def test_un_poste_windows_est_decrit_jusqu_a_sa_mise_a_jour_mensuelle(session_factory, client_1, db):
    noeud(db)

    [pc] = OsquerySource(session_factory, 1, lambda: J0).collect().devices

    assert (pc.external_id, pc.name, pc.platform, pc.serial_number) == (UUID, "PC-COMPTA-01", Platform.WINDOWS, SERIE)
    # Le nom français de l'édition est remplacé par celui que l'audit comprend.
    assert (pc.os_name, pc.os_version) == ("Windows 11 Pro", "10.0.26100.2605")
    assert (pc.manufacturer, pc.model, pc.is_encrypted, pc.last_check_in_at) == ("HP", "EliteBook 840", True, J0)
    assert {(a.name, a.version, a.publisher) for a in pc.apps} == {
        ("7-Zip 24.08", "24.08", "Igor Pavlov"), ("Google Chrome", "131.0.6778.205", "Google LLC")}


@pytest.mark.parametrize("edition, legende, build, attendu", [
    ("EnterpriseS", "Microsoft Windows 10 Entreprise LTSC", "19044.5247", "Windows 10 Enterprise LTSC"),
    ("ServerStandard", "Microsoft Windows Server 2022 Standard", "20348.3453", "Windows Server 2022 Standard"),
    ("", "Microsoft Windows 11 Pro", "26100.2605", "Windows 11 Pro"),
])
def test_l_edition_de_windows_est_lue_dans_le_registre(session_factory, client_1, db, edition, legende, build, attendu):
    noeud(db, os_name=legende, os_build=build,
          resultats={"v0_programs": [], "v0_windows_build": [{"name": "EditionID", "data": edition}] if edition else []})

    [pc] = OsquerySource(session_factory, 1, lambda: J0).collect().devices

    assert (pc.os_name, pc.os_version) == (attendu, f"10.0.{build}")


def test_un_mac_ne_liste_ni_les_applis_du_systeme_ni_celles_cachees_dans_une_autre(session_factory, client_1, db):
    noeud(db, platform="darwin", os_name="macOS", os_version="15.2", os_build="24C101", disk_encryption="unknown", resultats={"v0_apps": [
        {"name": "Google Chrome.app", "bundle_short_version": "131.0.1", "bundle_identifier": "com.google.Chrome", "path": "/Applications/Google Chrome.app"},
        {"name": "Google Chrome Helper.app", "bundle_short_version": "131.0.1", "path": "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app"},
        {"name": "Calculator.app", "bundle_short_version": "11.0", "path": "/System/Applications/Calculator.app"},
        {"name": "Google Chrome.app", "bundle_short_version": "131.0.1", "path": "/Users/alice/Applications/Google Chrome.app"},
    ]})

    [mac] = OsquerySource(session_factory, 1, lambda: J0).collect().devices

    assert (mac.platform, mac.os_name, mac.os_version, mac.is_encrypted) == (Platform.MACOS, "macOS", "15.2", None)
    assert [(a.name, a.version, a.publisher) for a in mac.apps] == [("Google Chrome", "131.0.1", None)]


def test_une_machine_linux_porte_sa_distribution_et_ses_paquets(session_factory, client_1, db):
    noeud(db, platform="ubuntu", os_name="Ubuntu", os_version="24.04.1 LTS (Noble Numbat)", os_build=None, resultats={"v0_deb_packages": [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "status": "install ok installed", "maintainer": "Ubuntu", "arch": "arm64"}]})

    [pc] = OsquerySource(session_factory, 1, lambda: J0).collect().devices

    assert (pc.platform, pc.os_name) == (Platform.LINUX, "Ubuntu")
    assert [(a.name, a.version) for a in pc.apps] == [("openssl", "3.0.13-0ubuntu3.4")]


@pytest.mark.parametrize("champs", [
    {"status": "blocked"}, {"status": "pending"}, {"ws": 2}, {"ws": 2, "first_enrolled_at": J0 - timedelta(days=9)}, {"platform": None}, {"vu": J0 - timedelta(days=30, minutes=1)},
])
def test_un_appareil_bloque_en_attente_voisin_inconnu_ou_muet_trop_longtemps_est_absent(session_factory, client_1, db, champs):
    noeud(db, **champs)

    assert OsquerySource(session_factory, 1, lambda: J0).collect().devices == ()


def test_un_appareil_attend_ses_logiciels_un_jour_au_plus_avant_d_entrer_a_l_inventaire(session_factory, client_1, db):
    noeud(db, resultats={"v0_system_info": []})
    source = lambda quand: OsquerySource(session_factory, 1, lambda: quand).collect().devices  # noqa: E731

    assert len(source(J0)) == 0
    assert len(source(J0 + timedelta(hours=22))) == 1


def sans(*absentes, plateforme="windows"):
    """Un premier inventaire complet, moins ces requêtes."""
    return {q.name: [] for q in missing_queries(plateforme, absentes)}


@pytest.mark.parametrize("absente", ["v0_system_info", "v0_disk_windows", "v0_programs"])
def test_un_nouvel_appareil_n_entre_qu_avec_tout_son_premier_inventaire(session_factory, client_1, db, absente):
    noeud(db, resultats=sans(absente), first_enrolled_at=J0 - timedelta(minutes=59))

    assert OsquerySource(session_factory, 1, lambda: J0).collect().devices == ()


def test_des_extensions_de_navigateur_absentes_ne_retiennent_pas_l_appareil(session_factory, client_1, db):
    noeud(db, resultats=sans("v0_chrome_extensions", "v0_firefox_addons"), first_enrolled_at=J0 - timedelta(minutes=3))

    assert len(OsquerySource(session_factory, 1, lambda: J0).collect().devices) == 1


def test_une_requete_qui_echoue_ne_retient_pas_un_appareil_plus_d_une_heure(session_factory, client_1, db):
    noeud(db, resultats=sans("v0_disk_windows"), first_enrolled_at=J0 - timedelta(minutes=60))

    assert len(OsquerySource(session_factory, 1, lambda: J0).collect().devices) == 1


def test_le_delai_se_compte_depuis_l_approbation(session_factory, client_1, db):
    noeud(db, resultats=sans("v0_programs"), first_enrolled_at=J0 - timedelta(days=9), decided_at=J0 - timedelta(minutes=5))

    assert OsquerySource(session_factory, 1, lambda: J0).collect().devices == ()


# ── Inscrits, pas encore à l'inventaire ──────────────────────────────────────

def absents(db, ws=1):
    db.expire_all()
    return [(d.node.host_identifier, d.reason.value, d.missing, d.late) for d in unlisted_devices(db, ws, J0)]


def test_chaque_appareil_absent_dit_pourquoi(session_factory, client_1, db):
    recent = {"first_enrolled_at": J0 - timedelta(minutes=5)}
    noeud(db, uuid="attend", status="pending", resultats={}, **recent)
    noeud(db, uuid="collecte", resultats=sans("v0_programs", "v0_disk_windows"), **recent)
    noeud(db, uuid="en-retard", resultats=sans("v0_programs"))
    noeud(db, uuid="eteint", resultats=sans("v0_programs"), vu=J0 - timedelta(hours=1), **recent)
    noeud(db, uuid="complet", **recent)
    noeud(db, uuid="bloque", status="blocked", **recent)

    assert absents(db) == [
        ("attend", "approval", (), False),
        ("collecte", "collecting", ("encryption", "software"), False),
        ("en-retard", "collecting", ("software",), True),
        ("eteint", "silent", ("software",), False),
        ("complet", "syncing", (), False),
    ]


def test_un_appareil_entre_a_l_inventaire_n_est_plus_annonce(session_factory, client_1, db):
    noeud(db)
    avant = absents(db)

    InventoryCollector(session_factory, clock=lambda: J0).collect(OSQUERY, 1)

    assert ([a[1] for a in avant], absents(db)) == (["syncing"], [])


def test_un_appareil_eteint_depuis_longtemps_n_est_pas_dit_en_retard(session_factory, client_1, db):
    noeud(db, resultats=sans("v0_programs"), vu=J0 - timedelta(hours=1), first_enrolled_at=J0 - timedelta(hours=20))

    assert absents(db) == [(UUID, "silent", ("software",), False)]


def test_un_appareil_retire_puis_revenu_est_de_nouveau_annonce(session_factory, client_1, db):
    noeud(db)
    InventoryCollector(session_factory, clock=lambda: J0).collect(OSQUERY, 1)
    db.query(models.InventoryDevice).update({"removed_at": J0})
    db.commit()

    assert [a[1] for a in absents(db)] == ["syncing"]


@pytest.mark.parametrize("reglage", [{"sync_frequency": "manual"}, {"enabled": False}])
def test_une_source_synchronisee_a_la_main_le_dit(session_factory, client_1, db, reglage):
    noeud(db)
    db.query(models.InventoryConnection).filter_by(id=OSQUERY).update(reglage)
    db.commit()

    assert [a[1] for a in absents(db)] == ["manual"]


def test_un_client_ne_voit_pas_les_appareils_en_attente_d_un_autre(session_factory, client_1, db):
    noeud(db, ws=1)
    db.add(models.InventoryConnection(id=32, workspace_id=2, provider="osquery", name="osquery agents", tenant_id="", client_id="",
                                      client_secret_enc=""))
    db.commit()

    assert absents(db, ws=2) == []


# ── Appareils éteints ────────────────────────────────────────────────────────

def test_un_appareil_eteint_reste_affiche_puis_est_retire_apres_30_jours(session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, OSQUERY)

    synchroniser(session_factory, OSQUERY, le=J0 + timedelta(days=29))
    [affiche] = liste(session_factory)
    synchroniser(session_factory, OSQUERY, le=J0 + timedelta(days=31))

    assert affiche["last_check_in_at"] == J0.isoformat()
    assert liste(session_factory) == []
    assert appareil(db, OSQUERY).removed_at is not None


def test_le_delai_de_retrait_se_regle_par_client(session_factory, client_1, db):
    noeud(db)
    db.query(models.OsquerySettings).update({"inventory_silent_days": 7})
    db.commit()

    synchroniser(session_factory, OSQUERY, le=J0 + timedelta(days=6))
    avant = len(liste(session_factory))
    synchroniser(session_factory, OSQUERY, le=J0 + timedelta(days=8))

    assert (avant, len(liste(session_factory))) == (1, 0)


# ── Fusion avec Intune ───────────────────────────────────────────────────────

def test_le_meme_poste_vu_par_les_deux_sources_n_apparait_qu_une_fois(session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, INTUNE, poste_intune())

    synchroniser(session_factory, OSQUERY)

    [pc] = liste(session_factory)
    assert (pc["external_id"], pc["sources"], pc["app_count"]) == (UUID, ["osquery", "intune"], 2)
    # Ce que seul Intune sait complète la fiche.
    assert (pc["user_principal_name"], pc["ownership"], pc["compliance_state"]) == ("j.martin@corp.example", "company", "compliant")


def test_la_fusion_se_fait_aussi_quand_intune_arrive_apres_et_suit_ses_changements(session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, OSQUERY)
    synchroniser(session_factory, INTUNE, poste_intune())
    synchroniser(session_factory, INTUNE, poste_intune(user_principal_name="a.durand@corp.example", compliance_state=None))

    [pc] = liste(session_factory)

    assert (pc["sources"][0], pc["user_principal_name"], pc["compliance_state"]) == ("osquery", "a.durand@corp.example", None)


def test_la_fiche_dit_qui_d_autre_voit_la_machine_et_l_ancien_lien_mene_a_la_nouvelle(session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, INTUNE, poste_intune())
    synchroniser(session_factory, OSQUERY)
    lecture = SqlInventoryReadModel(session_factory)
    cache, montre = appareil(db, INTUNE).id, appareil(db, OSQUERY).id

    assert lecture.device_detail(1, cache)["merged_into_id"] == montre
    fiche = lecture.device_detail(1, montre)
    assert fiche["merged_into_id"] is None
    assert [(r["id"], r["source"]) for r in fiche["other_records"]] == [(cache, "intune")]


def test_un_agent_muet_trop_longtemps_laisse_la_place_a_la_fiche_intune(session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, INTUNE, poste_intune())
    synchroniser(session_factory, OSQUERY)

    synchroniser(session_factory, OSQUERY, le=J0 + timedelta(days=31))

    [pc] = liste(session_factory)
    assert (pc["external_id"], pc["sources"]) == ("intune-1", ["intune"])


def test_deux_clients_ne_fusionnent_jamais_leurs_appareils(session_factory, client_1, db):
    db.add(models.InventoryConnection(id=40, workspace_id=2, provider="intune", name="Voisin", tenant_id="t", client_id="c", client_secret_enc="x"))
    db.commit()
    InventoryCollector(session_factory, source_factory=lambda _: FauxIntune(poste_intune()), decrypt=lambda s: s).collect(40, 2)
    noeud(db)

    synchroniser(session_factory, OSQUERY)

    assert [d["sources"] for d in liste(session_factory)] == [["osquery"]]
    assert [d["sources"] for d in liste(session_factory, ws=2)] == [["intune"]]


def contexte(db, device_id):
    db.expire_all()
    return [(c.source, c.criticality) for c in db.query(models.BusinessContext).filter_by(device_id=device_id)]


def test_le_contexte_metier_suit_la_machine_dans_les_deux_sens(session_factory, client_1, db):
    synchroniser(session_factory, INTUNE, poste_intune())
    intune = appareil(db, INTUNE).id
    db.add(models.BusinessContext(workspace_id=1, device_id=intune, source="manual", criticality=5))
    db.commit()
    noeud(db)

    synchroniser(session_factory, OSQUERY)
    osquery = appareil(db, OSQUERY).id
    apres_fusion = (contexte(db, intune), contexte(db, osquery))
    synchroniser(session_factory, OSQUERY, le=J0 + timedelta(days=31))

    assert apres_fusion == ([], [("manual", 5)])
    assert (contexte(db, intune), contexte(db, osquery)) == ([("manual", 5)], [])


def test_un_contexte_deja_pose_sur_la_fiche_montree_n_est_pas_ecrase(session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, OSQUERY)
    osquery = appareil(db, OSQUERY).id
    db.add(models.BusinessContext(workspace_id=1, device_id=osquery, source="manual", criticality=2))
    db.commit()
    synchroniser(session_factory, INTUNE, poste_intune(serie="AUTRE-9999"))
    db.add(models.BusinessContext(workspace_id=1, device_id=appareil(db, INTUNE).id, source="manual", criticality=5))
    db.commit()

    synchroniser(session_factory, INTUNE, poste_intune())

    assert contexte(db, osquery) == [("manual", 2)]


# ── Audit ────────────────────────────────────────────────────────────────────

VIEUX = {"os_build": "22631.4317", "os_version": "10.0.22631"}  # Windows 11 23H2 Pro : plus supporté


def auditer(session_factory, db, connexion, job_id):
    """Audite la connexion et range les constats comme le ferait le job."""
    cible = "intune:Tenant" if connexion == INTUNE else "osquery:osquery agents"
    db.add(models.ScanJob(id=job_id, workspace_id=1, target=cible, status="done", scan_type="inventory"))
    db.commit()
    constats = InventoryAudit(
        SqlInventoryRepository(session_factory), DeviceAuditor(default_rules(), today=lambda: date(2026, 12, 21)), lambda: reference_data(),
        clock=lambda: J0,
    ).run(connexion, 1, job_id)
    db.add_all(models.Finding(
        workspace_id=1, job_id=job_id, target=cible, plugin_id=c.plugin_id, title=c.title, severity=c.severity,
        fingerprint=c.fingerprint, device_id=c.device_id, status="open",
    ) for c in constats)
    db.commit()
    return constats


def test_un_poste_osquery_est_audite_comme_un_poste_intune(session_factory, client_1, db):
    noeud(db, **VIEUX)
    synchroniser(session_factory, OSQUERY)

    [constat] = auditer(session_factory, db, OSQUERY, 100)

    assert constat.plugin_id == "inventory.os_unsupported" and constat.affected == "PC-COMPTA-01"
    assert "edition was not reported" not in constat.description


def test_une_machine_fusionnee_n_est_auditee_qu_une_fois_et_garde_ses_empreintes(session_factory, client_1, db):
    synchroniser(session_factory, INTUNE, poste_intune(os_version="10.0.22631.4317", apps=()))
    [avant] = auditer(session_factory, db, INTUNE, 100)
    noeud(db, **VIEUX)

    synchroniser(session_factory, OSQUERY)
    [apres] = auditer(session_factory, db, OSQUERY, 101)

    # Même empreinte : un risque accepté le reste, la date de découverte aussi.
    assert apres.fingerprint == avant.fingerprint and apres.device_id != avant.device_id
    assert auditer(session_factory, db, INTUNE, 102) == []


def test_un_probleme_deja_connu_par_intune_n_est_pas_nouveau_quand_osquery_prend_le_relais(session_factory, client_1, db):
    synchroniser(session_factory, OSQUERY)
    auditer(session_factory, db, OSQUERY, 99)  # premier audit osquery, sans ce poste
    synchroniser(session_factory, INTUNE, poste_intune(os_version="10.0.22631.4317", apps=()))
    [connu] = auditer(session_factory, db, INTUNE, 100)
    noeud(db, **VIEUX)
    synchroniser(session_factory, OSQUERY)
    auditer(session_factory, db, OSQUERY, 101)

    precedents = SqlAlertHistory(session_factory).previous_issues(101)

    assert connu.fingerprint in {i.fingerprint for i in precedents}


@pytest.mark.parametrize("client, age", [(2, timedelta(0)), (1, timedelta(days=9))])
def test_ni_un_autre_client_ni_un_vieil_audit_ne_font_passer_un_probleme_pour_connu(session_factory, client_1, db, client, age):
    db.add(models.InventoryConnection(id=40, workspace_id=client, provider="intune", name="Autre", tenant_id="t", client_id="c", client_secret_enc="x"))
    db.add_all(models.ScanJob(id=i, workspace_id=ws, target="x", status="done", scan_type="inventory") for i, ws in ((90, 1), (91, client), (92, 1)))
    db.flush()
    ailleurs = models.InventoryDevice(workspace_id=client, connection_id=40, external_id="d", name="PC", platform="windows", os_name="Windows",
                                      first_seen_at=J0, last_seen_at=J0)
    db.add(ailleurs)
    db.flush()
    db.add(models.Finding(workspace_id=client, job_id=91, target="x", plugin_id="inventory.os_unsupported", title="t", severity="high",
                          fingerprint="connu-ailleurs", device_id=ailleurs.id, status="open"))
    db.add_all(models.InventoryAuditRun(connection_id=c, job_id=j, audited_at=quand, devices=1, issues=0)
               for c, j, quand in ((OSQUERY, 90, J0), (40, 91, J0 - age), (OSQUERY, 92, J0)))
    db.commit()

    assert SqlAlertHistory(session_factory).previous_issues(92) == []


def test_le_premier_audit_osquery_reste_un_etat_initial(session_factory, client_1, db):
    synchroniser(session_factory, INTUNE, poste_intune(os_version="10.0.22631.4317", apps=()))
    auditer(session_factory, db, INTUNE, 100)
    noeud(db, **VIEUX)
    synchroniser(session_factory, OSQUERY)
    auditer(session_factory, db, OSQUERY, 101)

    assert SqlAlertHistory(session_factory).previous_issues(101) is None


def test_les_constats_de_la_fiche_cachee_ne_comptent_plus_nulle_part(session_factory, client_1, db):
    synchroniser(session_factory, INTUNE, poste_intune())
    db.add(models.ScanJob(id=100, workspace_id=1, target="intune:Tenant", status="done", scan_type="inventory"))
    db.flush()
    constat = models.Finding(workspace_id=1, job_id=100, target="intune:Tenant", plugin_id="inventory.app_vulnerable", title="7-Zip",
                             severity="high", fingerprint="f1", device_id=appareil(db, INTUNE).id, status="open")
    db.add(constat)
    db.flush()
    db.add(models.FindingCve(workspace_id=1, finding_id=constat.id, cve="CVE-2025-4001"))
    db.commit()
    avant = (affected_counts(db, 1, ["CVE-2025-4001"]), len(open_findings(db, 1, J0)))
    noeud(db)

    synchroniser(session_factory, OSQUERY)

    assert avant == ({"CVE-2025-4001": 1}, 1)
    assert (affected_counts(db, 1, ["CVE-2025-4001"]), open_findings(db, 1, J0)) == ({}, [])


# ── Planification ────────────────────────────────────────────────────────────

def dues(session_factory, quand):
    demandes = []

    def demander(session, connexion):
        demandes.append(connexion.id)
        connexion.last_sync_requested_at = quand
        session.commit()

    queue_due_syncs(session_factory, demander, quand)
    return demandes


def test_sans_appareil_osquery_n_est_pas_audite_a_vide(session_factory, client_1, db):
    assert dues(session_factory, J0) == [INTUNE]


def test_un_nouvel_appareil_entre_a_l_inventaire_sans_attendre_le_lendemain(session_factory, client_1, db):
    noeud(db)
    premiere = dues(session_factory, J0)
    synchroniser(session_factory, OSQUERY)
    db.expire_all()
    db.get(models.InventoryConnection, OSQUERY).last_sync_at = J0
    db.commit()
    sans_nouveaute = dues(session_factory, J0 + timedelta(hours=2))
    noeud(db, uuid="autre", hardware_serial="AUTRE-0001")
    trop_tot = dues(session_factory, J0 + timedelta(minutes=9))
    ensuite = dues(session_factory, J0 + timedelta(minutes=10))

    assert OSQUERY in premiere
    assert (sans_nouveaute, trop_tot, ensuite) == ([], [], [OSQUERY])


def test_un_appareil_incomplet_ne_relance_pas_la_synchro_a_vide(session_factory, client_1, db):
    noeud(db)
    synchroniser_osquery = InventoryCollector(session_factory, clock=lambda: J0)
    synchroniser_osquery.collect(OSQUERY, 1)
    noeud(db, uuid="incomplet", hardware_serial="AUTRE-0001", resultats=sans("v0_programs"), first_enrolled_at=J0)

    assert OSQUERY not in dues(session_factory, J0 + timedelta(minutes=30))


def test_une_synchro_osquery_manuelle_n_est_jamais_lancee_seule(session_factory, client_1, db):
    noeud(db)
    db.query(models.InventoryConnection).update({"sync_frequency": "manual"})
    db.commit()

    assert dues(session_factory, J0) == []


# ── API ──────────────────────────────────────────────────────────────────────

@pytest.fixture
def api(session_factory, session_de, workspace):
    claims = session_de(1, "admin")
    app = FastAPI()
    install_validation_error_handler(app)
    app.include_router(routes_inventory.router)
    app.include_router(routes_osquery.router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({
        get_db: test_db, require_auth: lambda: claims,
        routes_inventory.get_inventory_read_model: lambda: SqlInventoryReadModel(session_factory),
    })
    return TestClient(app)


def test_activer_osquery_donne_une_source_a_l_inventaire_une_seule_fois(api, db):
    api.put("/osquery/settings", json={"enabled": True})
    api.put("/osquery/settings", json={"require_approval": True})

    [connexion] = api.get("/inventory/connections").json()
    assert (connexion["provider"], connexion["name"], connexion["sync_frequency"]) == ("osquery", "osquery agents", "daily")


def test_l_api_annonce_les_appareils_inscrits_absents_de_l_inventaire(api, client_1, db):
    maintenant = datetime.now(timezone.utc)
    row = noeud(db, vu=maintenant, first_enrolled_at=maintenant, resultats=sans("v0_programs"))

    [annonce] = api.get("/osquery/unlisted").json()

    assert annonce.pop("last_seen_at")
    assert annonce == {"node_id": row.id, "name": "PC-COMPTA-01", "reason": "collecting", "missing": ["software"], "late": False}


def test_sans_osquery_rien_n_est_annonce(api):
    assert api.get("/osquery/unlisted").json() == []


def test_la_connexion_osquery_ne_se_modifie_que_dans_sa_frequence(api):
    api.put("/osquery/settings", json={"enabled": True})
    chemin = f"/inventory/connections/{api.get('/inventory/connections').json()[0]['id']}"

    assert api.put(chemin, json={"sync_frequency": "weekly"}).json()["sync_frequency"] == "weekly"
    assert api.put(chemin, json={"collect_identities": True}).status_code == 409
    assert api.post(f"{chemin}/test").status_code == 409
    assert api.delete(chemin).status_code == 409


def test_le_delai_de_silence_se_regle_de_1_a_365_jours(api):
    assert api.put("/osquery/settings", json={"enabled": True}).json()["silent_days"] == 30

    assert api.put("/osquery/settings", json={"silent_days": 45}).json()["silent_days"] == 45
    assert [api.put("/osquery/settings", json={"silent_days": j}).status_code for j in (0, 366)] == [422, 422]


def test_supprimer_intune_laisse_les_appareils_osquery(api, session_factory, client_1, db):
    noeud(db)
    synchroniser(session_factory, INTUNE, poste_intune())
    synchroniser(session_factory, OSQUERY)

    assert api.delete(f"/inventory/connections/{INTUNE}").status_code == 200

    [pc] = api.get("/inventory/devices").json()
    assert pc["sources"] == ["osquery"]


def test_un_serveur_linux_garde_son_noyau_et_l_origine_de_ses_paquets(session_factory, client_1, db):
    noeud(db, hostname="srv", platform="ubuntu", os_name="Ubuntu", os_version="24.04 LTS (Noble Numbat)", os_build=None, kernel_version="6.8.0-31-generic",
          resultats={"v0_deb_packages": [{"name": "libssl3t64", "version": "3.0.13-0ubuntu3", "source": "openssl", "maintainer": "Ubuntu", "status": "install ok installed"}]})
    synchroniser(session_factory, OSQUERY)

    [audite] = SqlInventoryRepository(session_factory).devices_to_audit(OSQUERY)
    fiche = SqlInventoryReadModel(session_factory).device_detail(1, liste(session_factory)[0]["id"])

    assert audite.device.kernel_version == fiche["kernel_version"] == "6.8.0-31-generic"
    assert [(a.name, a.source) for a in audite.device.apps] == [("libssl3t64", "openssl")]


def test_un_poste_windows_n_a_pas_de_noyau_affiche(session_factory, client_1, db):
    noeud(db, kernel_version="10.0.26100.2605")
    synchroniser(session_factory, OSQUERY)

    assert liste(session_factory)[0].get("kernel_version") is None
