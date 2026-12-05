"""
Entra ID Protection on a real database: the tenant's P2 licence, its
leakedCredentials detections stored with their state, and a real inventory
job turning the open ones into account findings and alerts. Only Microsoft
Graph and authentication are replaced.
"""
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_inventory
from app.api.deps import get_db
from app.api.routes_identities import get_directory_read_model, router as identities_router
from app.core.auth import require_auth
from app.db import models
from app.identity.audit.auditor import IdentityAuditor
from app.identity.audit.rules import default_account_rules, default_directory_rules
from app.identity.audit.service import IdentityAudit
from app.identity.entra.protection import EntraProtectionReader
from app.identity.protection.monitor import IdentityProtectionMonitor, ProtectionUnavailable
from app.identity.protection.repository import SqlCredentialRiskRepository
from app.identity.repository import SqlDirectoryReadModel, SqlIdentityAuditStore
from app.inventory.alerts import DeviceLinks, InventoryAlerter
from app.inventory.audit.auditor import DeviceAuditor
from app.inventory.audit.rules import default_rules
from app.inventory.audit.service import InventoryAudit
from app.inventory.collector import ConnectionNotFoundError
from app.inventory.repository import SqlAlertHistory, SqlInventoryRepository
from app.scan_jobs.executors import InventoryScanExecutor
from app.scan_jobs.filtering import FindingFilterPolicy
from app.scan_jobs.processing import FindingProcessor
from app.scan_jobs.repository import SqlScanJobRepository
from app.scan_jobs.runner import ScanJobRunner
from app.scanner.target import ScanType
from tests.fakes import SpyGraph, SpyNotifier, StubAiTrigger, no_compliance
from tests.integration.test_directory_accounts import collector
from tests.integration.test_inventory_audit import AlreadyCollected, add_inventory_job
from tests.unit.identity import entra_fixtures as fx
from tests.unit.identity.test_entra_source import fake_entra, forbidden
from tests.unit.inventory.eol_fixtures import reference_data
from tests.unit.inventory.graph_fakes import FakeGraph, graph_page

pytestmark = pytest.mark.integration

DAY1 = datetime(2026, 12, 3, 6, 0, tzinfo=timezone.utc)
DAY2 = DAY1 + timedelta(days=1)
SKUS = "/v1.0/subscribedSkus"
DETECTIONS = "/v1.0/identityProtection/riskDetections"


@pytest.fixture
def connection(db, workspace):
    row = models.InventoryConnection(workspace_id=1, name="Contoso", tenant_id="t", client_id="c", client_secret_enc="enc",
                                     collect_identities=True)
    db.add(row)
    db.commit()
    return row.id


def tenant(skus=(fx.E5,), detections=(fx.risk_detection(),)):
    return FakeGraph({
        ("GET", SKUS): skus if isinstance(skus, httpx.Response) else graph_page(skus),
        ("GET", DETECTIONS): detections if isinstance(detections, httpx.Response) else graph_page(detections),
    })


def monitor(session_factory, graph, clock=DAY2):
    return IdentityProtectionMonitor(session_factory, lambda credentials: EntraProtectionReader(graph.client()),
                                     decrypt=lambda secret: "s3cr3t", clock=lambda: clock)


def stored(db, connection_id):
    db.expire_all()
    return db.get(models.InventoryConnection, connection_id)


# ── Monitoring ────────────────────────────────────────────────────────────────

def test_avec_p2_les_detections_sont_enregistrees_avec_un_statut_ok(session_factory, connection, db):
    result = monitor(session_factory, tenant()).check(connection, 1)

    row = stored(db, connection)
    assert (row.protection_check_status, row.entra_p2, row.protection_check_at.replace(tzinfo=timezone.utc)) == ("ok", True, DAY2)
    assert row.protection_check_message == "1 leaked credential detection (1 open, 1 new)"
    [detection] = SqlCredentialRiskRepository(session_factory).detections(connection)
    assert (detection.id, detection.user_id, detection.risk_state) == ("det-1", "u-jmartin", "atRisk")
    assert detection.detected_at == datetime(2026, 11, 30, 9, 15, tzinfo=timezone.utc)
    assert result.new == 1


def test_l_etat_d_une_detection_suit_entra_et_une_detection_disparue_est_gardee(session_factory, connection, db):
    monitor(session_factory, tenant(detections=[fx.risk_detection(), fx.risk_detection("det-2")])).check(connection, 1)

    result = monitor(session_factory, tenant(detections=[fx.risk_detection(state="remediated",
                                                                            detail="userPerformedSecuredPasswordChange")])
                     ).check(connection, 1)

    states = {d.id: (d.risk_state, d.risk_detail) for d in SqlCredentialRiskRepository(session_factory).detections(connection)}
    assert states == {"det-1": ("remediated", "userPerformedSecuredPasswordChange"), "det-2": ("atRisk", "none")}
    assert (result.new, result.open) == (0, 0)


def test_sans_p2_rien_n_est_demande_et_l_etat_le_dit_sans_erreur(session_factory, connection, db):
    graph = tenant([fx.BUSINESS_PREMIUM])

    monitor(session_factory, graph).check(connection, 1)

    row = stored(db, connection)
    assert (row.protection_check_status, row.entra_p2) == ("no_p2", False)
    assert "No Microsoft Entra ID P2" in row.protection_check_message
    assert DETECTIONS not in [r.url.path for r in graph.graph_calls()]
    assert db.query(models.CredentialRiskDetection).count() == 0


def test_sans_permission_la_verification_echoue_en_gardant_le_dernier_etat_connu(session_factory, connection, db):
    monitor(session_factory, tenant(), clock=DAY1).check(connection, 1)

    with pytest.raises(ProtectionUnavailable, match="IdentityRiskEvent.Read.All"):
        monitor(session_factory, tenant(detections=forbidden())).check(connection, 1)

    row = stored(db, connection)
    assert (row.protection_check_status, row.entra_p2) == ("error", True)
    assert row.protection_check_at.replace(tzinfo=timezone.utc) == DAY1
    assert db.query(models.CredentialRiskDetection).count() == 1


def test_licence_illisible_mais_detections_lues_la_verification_est_ok_sans_affirmer_p2(session_factory, connection, db):
    monitor(session_factory, tenant(forbidden())).check(connection, 1)

    row = stored(db, connection)
    assert (row.protection_check_status, row.entra_p2) == ("ok", None)
    assert "Entra ID P2 not confirmed" in row.protection_check_message and "LicenseAssignment.Read.All" in row.protection_check_message


def test_licence_et_detections_refusees_par_permission_la_verification_echoue(session_factory, connection, db):
    with pytest.raises(ProtectionUnavailable, match="IdentityRiskEvent.Read.All"):
        monitor(session_factory, tenant(forbidden(), detections=forbidden())).check(connection, 1)

    assert stored(db, connection).protection_check_status == "error"


def test_la_connexion_d_un_autre_client_n_est_pas_lue(session_factory, connection):
    with pytest.raises(ConnectionNotFoundError):
        monitor(session_factory, tenant()).check(connection, 2)


# ── A real inventory job ──────────────────────────────────────────────────────

def run_job(session_factory, job_id, notifier, graph):
    device_audit = InventoryAudit(SqlInventoryRepository(session_factory), DeviceAuditor(default_rules()),
                                  lambda: reference_data(None))
    account_audit = IdentityAudit(SqlIdentityAuditStore(session_factory),
                                  IdentityAuditor(default_account_rules(), default_directory_rules(), clock=lambda: DAY2))
    ScanJobRunner(
        repository=SqlScanJobRepository(session_factory),
        executors={ScanType.INVENTORY: InventoryScanExecutor(
            AlreadyCollected, lambda: device_audit, lambda: collector(session_factory, fake_entra()), lambda: account_audit,
            None, lambda: monitor(session_factory, graph),
        )},
        processor_factory=lambda job, profile: FindingProcessor(FindingFilterPolicy(), no_compliance),
        notifier=notifier,
        graph_factory=SpyGraph,
        ai_trigger=StubAiTrigger(),
        announcers={ScanType.INVENTORY: InventoryAlerter(SqlAlertHistory(session_factory), notifier, DeviceLinks("https://vs.example"))},
    ).run(job_id)


def entra_findings(db, job_id):
    db.expire_all()
    return [f for f in db.query(models.Finding).filter_by(job_id=job_id) if f.plugin_id == "identity.entra_leaked_credentials"]


def leak_alerts(notifier):
    return [(i.issue.rule, i.headline, i.affected) for _, alert in notifier.alerts for i in alert.items
            if i.issue.events == ["account_leak"]]


@pytest.fixture
def leaked_tenant(session_factory, connection, db):
    notifier = SpyNotifier()
    add_inventory_job(db, connection, job_id=100)
    run_job(session_factory, 100, notifier, tenant())
    return notifier


def test_le_job_fait_d_une_detection_ouverte_un_constat_critique_du_compte(leaked_tenant, db):
    jmartin = db.query(models.DirectoryAccount).filter_by(external_id="u-jmartin").one()

    [finding] = entra_findings(db, 100)

    assert (finding.severity, finding.directory_account_id) == ("critical", jmartin.id)
    assert finding.title == "Valid password found in a leak by Microsoft — j.martin@contoso.com"
    assert "Detected on: 2026-11-30" in finding.evidence


def test_une_detection_ouverte_est_alertee_comme_une_fuite(leaked_tenant):
    assert leak_alerts(leaked_tenant) == [
        ("entra_leaked_credentials", "Valid password found in a leak by Microsoft", "j.martin@contoso.com")]


def test_une_detection_remediee_ferme_le_constat_et_seule_une_nouvelle_est_alertee(leaked_tenant, session_factory,
                                                                                     connection, db):
    notifier = SpyNotifier()
    add_inventory_job(db, connection, job_id=101)
    run_job(session_factory, 101, notifier, tenant(detections=[
        fx.risk_detection(state="remediated"), fx.risk_detection("det-2", user_id="u-admin", detected="2026-12-03T05:00:00Z"),
    ]))

    assert [f.title.rsplit(" — ", 1)[1] for f in entra_findings(db, 101)] == ["admin@contoso.onmicrosoft.com"]
    assert leak_alerts(notifier) == [
        ("entra_leaked_credentials", "Valid password found in a leak by Microsoft", "admin@contoso.onmicrosoft.com")]


def test_sans_p2_le_job_n_ajoute_ni_constat_ni_note(session_factory, connection, db):
    add_inventory_job(db, connection, job_id=100)
    run_job(session_factory, 100, SpyNotifier(), tenant([fx.BUSINESS_PREMIUM]))

    findings = db.query(models.Finding).filter_by(job_id=100).all()
    assert entra_findings(db, 100) == []
    assert all("Entra ID Protection" not in (f.description or "") for f in findings if f.severity == "info")


def test_un_echec_entra_id_protection_garde_les_detections_et_le_dit(leaked_tenant, session_factory, connection, db):
    notifier = SpyNotifier()
    add_inventory_job(db, connection, job_id=101)
    run_job(session_factory, 101, notifier, tenant(detections=forbidden()))

    assert len(entra_findings(db, 101)) == 1 and leak_alerts(notifier) == []
    note = db.query(models.Finding).filter_by(job_id=101, plugin_id="identity.audit_incomplete").one()
    assert "last Entra ID Protection check failed" in note.description


# ── API ───────────────────────────────────────────────────────────────────────

@pytest.fixture
def api(session_factory, session_de, workspace):
    app = FastAPI()
    app.include_router(identities_router)
    app.include_router(routes_inventory.router)

    def test_db():
        with session_factory() as session:
            yield session

    claims = session_de(1, "admin")
    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims,
                                     get_directory_read_model: lambda: SqlDirectoryReadModel(session_factory)})
    return TestClient(app)


def test_la_fiche_d_un_compte_montre_ses_detections_entra(leaked_tenant, api, session_factory, connection, db):
    jmartin = db.query(models.DirectoryAccount).filter_by(external_id="u-jmartin").one()
    monitor(session_factory, tenant(detections=[fx.risk_detection(), fx.risk_detection("det-admin", user_id="u-admin")])
            ).check(connection, 1)

    [detection] = api.get(f"/inventory/identities/{jmartin.id}").json()["credential_detections"]

    assert (detection["id"], detection["risk_state"], detection["risk_level"]) == ("det-1", "atRisk", "high")
    assert detection["detected_at"].startswith("2026-11-30T09:15")


def test_la_connexion_montre_p2_et_sa_suppression_efface_les_detections(leaked_tenant, api, connection, db):
    [listed] = api.get("/inventory/connections").json()

    assert (listed["entra_p2"], listed["protection_check_status"]) == (True, "ok")
    assert api.delete(f"/inventory/connections/{connection}").status_code == 200
    assert db.query(models.CredentialRiskDetection).count() == 0


def test_la_liste_et_le_tableau_de_bord_comptent_les_detections_ouvertes_seulement(leaked_tenant, api, session_factory,
                                                                                    connection):
    def jmartin():
        return next(a for a in api.get("/inventory/identities").json() if a["external_id"] == "u-jmartin")

    assert jmartin()["entra_leaked_credentials"] is True
    assert api.get("/inventory/identities/summary").json()["exposure"]["entra_detections"] == 1

    monitor(session_factory, tenant(detections=[fx.risk_detection(state="dismissed")])).check(connection, 1)

    assert jmartin()["entra_leaked_credentials"] is False
    summary = api.get("/inventory/identities/summary").json()
    assert summary["exposure"]["entra_detections"] == 0 and summary["connections"][0]["entra_p2"] is True
