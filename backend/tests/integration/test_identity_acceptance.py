"""
Recette of the directory account audit (phases 1 to 6) on a test tenant.

The client's Microsoft 365 tenant and XposedOrNot are faked at the
network level (tests/fakes.py: FakeMicrosoftTenant, FakeXposedOrNot, FakeInternet);
everything else is the production code with its default wiring: the keys
and the app secret are typed through the API, stored encrypted, read back by
the inventory job, which calls Graph and XposedOrNot through the real clients.
Dates are relative to now, as the audit rules compare with the real clock.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_inventory, routes_leak_sources
from app.api.routes_identities import get_directory_read_model
from app.api.routes_identities import router as identities_router
from app.core.job_queue import get_job_queue
from app.core.auth import require_auth
from app.db import models
from app.api.deps import get_db
from app.identity.audit.auditor import IdentityAuditor
from app.identity.audit.rules import default_account_rules, default_directory_rules
from app.identity.audit.service import IdentityAudit
from app.identity.collector import DirectoryCollector
from app.identity.leaks.monitor import LeakMonitor
from app.identity.protection.monitor import IdentityProtectionMonitor
from app.identity.repository import SqlDirectoryReadModel, SqlIdentityAuditStore
from app.inventory.alerts import DeviceLinks, InventoryAlerter
from app.inventory.audit.auditor import DeviceAuditor
from app.inventory.audit.reference import load_reference_data
from app.inventory.audit.rules import default_rules
from app.inventory.audit.service import InventoryAudit
from app.inventory.collector import InventoryCollector
from app.inventory.repository import SqlAlertHistory, SqlInventoryRepository
from app.scan_jobs.executors import default_executors
from app.scan_jobs.filtering import FindingFilterPolicy
from app.scan_jobs.processing import FindingProcessor
from app.scan_jobs.repository import SqlScanJobRepository
from app.scan_jobs.runner import ScanJobRunner
from app.scanner.target import ScanType
from tests.fakes import (
    FakeInternet, FakeMicrosoftTenant, FakeXposedOrNot, SpyGraph, SpyJobQueue, SpyNotifier, StubAiTrigger, no_compliance,
)
from tests.unit.identity import entra_fixtures as efx
from tests.unit.identity import leak_fixtures as lfx

NOW = datetime.now(timezone.utc)
TENANT_ID = "7c1e5d2a-4b3f-4a8e-9d6c-0123456789ab"
CLIENT_ID = "2f9a8b7c-6d5e-4f3a-8b2c-abcdef012345"
SECRET = "Q~recette.secret.value"
XON_KEY = "0123456789abcdef0123456789abcdef"
PORTAL = "https://v0cday.example"


def ago(**delta) -> str:
    return (NOW - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def user(uid, upn, name, created_days, password_days, last_sign_in_days=None, **extra):
    sign_in = ago(days=last_sign_in_days) if last_sign_in_days is not None else None
    return {
        "id": uid, "userPrincipalName": upn, "displayName": name, "mail": extra.pop("mail", upn),
        "proxyAddresses": extra.pop("proxyAddresses", [f"SMTP:{upn}"]), "accountEnabled": extra.pop("enabled", True),
        "userType": extra.pop("userType", "Member"), "createdDateTime": ago(days=created_days),
        "lastPasswordChangeDateTime": ago(days=password_days), "passwordPolicies": None, "onPremisesSyncEnabled": None,
        "signInActivity": {"lastSignInDateTime": sign_in, "lastSuccessfulSignInDateTime": sign_in,
                           "lastNonInteractiveSignInDateTime": "0001-01-01T00:00:00Z"},
        **extra,
    }


def method(kind):
    return {"@odata.type": f"#microsoft.graph.{kind}AuthenticationMethod", "id": kind}


# The test tenant: five accounts, read two by two (Graph paging).
ADMIN = user("u-admin", "admin@contoso.onmicrosoft.com", "Admin Contoso", 700, 100, 2, mail="admin@contoso.com",
             proxyAddresses=["SMTP:admin@contoso.com", "smtp:it@contoso.com"])
JEANNE = user("u-jeanne", "j.martin@contoso.com", "Jeanne Martin", 500, 450)
PIERRE = user("u-pierre", "p.durand@contoso.com", "Pierre Durand", 300, 60, 1,
              proxyAddresses=["SMTP:p.durand@contoso.com", "smtp:pierre@contoso.com"])
CLAIRE = user("u-claire", "c.leroy@contoso.com", "Claire Leroy", 200, 30, 3)
GUEST = user("u-guest", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", "Ann (Fabrikam)", 120, 120,
             mail="ann@fabrikam.com", proxyAddresses=None, userType="Guest", enabled=False)


def contoso(**changes) -> FakeMicrosoftTenant:
    tenant = FakeMicrosoftTenant(
        TENANT_ID, CLIENT_ID, SECRET,
        users=[ADMIN, JEANNE, PIERRE, CLAIRE, GUEST],
        registrations=[
            {"id": "u-admin", "isMfaRegistered": True, "methodsRegistered": ["fido2SecurityKey", "microsoftAuthenticatorPush"]},
            {"id": "u-jeanne", "isMfaRegistered": False, "methodsRegistered": ["email"]},
            {"id": "u-pierre", "isMfaRegistered": True, "methodsRegistered": ["mobilePhone"]},
            {"id": "u-claire", "isMfaRegistered": True, "methodsRegistered": ["microsoftAuthenticatorPush"]},
            {"id": "u-guest", "isMfaRegistered": False, "methodsRegistered": []},
        ],
        methods={"u-admin": [method("password"), method("fido2")], "u-jeanne": [method("password")],
                 "u-pierre": [method("password"), method("phone")],
                 "u-claire": [method("password"), method("microsoftAuthenticator")]},
        roles=[efx.GLOBAL_ADMIN_ROLE, efx.HELPDESK_ROLE],
        role_members=efx.ROLE_MEMBERS, group_users={"g-helpdesk": [{"@odata.type": "#microsoft.graph.user", "id": "u-jeanne"}]},
        devices=[{"id": "dev-1", "deviceName": "PC-COMPTA-04", "operatingSystem": "Windows", "osVersion": "10.0.22631.4317",
                  "userPrincipalName": "J.Martin@contoso.com", "complianceState": "compliant", "isEncrypted": True,
                  "lastSyncDateTime": ago(hours=3), "managedDeviceOwnerType": "company"}],
        skus=[efx.E5],
        risk_detections=[efx.risk_detection("det-admin", "u-admin", detected=ago(days=4), activity=ago(days=6),
                                            updated=ago(days=4)),
                         efx.risk_detection("det-old", "u-claire", state="remediated"),
                         efx.risk_detection("det-other", "u-pierre", event="unfamiliarFeatures")],
    )
    for name, value in changes.items():
        setattr(tenant, name, value)
    return tenant


def xposedornot(**changes) -> FakeXposedOrNot:
    service = FakeXposedOrNot(
        XON_KEY, catalog=lfx.CATALOG, verified_domains={"contoso.com"},
        breached_domains={"contoso.com": {"j.martin": ["RecentSaaS", "AlienStealerLogs"], "pierre": ["Newsletter"],
                                          "ancien": ["Adobe"]}},
    )
    for name, value in changes.items():
        setattr(service, name, value)
    return service


@pytest.fixture
def recette(session_factory, db, workspace, monkeypatch):
    """The MSP's global admin and the client's admin, on the API."""
    db.add_all([models.User(id=11, email="root@msp.example", password_hash="x", is_global_admin=True),
                models.User(id=12, email="admin@contoso.example", password_hash="x")])
    db.flush()
    db.add(models.AccessGrant(user_id=12, workspace_id=1, role="admin"))
    db.commit()

    app = FastAPI()
    for router in (identities_router, routes_inventory.router, routes_leak_sources.router):
        app.include_router(router)

    def test_db():
        with session_factory() as session:
            yield session

    queue = SpyJobQueue()
    claims = {"uid": 12, "ws": 1, "sub": "admin@contoso.example", "role": "admin"}
    app.dependency_overrides.update({
        get_db: test_db, require_auth: lambda: claims, get_job_queue: lambda: queue,
        get_directory_read_model: lambda: SqlDirectoryReadModel(session_factory),
        routes_inventory.get_inventory_read_model: lambda: routes_inventory.SqlInventoryReadModel(session_factory),
    })
    client = TestClient(app)
    client.queue = queue
    client.as_root = lambda: claims.update(uid=11, ws=None, sub="root@msp.example", role=None)
    client.as_client_admin = lambda: claims.update(uid=12, ws=1, sub="admin@contoso.example", role="admin")
    client.internet = lambda *services: FakeInternet(*services).install(monkeypatch)
    return client


def onboard(api) -> int:
    """Root types the XposedOrNot key; the client admin adds the tenant with both options."""
    api.as_root()
    assert api.put("/settings/leak-sources", json={"xposedornot_api_key": XON_KEY}).status_code == 200
    api.as_client_admin()
    created = api.post("/inventory/connections", json={
        "name": "Contoso", "tenant_id": TENANT_ID, "client_id": CLIENT_ID, "client_secret": SECRET,
        "collect_identities": True, "check_leaks": True,
    })
    assert created.status_code in (200, 201), created.text
    return created.json()["id"]


def run_sync(api, session_factory, connection_id) -> tuple[int, SpyNotifier]:
    """The sync button, then the worker's job with the production executors."""
    job_id = api.post(f"/inventory/connections/{connection_id}/sync").json()["job_id"]
    assert api.queue.scans[-1] == job_id
    notifier = SpyNotifier()
    sf = session_factory
    ScanJobRunner(
        repository=SqlScanJobRepository(sf),
        executors=default_executors(
            lambda: None, lambda: InventoryCollector(sf),
            lambda: InventoryAudit(SqlInventoryRepository(sf), DeviceAuditor(default_rules()), lambda: load_reference_data(sf)),
            lambda: DirectoryCollector(sf),
            lambda: IdentityAudit(SqlIdentityAuditStore(sf), IdentityAuditor(default_account_rules(), default_directory_rules())),
            lambda: LeakMonitor(sf), lambda: IdentityProtectionMonitor(sf), device_audit_factory=lambda: None,
        ),
        processor_factory=lambda job, profile: FindingProcessor(FindingFilterPolicy(), no_compliance),
        notifier=notifier, graph_factory=SpyGraph, ai_trigger=StubAiTrigger(),
        announcers={ScanType.INVENTORY: InventoryAlerter(SqlAlertHistory(sf), notifier, DeviceLinks(PORTAL))},
    ).run(job_id)
    return job_id, notifier


@pytest.fixture
def synced(recette, session_factory, db):
    tenant, xon_service = contoso(), xposedornot()
    internet = recette.internet(tenant, xon_service)
    connection_id = onboard(recette)
    job_id, notifier = run_sync(recette, session_factory, connection_id)
    db.expire_all()
    return {"api": recette, "connection": connection_id, "job": job_id, "notifier": notifier,
            "tenant": tenant, "xposedornot": xon_service, "internet": internet}


def accounts_by_upn(api):
    return {a["user_principal_name"]: a for a in api.get("/inventory/identities").json()}


# ── Onboarding ────────────────────────────────────────────────────────────────

def test_le_test_de_connexion_confirme_chaque_lecture_et_le_p2(recette):
    recette.internet(contoso(), xposedornot())
    connection_id = onboard(recette)

    answer = recette.post(f"/inventory/connections/{connection_id}/test").json()

    assert answer["ok"] is True
    assert {c["name"]: c["ok"] for c in answer["directory_checks"]} == {
        "users": True, "sign_in_activity": True, "mfa_report": True, "mfa_methods": True, "roles": True,
        "entra_p2": True, "leaked_credentials": True,
    }


def test_un_secret_faux_est_dit_au_test_de_connexion(recette):
    recette.internet(contoso(client_secret="autre"), xposedornot())
    connection_id = onboard(recette)

    answer = recette.post(f"/inventory/connections/{connection_id}/test")

    assert answer.status_code == 400 and "secret" in answer.json()["detail"].lower()


def test_sans_p1_ni_permissions_optionnelles_le_test_dit_quoi_accorder(recette):
    recette.internet(contoso(premium=False, skus=[efx.sku("O365_BUSINESS_PREMIUM", efx.EXCHANGE_PLAN)],
                             denied={"/directoryRoles", "/users/*"}), xposedornot())
    connection_id = onboard(recette)

    answer = recette.post(f"/inventory/connections/{connection_id}/test").json()

    checks = {c["name"]: c for c in answer["directory_checks"]}
    assert answer["ok"] is True, "only the user list is required"
    assert [name for name, c in checks.items() if not c["ok"]] == [
        "sign_in_activity", "mfa_report", "mfa_methods", "roles", "entra_p2", "leaked_credentials"]
    assert "Entra ID P1" in checks["sign_in_activity"]["detail"]
    assert "UserAuthenticationMethod.Read.All" in checks["mfa_methods"]["detail"]
    assert "Directory.Read.All" in checks["roles"]["detail"]
    assert "no active subscription includes Microsoft Entra ID P2" in checks["entra_p2"]["detail"]


# ── The inventory job ─────────────────────────────────────────────────────────

def test_le_job_d_inventaire_collecte_audite_et_croise_les_fuites_du_tenant(synced, db):
    job = db.get(models.ScanJob, synced["job"])
    connection = db.get(models.InventoryConnection, synced["connection"])

    assert job.status == "done", job.error_message
    assert (connection.identity_sync_status, connection.leak_check_status, connection.protection_check_status) == ("ok", "ok", "ok")
    assert connection.entra_p2 is True
    assert all("endoflife.date" in url for url in synced["internet"].unreachable), \
        "nothing but the public lifecycle data is asked outside the fakes"
    paths = synced["tenant"].graph_paths()
    assert paths.count("/users") == 3, "five accounts read two by two"
    assert "/identityProtection/riskDetections" in paths


def test_la_liste_des_comptes_montre_mfa_roles_et_expositions(synced):
    accounts = accounts_by_upn(synced["api"])

    admin, jeanne, pierre, claire = (accounts[u] for u in (
        "admin@contoso.onmicrosoft.com", "j.martin@contoso.com", "p.durand@contoso.com", "c.leroy@contoso.com"))
    assert len(accounts) == 5
    assert (admin["is_admin"], admin["entra_leaked_credentials"], admin["highest_severity"]) == (True, True, "critical")
    assert (jeanne["is_admin"], jeanne["mfa_registered"], jeanne["infostealer"], jeanne["password_leaked"]) == (True, False, True, True)
    assert (pierre["leak_count"], pierre["password_leaked"], pierre["entra_leaked_credentials"]) == (1, False, False)
    assert (claire["issue_count"], claire["leak_count"], claire["entra_leaked_credentials"]) == (0, 0, False), \
        "a remediated detection is history, not an exposure"


def test_le_tableau_de_bord_du_domaine(synced):
    summary = synced["api"].get("/inventory/identities/summary").json()

    assert summary["accounts"] == {"total": 5, "members": 4, "enabled_members": 4, "guests": 1, "disabled": 1}
    assert {k: summary["mfa"][k] for k in ("with_mfa", "without_mfa", "unknown", "percent", "sms_only", "phishing_resistant")} == {
        "with_mfa": 3, "without_mfa": 1, "unknown": 0, "percent": 75, "sms_only": 1, "phishing_resistant": 1}
    assert {k: summary["admins"][k] for k in ("total", "global", "without_mfa")} == {"total": 2, "global": 1, "without_mfa": 1}
    assert {k: summary["exposure"][k] for k in ("accounts", "infostealer", "entra_detections", "addresses_without_account")} == {
        "accounts": 3, "infostealer": 1, "entra_detections": 1, "addresses_without_account": 1}
    assert summary["issues"]["critical"] == 2


def test_la_fiche_d_un_compte_relie_problemes_fuites_et_appareils(synced, db):
    api = synced["api"]
    jeanne = accounts_by_upn(api)["j.martin@contoso.com"]

    detail = api.get(f"/inventory/identities/{jeanne['id']}").json()

    rules = {i["rule"] for i in detail["issues"]}
    assert {"admin_without_mfa", "infostealer_credentials", "account_inactive", "account_in_breach"} <= rules
    assert sorted((leak["title"], leak["kind"]) for leak in detail["leaks"]) == [
        ("AlienStealerLogs", "stealer_log"), ("RecentSaaS", "breach")]
    assert [d["name"] for d in detail["devices"]] == ["PC-COMPTA-04"]
    assert [r["name"] for r in detail["roles"]] == ["Helpdesk Administrator"]
    assert detail["last_audit_at"] is not None


def test_l_alerte_du_premier_audit_pointe_vers_les_fiches_de_comptes(synced, db):
    [(workspace_id, alert)] = synced["notifier"].alerts
    jeanne = accounts_by_upn(synced["api"])["j.martin@contoso.com"]

    links = {item.affected: item.link for item in alert.items if item.affected.endswith("contoso.com")}
    assert workspace_id == 1 and alert.baseline is True
    assert links["j.martin@contoso.com"] == f"{PORTAL}/#/c/1/identities/{jeanne['id']}"


def test_rien_de_secret_ne_sort_vers_xposedornot_ni_en_base(synced, db):
    service = synced["xposedornot"]

    assert service.paths() == ["/breaches", "/domain-breaches/"], "one call for every domain, never account by account"
    assert all(r.content == b"" and "contoso" not in str(r.url) for r in service.requests)
    stored = [str(vars(row)) for row in db.query(models.PlatformSetting)]
    assert any("leak_sources" in row for row in stored) and not any(XON_KEY in row for row in stored)
    assert SECRET not in db.get(models.InventoryConnection, synced["connection"]).client_secret_enc


# ── Root ──────────────────────────────────────────────────────────────────────

def test_root_voit_la_cle_acceptee_et_les_domaines_clients_verifies(synced):
    api = synced["api"]
    api.as_root()

    check = api.post("/settings/leak-sources/check").json()

    assert check["xposedornot"]["ok"] is True and check["xposedornot"]["verified_domains"] == ["contoso.com"]
    assert check["domains"] == [{"domain": "contoso.com", "clients": ["main"], "verified": True}]


def test_un_domaine_non_verifie_rend_la_verification_partielle_sans_perdre_le_reste(recette, session_factory, db):
    recette.internet(contoso(), xposedornot(verified_domains=set()))
    connection_id = onboard(recette)

    job_id, _ = run_sync(recette, session_factory, connection_id)

    db.expire_all()
    connection = db.get(models.InventoryConnection, connection_id)
    assert db.get(models.ScanJob, job_id).status == "done"
    assert connection.leak_check_status == "partial" and "contoso.com" in connection.leak_check_message
    assert connection.protection_check_status == "ok", "Microsoft's detections do not depend on XposedOrNot"
    recette.as_root()
    assert recette.post("/settings/leak-sources/check").json()["domains"][0]["verified"] is False


def test_un_tenant_sans_p2_n_interroge_pas_identity_protection(recette, session_factory, db):
    tenant = contoso(skus=[efx.BUSINESS_PREMIUM])
    recette.internet(tenant, xposedornot())
    connection_id = onboard(recette)

    run_sync(recette, session_factory, connection_id)

    db.expire_all()
    connection = db.get(models.InventoryConnection, connection_id)
    assert (connection.entra_p2, connection.protection_check_status) == (False, "no_p2")
    assert "/identityProtection/riskDetections" not in tenant.graph_paths()
