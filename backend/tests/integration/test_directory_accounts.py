"""
Directory accounts on a real database: the sync (storage + journal), the
read model, the collection use case, the account audit inside a real
inventory job (findings, alerts) and the /inventory/identities API. Only
Microsoft Graph and authentication are replaced.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.api.routes_identities import get_directory_read_model, router as identities_router
from app.core.auth import require_auth
from app.db import models
from app.core.workspace_settings import IDENTITY_AUDIT_KEY, set_workspace_setting
from app.identity.audit.auditor import IdentityAuditor
from app.identity.audit.base import IdentityAuditPolicy
from app.identity.audit.rules import default_account_rules, default_directory_rules
from app.identity.audit.service import DirectoryState, IdentityAudit
from app.identity.collector import DirectoryCollector
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole, DirectorySnapshot
from app.identity.entra.source import EntraDirectorySource
from app.identity.repository import SqlDirectoryReadModel, SqlDirectoryRepository, SqlIdentityAuditStore
from app.inventory.alerts import DeviceLinks, InventoryAlerter
from app.inventory.audit.auditor import DeviceAuditor
from app.inventory.audit.rules import default_rules
from app.inventory.audit.service import InventoryAudit
from app.identity.sync import DirectorySync
from app.inventory.domain import Device, InventorySnapshot, Platform
from app.inventory.repository import SqlAlertHistory, SqlInventoryRepository
from app.inventory.sync import InventorySync
from app.scan_jobs.executors import InventoryScanExecutor
from app.scan_jobs.filtering import FindingFilterPolicy
from app.scan_jobs.processing import FindingProcessor
from app.scan_jobs.repository import SqlScanJobRepository
from app.scan_jobs.runner import ScanJobRunner
from app.scanner.target import ScanType
from tests.fakes import SpyGraph, SpyNotifier, StubAiTrigger, no_compliance
from tests.integration.test_inventory_audit import AlreadyCollected, add_inventory_job
from tests.unit.identity import entra_fixtures as fx
from tests.unit.identity.test_entra_source import fake_entra
from tests.unit.inventory.eol_fixtures import reference_data

pytestmark = pytest.mark.integration

DAY1 = datetime(2026, 12, 3, 6, 0, tzinfo=timezone.utc)
DAY2 = DAY1 + timedelta(days=1)
GA = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")


@pytest.fixture
def connection(db, workspace):
    row = models.InventoryConnection(workspace_id=1, name="Contoso", tenant_id="t", client_id="c",
                                     client_secret_enc="enc", collect_identities=True)
    other = models.InventoryConnection(workspace_id=2, name="Fabrikam", tenant_id="t", client_id="c", client_secret_enc="enc")
    db.add_all([row, other])
    db.commit()
    return row.id, other.id


def jeanne(**overrides):
    values = dict(
        display_name="Jeanne Martin", mail="j.martin@contoso.com", aliases=("jm@contoso.com",),
        department="Compta", created_at=DAY1 - timedelta(days=300), last_sign_in_at=DAY1,
        password_changed_at=DAY1 - timedelta(days=90), password_never_expires=True,
        auth_methods=(AuthMethod.PHONE,), mfa_registered=True, roles=(),
    )
    values.update(overrides)
    return DirectoryAccount("u-jm", "j.martin@contoso.com", **values)


def sync(session_factory, connection_id, accounts, at, workspace_id=1):
    snapshot = DirectorySnapshot.of("entra_id", accounts, at)
    return DirectorySync(SqlDirectoryRepository(session_factory)).apply(connection_id, workspace_id, snapshot)


def test_un_compte_enregistre_est_relu_a_l_identique(session_factory, connection):
    sync(session_factory, connection[0], [jeanne(roles=(GA,))], DAY1)

    assert SqlDirectoryRepository(session_factory).active_accounts(connection[0]) == {"u-jm": jeanne(roles=(GA,))}


def test_des_donnees_inconnues_restent_inconnues_apres_enregistrement(session_factory, connection):
    unknown = jeanne(auth_methods=None, mfa_registered=None, roles=None)

    sync(session_factory, connection[0], [unknown], DAY1)

    stored = SqlDirectoryRepository(session_factory).active_accounts(connection[0])["u-jm"]
    assert (stored.auth_methods, stored.mfa_registered, stored.roles) == (None, None, None)


def test_la_deuxieme_synchro_journalise_les_changements_et_les_comptes_disparus(session_factory, connection, db):
    guest = DirectoryAccount("u-guest", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", account_type=AccountType.GUEST)
    sync(session_factory, connection[0], [jeanne(), guest], DAY1)

    result = sync(session_factory, connection[0], [jeanne(roles=(GA,), auth_methods=(AuthMethod.FIDO2,))], DAY2)

    assert (result.accounts, result.added, result.removed) == (1, 0, 1)
    account_id = db.query(models.DirectoryAccount).filter_by(external_id="u-jm").one().id
    changes = SqlDirectoryReadModel(session_factory).account_detail(1, account_id)["changes"]
    assert {(c["kind"], c["subject"]) for c in changes} >= {
        ("role_assigned", "Global Administrator"), ("auth_method_added", "fido2"), ("auth_method_removed", "phone"),
    }
    removed = db.query(models.DirectoryAccount).filter_by(external_id="u-guest").one()
    assert removed.removed_at is not None
    assert set(SqlDirectoryRepository(session_factory).active_accounts(connection[0])) == {"u-jm"}


def test_un_compte_revenu_dans_l_annuaire_redevient_actif(session_factory, connection, db):
    sync(session_factory, connection[0], [jeanne()], DAY1)
    sync(session_factory, connection[0], [], DAY2)

    sync(session_factory, connection[0], [jeanne()], DAY2 + timedelta(days=1))

    assert db.query(models.DirectoryAccount).one().removed_at is None


def test_la_liste_filtre_par_type_etat_et_recherche_y_compris_les_alias(session_factory, connection):
    guest = DirectoryAccount("u-guest", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", mail="ann@fabrikam.com",
                             account_type=AccountType.GUEST, enabled=False)
    sync(session_factory, connection[0], [jeanne(), guest], DAY1)
    read = SqlDirectoryReadModel(session_factory)

    assert [a["external_id"] for a in read.list_accounts(1, account_type="guest")] == ["u-guest"]
    assert [a["external_id"] for a in read.list_accounts(1, enabled=True)] == ["u-jm"]
    assert [a["external_id"] for a in read.list_accounts(1, search="JM@CONTOSO")] == ["u-jm"]


def test_la_fiche_d_un_compte_donne_ses_attributs_et_ses_appareils(session_factory, connection):
    sync(session_factory, connection[0], [jeanne(roles=(GA,))], DAY1)
    devices = InventorySnapshot("intune", (
        Device("d1", "PC-COMPTA-04", Platform.WINDOWS, user_principal_name="J.Martin@contoso.com"),
        Device("d2", "PC-RH-01", Platform.WINDOWS, user_principal_name="rh@contoso.com"),
    ), DAY1)
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[0], 1, devices)
    same_upn_elsewhere = InventorySnapshot("intune", (
        Device("d9", "PC-AUTRE-CLIENT", Platform.WINDOWS, user_principal_name="j.martin@contoso.com"),), DAY1)
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[1], 2, same_upn_elsewhere)
    read = SqlDirectoryReadModel(session_factory)

    detail = read.account_detail(1, read.list_accounts(1)[0]["id"])

    assert [d["name"] for d in detail["devices"]] == ["PC-COMPTA-04"]
    assert detail["last_audit_at"] is None
    assert (detail["mail"], detail["aliases"], detail["auth_methods"], detail["mfa_registered"]) == (
        "j.martin@contoso.com", ["jm@contoso.com"], ["phone"], True)
    assert (detail["is_admin"], detail["roles"][0]["name"]) == (True, "Global Administrator")
    assert (detail["password_never_expires"], detail["last_sign_in_at"]) == (True, DAY1.isoformat())


def test_les_comptes_d_un_client_sont_invisibles_pour_un_autre(session_factory, connection):
    sync(session_factory, connection[0], [jeanne()], DAY1)
    read = SqlDirectoryReadModel(session_factory)
    account_id = read.list_accounts(1)[0]["id"]

    assert (read.list_accounts(2), read.account_detail(2, account_id)) == ([], None)


# ── Collection use case ───────────────────────────────────────────────────────

def collector(session_factory, graph):
    return DirectoryCollector(session_factory, lambda credentials: EntraDirectorySource(graph.client(), clock=lambda: DAY1),
                              decrypt=lambda secret: "s3cr3t", clock=lambda: DAY2)


def test_la_collecte_enregistre_les_comptes_et_un_statut_ok(session_factory, connection, db):
    result = collector(session_factory, fake_entra()).collect(connection[0], 1)

    stored = db.get(models.InventoryConnection, connection[0])
    assert result.accounts == 3
    assert (stored.identity_sync_status, stored.identity_sync_at.replace(tzinfo=timezone.utc)) == ("ok", DAY2)
    assert stored.identity_sync_message.startswith("3 accounts, 3 added")
    assert stored.last_sync_status is None, "the device sync status is not touched"


def test_une_collecte_incomplete_est_partielle_et_dit_quoi_accorder(session_factory, connection, db):
    collector(session_factory, fake_entra(roles=False)).collect(connection[0], 1)

    stored = db.get(models.InventoryConnection, connection[0])
    assert stored.identity_sync_status == "partial"
    assert "Directory.Read.All" in stored.identity_sync_message


def test_une_collecte_en_echec_est_enregistree_puis_propagee(session_factory, connection, db):
    from tests.unit.inventory.graph_fakes import FakeGraph
    from tests.unit.identity.test_entra_source import forbidden

    with pytest.raises(Exception, match="User.Read.All"):
        collector(session_factory, FakeGraph({("GET", "/v1.0/users"): forbidden()})).collect(connection[0], 1)

    stored = db.get(models.InventoryConnection, connection[0])
    assert (stored.identity_sync_status, stored.identity_sync_at) == ("error", None)


def test_l_option_annuaire_est_lue_sur_la_connexion_du_client(session_factory, connection):
    collecting = collector(session_factory, fake_entra())

    assert collecting.is_enabled(connection[0], 1) is True
    assert collecting.is_enabled(connection[1], 2) is False
    assert collecting.is_enabled(connection[0], 2) is False, "another client's connection"


# ── /inventory/identities ─────────────────────────────────────────────────────

@pytest.fixture
def claims(workspace, session_de):
    return session_de(1, "viewer")


@pytest.fixture
def api(session_factory, claims):
    app = FastAPI()
    app.include_router(identities_router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({
        get_db: test_db,
        require_auth: lambda: claims,
        get_directory_read_model: lambda: SqlDirectoryReadModel(session_factory),
    })
    return TestClient(app)


def test_un_lecteur_voit_la_liste_et_la_fiche_des_comptes(api, session_factory, connection):
    sync(session_factory, connection[0], [jeanne()], DAY1)

    accounts = api.get("/inventory/identities", params={"q": "martin", "account_type": "member"}).json()
    detail = api.get(f"/inventory/identities/{accounts[0]['id']}")

    assert [a["user_principal_name"] for a in accounts] == ["j.martin@contoso.com"]
    assert detail.status_code == 200 and detail.json()["changes"][0]["kind"] == "account_added"


def test_un_compte_d_un_autre_client_est_introuvable(api, session_factory, connection, claims, session_de):
    sync(session_factory, connection[1], [jeanne()], DAY1, workspace_id=2)
    other_id = SqlDirectoryReadModel(session_factory).list_accounts(2)[0]["id"]

    assert api.get(f"/inventory/identities/{other_id}").status_code == 404
    assert api.get("/inventory/identities").json() == []


def test_un_type_de_compte_inconnu_est_refuse(api, connection):
    assert api.get("/inventory/identities", params={"account_type": "robot"}).status_code == 422


def test_des_connexions_inconnues_restent_inconnues_apres_enregistrement(session_factory, connection):
    sync(session_factory, connection[0], [jeanne(last_sign_in_at=None, sign_ins_known=False)], DAY1)

    assert SqlDirectoryRepository(session_factory).active_accounts(connection[0])["u-jm"].sign_ins_known is False


# ── Account audit ─────────────────────────────────────────────────────────────

def test_le_magasin_d_audit_donne_les_comptes_presents_l_etat_de_la_collecte_et_la_politique(session_factory, connection, db):
    sync(session_factory, connection[0], [jeanne(), DirectoryAccount("u-old", "old@contoso.com")], DAY1)
    sync(session_factory, connection[0], [jeanne()], DAY2)
    row = db.get(models.InventoryConnection, connection[0])
    row.identity_sync_at, row.identity_sync_status, row.identity_sync_message = DAY2, "error", "Graph API 503"
    db.commit()
    set_workspace_setting(db, 1, IDENTITY_AUDIT_KEY, {"inactive_days": 30})
    store = SqlIdentityAuditStore(session_factory)

    [audited] = store.accounts_to_audit(connection[0])

    assert (audited.account, audited.id) == (jeanne(), db.query(models.DirectoryAccount).filter_by(external_id="u-jm").one().id)
    assert store.directory_state(connection[0]) == DirectoryState(DAY2, "error", "Graph API 503")
    assert (store.audit_policy(1).inactive_days, store.audit_policy(2).inactive_days) == (30, 90)


def run_inventory_job(session_factory, job_id, graph, notifier):
    """A real inventory job: no device, the directory collected from a fake
    Entra tenant, then audited; findings stored and alerted."""
    device_audit = InventoryAudit(SqlInventoryRepository(session_factory), DeviceAuditor(default_rules()),
                                  lambda: reference_data(None))
    account_audit = IdentityAudit(SqlIdentityAuditStore(session_factory),
                                  IdentityAuditor(default_account_rules(), default_directory_rules(), clock=lambda: DAY2))
    ScanJobRunner(
        repository=SqlScanJobRepository(session_factory),
        executors={ScanType.INVENTORY: InventoryScanExecutor(
            AlreadyCollected, lambda: device_audit, lambda: collector(session_factory, graph), lambda: account_audit,
        )},
        processor_factory=lambda job, profile: FindingProcessor(FindingFilterPolicy(), no_compliance),
        notifier=notifier,
        graph_factory=SpyGraph,
        ai_trigger=StubAiTrigger(),
        announcers={ScanType.INVENTORY: InventoryAlerter(SqlAlertHistory(session_factory), notifier, DeviceLinks("https://vs.example"))},
    ).run(job_id)


@pytest.fixture
def audited_tenant(session_factory, connection, db):
    notifier = SpyNotifier()
    add_inventory_job(db, connection[0], job_id=100)
    run_inventory_job(session_factory, 100, fake_entra(), notifier)
    db.expire_all()
    return notifier


def account_id(db, external_id):
    return db.query(models.DirectoryAccount).filter_by(external_id=external_id).one().id


def test_le_job_d_inventaire_enregistre_les_constats_de_comptes_lies_a_leur_compte(audited_tenant, db):
    rows = db.query(models.Finding).filter_by(job_id=100).all()

    assert db.get(models.ScanJob, 100).status == "done"
    assert {(f.plugin_id, f.directory_account_id, f.severity) for f in rows} == {
        # Helpdesk Administrator (through a group), no MFA, never signed in, old password.
        ("identity.admin_without_mfa", account_id(db, "u-jmartin"), "critical"),
        ("identity.account_inactive", account_id(db, "u-jmartin"), "high"),
        ("identity.password_not_changed", account_id(db, "u-jmartin"), "medium"),
        ("identity.password_never_expires", account_id(db, "u-admin"), "low"),
        ("identity.emergency_account_missing", None, "low"),
    }
    assert all(f.device_id is None for f in rows)


def test_le_premier_audit_des_comptes_envoie_un_bilan_de_ce_qui_passe_le_seuil(audited_tenant, db):
    [(workspace, alert)] = audited_tenant.alerts

    assert (workspace, alert.baseline) == (1, True)
    assert alert.subject == "v0cday: first account audit of intune:Tenant de test, 2 open issues on 1 account"
    jmartin = account_id(db, "u-jmartin")
    assert [(i.issue.rule, i.affected, i.link) for i in alert.items] == [
        ("admin_without_mfa", "j.martin@contoso.com", f"https://vs.example/#/c/1/identities/{jmartin}"),
        ("account_inactive", "j.martin@contoso.com", f"https://vs.example/#/c/1/identities/{jmartin}"),
    ]


def test_un_nouvel_audit_n_alerte_que_les_nouveaux_problemes_de_comptes(audited_tenant, session_factory, connection, db):
    unchanged, worse = SpyNotifier(), SpyNotifier()
    add_inventory_job(db, connection[0], job_id=101)
    run_inventory_job(session_factory, 101, fake_entra(), unchanged)
    admin_lost_mfa = [{**r, "isMfaRegistered": False, "methodsRegistered": []} if r["id"] == "u-admin" else r for r in fx.REGISTRATIONS]
    add_inventory_job(db, connection[0], job_id=102)
    run_inventory_job(session_factory, 102, fake_entra(report=admin_lost_mfa), worse)

    assert unchanged.alerts == []
    [(_, alert)] = worse.alerts
    assert (alert.baseline, [(i.issue.rule, i.affected) for i in alert.items]) == (
        False, [("admin_without_mfa", "admin@contoso.onmicrosoft.com")])


def test_la_liste_et_la_fiche_des_comptes_montrent_leurs_problemes(audited_tenant, api, db):
    accounts = {a["external_id"]: a for a in api.get("/inventory/identities").json()}
    detail = api.get(f"/inventory/identities/{account_id(db, 'u-jmartin')}").json()

    assert (accounts["u-jmartin"]["issue_count"], accounts["u-jmartin"]["highest_severity"]) == (3, "critical")
    assert (accounts["u-guest"]["issue_count"], accounts["u-guest"]["highest_severity"]) == (0, None)
    assert [i["rule"] for i in detail["issues"]][0] == "admin_without_mfa"
    assert {i["job_id"] for i in detail["issues"]} == {100}
    assert detail["last_audit_at"] is not None, "an account without issues can be told from one never audited"


def test_un_audit_en_cours_ne_remplace_pas_les_problemes_du_dernier_audit_termine(audited_tenant, api, db, connection):
    add_inventory_job(db, connection[0], job_id=101, status="running")
    db.add(models.InventoryAuditRun(connection_id=connection[0], job_id=101, audited_at=DAY2, devices=0, issues=0))
    db.commit()

    detail = api.get(f"/inventory/identities/{account_id(db, 'u-jmartin')}").json()

    assert {i["job_id"] for i in detail["issues"]} == {100}


def test_supprimer_la_connexion_garde_les_constats_de_comptes_sans_leur_lien(audited_tenant, session_factory, connection, db, session_de):
    from app.api.routes_inventory import router as inventory_router

    app = FastAPI()
    app.include_router(inventory_router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: session_de(1, "admin")})

    assert TestClient(app).delete(f"/inventory/connections/{connection[0]}").status_code == 200
    db.expire_all()
    rows = db.query(models.Finding).filter_by(job_id=100).all()
    assert len(rows) == 5 and all(f.directory_account_id is None for f in rows)


# ── Audit policy API ──────────────────────────────────────────────────────────

def test_la_politique_d_audit_a_des_valeurs_par_defaut(api):
    assert api.get("/inventory/identities/audit-policy").json() == {
        "inactive_days": 90, "password_max_age_days": 365, "guest_inactive_days": 90, "guest_unused_days": 30,
        "max_global_admins": 5, "emergency_accounts": [],
    }


@pytest.fixture
def admin_api(session_factory, session_de, workspace):
    app = FastAPI()
    app.include_router(identities_router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: session_de(1, "admin")})
    return TestClient(app)


def test_un_admin_regle_la_politique_d_audit_de_son_client(admin_api, api, session_factory):
    body = {"inactive_days": 60, "password_max_age_days": 180, "guest_inactive_days": 45, "guest_unused_days": 14,
            "max_global_admins": 3, "emergency_accounts": [" BG1@contoso.onmicrosoft.com ", ""]}

    saved = admin_api.put("/inventory/identities/audit-policy", json=body)

    assert saved.status_code == 200
    assert saved.json()["emergency_accounts"] == ["bg1@contoso.onmicrosoft.com"]
    assert api.get("/inventory/identities/audit-policy").json() == saved.json()
    assert SqlIdentityAuditStore(session_factory).audit_policy(2) == IdentityAuditPolicy(), "other clients keep theirs"


def test_un_lecteur_ne_peut_pas_changer_la_politique_d_audit(api):
    assert api.put("/inventory/identities/audit-policy", json={"inactive_days": 30}).status_code == 403


@pytest.mark.parametrize("body", [{"inactive_days": 0}, {"max_global_admins": 1000}, {"emergency_accounts": ["bg"]},
                                  {"inactive_days": 30, "extra": 1}])
def test_une_politique_d_audit_invalide_est_refusee(admin_api, body):
    assert admin_api.put("/inventory/identities/audit-policy", json=body).status_code == 422
