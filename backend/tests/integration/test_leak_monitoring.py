"""
Leak monitoring on a real database: domains of the directory, stored
exposures, the monitoring use case, the provider keys (Root), and a real
inventory job where the collected accounts are crossed with XposedOrNot's answers
(fake HTTP) and their Intune devices, then alerted. Only Microsoft Graph,
XposedOrNot and authentication are replaced.
"""
import json
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_inventory, routes_leak_sources
from app.api.deps import get_db
from app.api.routes_identities import get_directory_read_model, router as identities_router
from app.core.auth import require_auth
from app.db import models
from app.identity.audit.auditor import IdentityAuditor
from app.identity.audit.base import UserDevice
from app.identity.audit.rules import default_account_rules, default_directory_rules
from app.identity.audit.service import IdentityAudit
from app.identity.domain import AccountType, DirectoryAccount, DirectorySnapshot
from app.identity.leaks.config import LeakSourceKeys, load_keys, save_keys
from app.identity.leaks.domain import ExposureKind, LeakExposure, LeakReport
from app.identity.leaks.h8mail import H8mailLeakSource
from app.identity.leaks.monitor import NO_SOURCE, LeakMonitor
from app.identity.leaks.repository import SqlLeakRepository
from app.identity.leaks.source import LeakSourceError
from app.identity.leaks.xposedornot import XposedOrNotClient, XposedOrNotLeakSource
from app.identity.repository import SqlDirectoryReadModel, SqlDirectoryRepository, SqlIdentityAuditStore
from app.identity.sync import DirectorySync
from app.inventory.alerts import DeviceLinks, InventoryAlerter
from app.inventory.audit.auditor import DeviceAuditor
from app.inventory.audit.rules import default_rules
from app.inventory.audit.service import InventoryAudit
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
from tests.integration.test_directory_accounts import collector
from tests.integration.test_inventory_audit import AlreadyCollected, add_inventory_job
from tests.unit.identity import leak_fixtures as lfx
from tests.unit.identity.test_entra_source import fake_entra
from tests.unit.inventory.eol_fixtures import reference_data

pytestmark = pytest.mark.integration

DAY1 = datetime(2026, 12, 3, 6, 0, tzinfo=timezone.utc)
DAY2 = DAY1 + timedelta(days=1)


@pytest.fixture
def connection(db, workspace):
    row = models.InventoryConnection(workspace_id=1, name="Contoso", tenant_id="t", client_id="c", client_secret_enc="enc",
                                     collect_identities=True, check_leaks=True)
    other = models.InventoryConnection(workspace_id=2, name="Fabrikam", tenant_id="t", client_id="c", client_secret_enc="enc",
                                       collect_identities=True)
    db.add_all([row, other])
    db.commit()
    return row.id, other.id


def accounts(session_factory, connection_id, *items, workspace_id=1):
    DirectorySync(SqlDirectoryRepository(session_factory)).apply(
        connection_id, workspace_id, DirectorySnapshot.of("entra_id", items, DAY1))


def exposure(email="j.martin@contoso.com", leak="Adobe", **values):
    return LeakExposure(email, values.pop("source", "xposedornot"), leak, values.pop("title", leak), **values)


# ── Repository ────────────────────────────────────────────────────────────────

def test_les_domaines_surveilles_sont_ceux_des_membres_presents(session_factory, connection):
    accounts(session_factory, connection[0],
             DirectoryAccount("u1", "j.martin@contoso.com", mail="j.martin@contoso.fr", aliases=("jm@contoso-group.com",)),
             DirectoryAccount("u2", "admin@contoso.onmicrosoft.com"),
             DirectoryAccount("u3", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", mail="ann@fabrikam.com",
                              account_type=AccountType.GUEST),
             DirectoryAccount("u4", "parti@ancien-nom.com"))
    accounts(session_factory, connection[0], *[a for a in SqlDirectoryRepository(session_factory).active_accounts(connection[0]).values()
                                               if a.external_id != "u4"])

    assert SqlLeakRepository(session_factory).monitored_domains(connection[0]) == ["contoso-group.com", "contoso.com", "contoso.fr"]


def test_les_expositions_s_accumulent_sans_perdre_ce_qui_etait_su(session_factory, connection):
    repository = SqlLeakRepository(session_factory)
    first = exposure(password_exposed=True, leaked_on=date(2013, 10, 4), data_classes=("Passwords",), websites=("a.example",),
                     published_at=DAY1)

    new_first = repository.save(connection[0], 1, [first, first], DAY1)
    new_again = repository.save(connection[0], 1, [exposure(password_exposed=None, websites=("b.example",)),
                                                    exposure("rh@contoso.com")], DAY2)

    stored = {e.email: e for e in repository.exposures(connection[0])}
    assert (new_first, new_again) == (1, 1)
    assert stored["j.martin@contoso.com"].password_exposed is True, "a provider unable to tell does not erase it"
    assert stored["j.martin@contoso.com"].websites == ("a.example", "b.example")
    assert repository.exposures(connection[1]) == []


def test_une_exposition_est_relue_a_l_identique(session_factory, connection):
    stolen = exposure(leak="stealer_logs", kind=ExposureKind.STEALER_LOG, password_exposed=True, websites=("x.example",),
                      leaked_on=date(2025, 2, 15), published_at=DAY1, data_classes=("Email addresses", "Passwords"))

    SqlLeakRepository(session_factory).save(connection[0], 1, [stolen], DAY1)

    assert SqlLeakRepository(session_factory).exposures(connection[0]) == [stolen]


# ── Monitoring use case ───────────────────────────────────────────────────────

class StubSource:
    def __init__(self, name, report=None, error=None):
        self.name = name
        self.report = report
        self.error = error
        self.asked = None

    def search_domains(self, domains):
        self.asked = list(domains)
        if self.error:
            raise self.error
        return self.report


def monitor(session_factory, *sources):
    return LeakMonitor(session_factory, lambda: list(sources), clock=lambda: DAY2)


@pytest.fixture
def directory(session_factory, connection):
    accounts(session_factory, connection[0], DirectoryAccount("u1", "j.martin@contoso.com"))
    return connection


def test_la_verification_cherche_les_domaines_et_enregistre_un_statut_ok(session_factory, directory, db):
    xposedornot = StubSource("xposedornot", LeakReport.of("xposedornot", [exposure(), exposure("rh@contoso.com")]))

    result = monitor(session_factory, xposedornot).check(directory[0], 1)

    stored = db.get(models.InventoryConnection, directory[0])
    assert xposedornot.asked == ["contoso.com"]
    assert (result.domains, result.exposures, result.new) == (1, 2, 2)
    assert (stored.leak_check_status, stored.leak_check_message) == ("ok", "1 domain checked, 2 exposed addresses (2 new)")
    assert stored.leak_check_at.replace(tzinfo=timezone.utc) == DAY2


def test_un_fournisseur_en_panne_rend_la_verification_partielle(session_factory, directory, db):
    xposedornot = StubSource("xposedornot", LeakReport.of("xposedornot", [exposure()], ["fabrikam.com: not verified"]))
    h8mail = StubSource("h8mail", error=RuntimeError("timeout"))

    monitor(session_factory, xposedornot, h8mail).check(directory[0], 1)

    stored = db.get(models.InventoryConnection, directory[0])
    assert stored.leak_check_status == "partial"
    assert stored.leak_check_message.endswith("Not checked: h8mail: timeout; xposedornot — fabrikam.com: not verified")
    assert len(SqlLeakRepository(session_factory).exposures(directory[0])) == 1


def test_quand_aucun_fournisseur_ne_repond_la_verification_echoue(session_factory, directory, db):
    with pytest.raises(LeakSourceError, match="key refused"):
        monitor(session_factory, StubSource("xposedornot", error=LeakSourceError("key refused"))).check(directory[0], 1)

    stored = db.get(models.InventoryConnection, directory[0])
    assert (stored.leak_check_status, stored.leak_check_at) == ("error", None)


def test_sans_fournisseur_configure_la_verification_le_dit(session_factory, directory, db):
    with pytest.raises(LeakSourceError):
        monitor(session_factory).check(directory[0], 1)

    assert db.get(models.InventoryConnection, directory[0]).leak_check_message == NO_SOURCE


def test_un_annuaire_sans_domaine_n_interroge_personne(session_factory, connection):
    xposedornot = StubSource("xposedornot", LeakReport.of("xposedornot"))

    result = monitor(session_factory, xposedornot).check(connection[0], 1)

    assert (xposedornot.asked, result.summary()) == (None, "0 domains checked, 0 exposed addresses (0 new)")


def test_la_surveillance_demande_l_annuaire_et_l_option_sur_la_connexion_du_client(session_factory, connection, db):
    checking = monitor(session_factory)
    without_directory = models.InventoryConnection(workspace_id=1, name="X", tenant_id="t", client_id="c",
                                                   client_secret_enc="e", check_leaks=True)
    db.add(without_directory)
    db.commit()

    assert checking.is_enabled(connection[0], 1) is True
    assert checking.is_enabled(connection[1], 2) is False, "leaks not asked"
    assert checking.is_enabled(without_directory.id, 1) is False, "no directory, no domains"
    assert checking.is_enabled(connection[0], 2) is False, "another client's connection"


def test_une_cle_hibp_d_avant_est_ignoree_puis_effacee(session_factory, db):
    db.add(models.PlatformSetting(key="leak_sources", value_json=json.dumps({"hibp_api_key": "enc:old", "h8mail": {}})))
    db.commit()

    assert load_keys(db, lambda value: value).sources() == []
    save_keys(db, {"xposedornot_api_key": "new"}, lambda value: f"enc:{value}")

    stored = json.loads(db.query(models.PlatformSetting).filter_by(key="leak_sources").one().value_json)
    assert stored == {"xposedornot_api_key": "enc:new", "h8mail": {}}


def test_les_fournisseurs_viennent_des_cles_de_la_plateforme(session_factory, directory, db):
    save_keys(db, {"xposedornot_api_key": "k" * 32, "snusbase_token": "t"}, lambda value: f"enc:{value}")

    keys = load_keys(db, lambda value: value.removeprefix("enc:"))

    assert keys == LeakSourceKeys("k" * 32, {"snusbase_token": "t"})
    assert [type(s) for s in keys.sources()] == [XposedOrNotLeakSource, H8mailLeakSource]


# ── Provider keys (Root) ──────────────────────────────────────────────────────

@pytest.fixture
def root(session_factory, db, workspace):
    db.add_all([models.User(id=11, email="admin@msp.example", password_hash="x", is_global_admin=True),
                models.User(id=12, email="admin@client.example", password_hash="x")])
    db.flush()
    db.add(models.AccessGrant(user_id=12, workspace_id=1, role="admin"))
    db.commit()
    app = FastAPI()
    app.include_router(routes_leak_sources.router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = test_db
    client = TestClient(app)
    client.as_user = lambda uid: app.dependency_overrides.__setitem__(require_auth, lambda: {"uid": uid, "ws": 1, "sub": "x"})
    return client


def test_un_admin_global_enregistre_les_cles_sans_jamais_les_relire(root, db):
    root.as_user(11)

    saved = root.put("/settings/leak-sources", json={"xposedornot_api_key": "k" * 32, "dehashed_email": "a@b.c", "dehashed_key": "d"})
    cleared = root.put("/settings/leak-sources", json={"dehashed_key": ""})

    assert saved.status_code == 200 and saved.json()["xposedornot"] is True
    assert (cleared.json()["h8mail"]["dehashed_email"], cleared.json()["h8mail"]["dehashed_key"]) == (True, False)
    assert "k" * 32 not in saved.text and "k" * 32 not in root.get("/settings/leak-sources").text
    stored = json.loads(db.query(models.PlatformSetting).filter_by(key="leak_sources").one().value_json)
    assert "k" * 32 not in json.dumps(stored), "stored encrypted"
    assert set(stored["h8mail"]) == {"dehashed_email"}, "a cleared key is removed"


def test_l_admin_d_un_client_n_atteint_pas_les_cles_des_fournisseurs(root):
    root.as_user(12)

    assert root.get("/settings/leak-sources").status_code == 403
    assert root.put("/settings/leak-sources", json={"xposedornot_api_key": "x"}).status_code == 403


def test_une_cle_inconnue_est_refusee(root):
    root.as_user(11)

    assert root.put("/settings/leak-sources", json={"weleakinfo_priv": "x"}).status_code == 422


def test_la_verification_dit_quels_domaines_clients_sont_verifies(root, session_factory, connection, db):
    root.as_user(11)
    root.put("/settings/leak-sources", json={"xposedornot_api_key": "k" * 32, "snusbase_token": "t"})
    accounts(session_factory, connection[0], DirectoryAccount("u1", "j.martin@contoso.com", aliases=("jm@contoso.fr",)))
    accounts(session_factory, connection[1], DirectoryAccount("u9", "x@fabrikam.com"), workspace_id=2)
    db.get(models.InventoryConnection, connection[1]).check_leaks = True
    db.commit()
    asked = []

    def verified_domains_of(key):
        asked.append(key)
        return {"contoso.com"}

    root.app.dependency_overrides[routes_leak_sources.get_leak_check] = lambda: (
        lambda session, keys: routes_leak_sources.check_leak_sources(session, keys, verified_domains_of, installed=lambda: True))
    checked = root.post("/settings/leak-sources/check").json()

    assert asked == ["k" * 32], "the stored key, decrypted"
    assert checked["xposedornot"] == {"configured": True, "ok": True, "message": None, "verified_domains": ["contoso.com"]}
    assert checked["h8mail"] == {"installed": True, "providers": ["snusbase_token"]}
    assert checked["domains"] == [
        {"domain": "contoso.com", "clients": ["main"], "verified": True},
        {"domain": "contoso.fr", "clients": ["main"], "verified": False},
        {"domain": "fabrikam.com", "clients": ["other"], "verified": False},
    ]
    assert root.get("/settings/leak-sources").json()["monitored_connections"] == 2


def test_une_cle_xposedornot_refusee_est_dite_sans_masquer_les_domaines(root, session_factory, connection, db):
    root.as_user(11)
    root.put("/settings/leak-sources", json={"xposedornot_api_key": "bad"})
    accounts(session_factory, connection[0], DirectoryAccount("u1", "j.martin@contoso.com"))

    def refused(key):
        raise LeakSourceError("XposedOrNot refused the API key (401)")

    root.app.dependency_overrides[routes_leak_sources.get_leak_check] = lambda: (
        lambda session, keys: routes_leak_sources.check_leak_sources(session, keys, refused, installed=lambda: False))
    checked = root.post("/settings/leak-sources/check").json()

    assert (checked["xposedornot"]["ok"], checked["xposedornot"]["message"]) == (False, "XposedOrNot refused the API key (401)")
    assert checked["domains"] == [{"domain": "contoso.com", "clients": ["main"], "verified": None}]


def test_sans_cle_xposedornot_rien_n_est_demande_a_xposedornot(root):
    root.as_user(11)

    checked = root.post("/settings/leak-sources/check").json()

    assert checked["xposedornot"] == {"configured": False, "ok": None, "message": None, "verified_domains": []}


def test_l_admin_d_un_client_ne_lance_pas_la_verification(root):
    root.as_user(12)

    assert root.post("/settings/leak-sources/check").status_code == 403


# ── Audit store ───────────────────────────────────────────────────────────────

def test_l_audit_lit_les_fuites_seulement_si_la_connexion_les_surveille(session_factory, connection, db):
    SqlLeakRepository(session_factory).save(connection[0], 1, [exposure()], DAY1)
    row = db.get(models.InventoryConnection, connection[0])
    row.leak_check_at, row.leak_check_status, row.leak_check_message = DAY1, "partial", "XposedOrNot: not verified"
    db.commit()
    store = SqlIdentityAuditStore(session_factory)

    state = store.leak_state(connection[0])

    assert (state.checked_at, state.status, state.message, state.exposures) == (DAY1, "partial", "XposedOrNot: not verified", (exposure(),))
    assert store.leak_state(connection[1]) is None


def test_les_appareils_d_un_utilisateur_sont_ceux_de_son_client_encore_presents(session_factory, connection):
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[0], 1, InventorySnapshot("intune", (
        Device("d1", "PC-COMPTA-04", Platform.WINDOWS, user_principal_name="J.Martin@contoso.com"),
        Device("d2", "MAC-JM", Platform.MACOS, user_principal_name="j.martin@contoso.com"),
        Device("d3", "KIOSK", Platform.WINDOWS),
    ), DAY1))
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[1], 2, InventorySnapshot("intune", (
        Device("d9", "PC-AUTRE", Platform.WINDOWS, user_principal_name="j.martin@contoso.com"),), DAY1))

    devices = SqlIdentityAuditStore(session_factory).user_devices(1)

    assert set(devices) == {"j.martin@contoso.com"}
    assert [d.name for d in devices["j.martin@contoso.com"]] == ["MAC-JM", "PC-COMPTA-04"]
    assert all(isinstance(d, UserDevice) for d in devices["j.martin@contoso.com"])


# ── A real inventory job ──────────────────────────────────────────────────────

def xon_source(domain_search):
    fake = lfx.xposedornot(domain_search)
    return XposedOrNotLeakSource(XposedOrNotClient("k" * 32, httpx.Client(transport=httpx.MockTransport(fake)), sleep=lambda s: None))


TENANT_LEAKS = {"j.martin": ["RecentSaaS", "AlienStealerLogs"], "it": ["Newsletter"], "ancien": ["Adobe"]}


def run_job(session_factory, job_id, notifier, source):
    device_audit = InventoryAudit(SqlInventoryRepository(session_factory), DeviceAuditor(default_rules()),
                                  lambda: reference_data(None))
    account_audit = IdentityAudit(SqlIdentityAuditStore(session_factory),
                                  IdentityAuditor(default_account_rules(), default_directory_rules(), clock=lambda: DAY2))
    ScanJobRunner(
        repository=SqlScanJobRepository(session_factory),
        executors={ScanType.INVENTORY: InventoryScanExecutor(
            AlreadyCollected, lambda: device_audit, lambda: collector(session_factory, fake_entra()), lambda: account_audit,
            lambda: monitor(session_factory, source),
        )},
        processor_factory=lambda job, profile: FindingProcessor(FindingFilterPolicy(), no_compliance),
        notifier=notifier,
        graph_factory=SpyGraph,
        ai_trigger=StubAiTrigger(),
        announcers={ScanType.INVENTORY: InventoryAlerter(SqlAlertHistory(session_factory), notifier, DeviceLinks("https://vs.example"))},
    ).run(job_id)


@pytest.fixture
def leaky_tenant(session_factory, connection, db):
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[0], 1, InventorySnapshot("intune", (
        Device("d1", "PC-COMPTA-04", Platform.WINDOWS, user_principal_name="j.martin@contoso.com"),), DAY1))
    notifier = SpyNotifier()
    add_inventory_job(db, connection[0], job_id=100)
    run_job(session_factory, 100, notifier, xon_source(TENANT_LEAKS))
    db.expire_all()
    return notifier


def leak_findings(db, job_id):
    rules = ("identity.infostealer_credentials", "identity.account_in_breach", "identity.leaked_addresses_without_account")
    return {(f.plugin_id, f.title): f for f in db.query(models.Finding).filter_by(job_id=job_id) if f.plugin_id in rules}


def test_le_job_croise_les_fuites_du_domaine_avec_les_comptes_et_leurs_appareils(leaky_tenant, db, connection):
    jmartin = db.query(models.DirectoryAccount).filter_by(external_id="u-jmartin").one()
    admin = db.query(models.DirectoryAccount).filter_by(external_id="u-admin").one()
    device = db.query(models.InventoryDevice).filter_by(name="PC-COMPTA-04").one()

    found = {title: (f.severity, f.directory_account_id, f.device_id) for (_, title), f in leak_findings(db, 100).items()}

    assert found == {
        # Leaked 2026-09-01, password last changed 2025-03-02: may be the current one.
        "Password leaked after its last change (RecentSaaS) — j.martin@contoso.com": ("critical", jmartin.id, None),
        "Credentials stolen by an infostealer — j.martin@contoso.com": ("critical", jmartin.id, device.id),
        # No password in it, but a Global Administrator's alias.
        "Address in a data breach (Newsletter) — admin@contoso.onmicrosoft.com": ("medium", admin.id, None),
        "1 leaked address matches no account": ("low", None, None),
    }
    assert db.get(models.InventoryConnection, connection[0]).leak_check_status == "ok"


def test_les_fuites_critiques_sont_alertees_avec_leur_evenement(leaky_tenant):
    [(_, alert)] = leaky_tenant.alerts

    leak_items = [i for i in alert.items if i.issue.events == ["account_leak"]]
    assert [(i.issue.rule, i.affected) for i in leak_items] == [
        ("infostealer_credentials", "j.martin@contoso.com"), ("account_in_breach", "j.martin@contoso.com"),
    ]


def test_seule_une_nouvelle_fuite_est_alertee_ensuite(leaky_tenant, session_factory, connection, db):
    notifier = SpyNotifier()
    add_inventory_job(db, connection[0], job_id=101)
    run_job(session_factory, 101, notifier, xon_source({**TENANT_LEAKS, "j.martin": ["RecentSaaS", "AlienStealerLogs", "Adobe"],
                                                           "admin": ["AlienStealerLogs"]}))

    [(_, alert)] = notifier.alerts
    assert [(i.issue.rule, i.headline, i.affected) for i in alert.items] == [
        ("infostealer_credentials", "Credentials stolen by an infostealer", "admin@contoso.onmicrosoft.com"),
    ], "Adobe (2013) leaked an old password of j.martin: medium, under the threshold"


def test_une_verification_en_echec_garde_les_fuites_connues_et_n_alerte_pas(leaky_tenant, session_factory, connection, db):
    notifier = SpyNotifier()
    add_inventory_job(db, connection[0], job_id=101)
    down = lfx.FakeXposedOrNot({"/breaches": httpx.Response(503, text="down")})
    run_job(session_factory, 101, notifier, XposedOrNotLeakSource(XposedOrNotClient("k", httpx.Client(transport=httpx.MockTransport(down)))))

    assert notifier.alerts == []
    assert set(leak_findings(db, 101)) == set(leak_findings(db, 100))
    note = db.query(models.Finding).filter_by(job_id=101, plugin_id="identity.audit_incomplete").one()
    assert "last data leak check failed" in note.description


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


def test_la_fiche_d_un_compte_montre_ses_fuites_sans_secret(leaky_tenant, api, db):
    jmartin = db.query(models.DirectoryAccount).filter_by(external_id="u-jmartin").one()

    leaks = api.get(f"/inventory/identities/{jmartin.id}").json()["leaks"]

    assert {(leak["leak"], leak["kind"], leak["password_exposed"]) for leak in leaks} == {
        ("RecentSaaS", "breach", True), ("AlienStealerLogs", "stealer_log", True)}
    assert next(leak for leak in leaks if leak["kind"] == "stealer_log")["data_classes"] == ["Email addresses", "Passwords"]


def test_l_option_fuites_se_regle_sur_la_connexion_et_sa_suppression_efface_les_fuites(api, session_factory, db):
    created = api.post("/inventory/connections", json={
        "name": "Contoso", "tenant_id": "11111111-2222-3333-4444-555555555555",
        "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "client_secret": "s3cr3t~value",
        "collect_identities": True, "check_leaks": True,
    }).json()
    SqlLeakRepository(session_factory).save(created["id"], 1, [exposure()], DAY1)

    turned_off = api.put(f"/inventory/connections/{created['id']}", json={"check_leaks": False}).json()
    deleted = api.delete(f"/inventory/connections/{created['id']}")

    assert (created["check_leaks"], created["leak_check_status"], turned_off["check_leaks"]) == (True, None, False)
    assert deleted.status_code == 200
    assert db.query(models.LeakExposure).count() == 0


def test_un_nom_de_cle_inconnu_n_est_pas_enregistre(db, workspace):
    with pytest.raises(ValueError, match="weleakinfo"):
        save_keys(db, {"weleakinfo_priv": "x"}, lambda value: value)


# ── Identities page: list and dashboard ───────────────────────────────────────

def test_la_liste_des_comptes_dit_qui_est_expose(leaky_tenant, api):
    accounts = {a["user_principal_name"]: a for a in api.get("/inventory/identities").json()}

    jmartin = accounts["j.martin@contoso.com"]
    assert (jmartin["leak_count"], jmartin["password_leaked"], jmartin["infostealer"], jmartin["entra_leaked_credentials"]) == (
        2, True, True, False)
    admin = accounts["admin@contoso.onmicrosoft.com"]
    assert (admin["leak_count"], admin["password_leaked"], admin["infostealer"]) == (1, False, False)


def test_le_tableau_de_bord_de_l_annuaire_resume_mfa_expositions_et_admins(leaky_tenant, api):
    summary = api.get("/inventory/identities/summary").json()

    assert summary["accounts"]["total"] == 3
    assert summary["exposure"]["accounts"] == 2 and summary["exposure"]["infostealer"] == 1
    assert summary["exposure"]["addresses_without_account"] == 1
    assert summary["admins"]["known"] is True and summary["admins"]["global"] == 1
    assert summary["issues"]["critical"] >= 1
    [connection] = summary["connections"]
    assert (connection["name"], connection["leak_check_status"]) == ("Contoso", "ok")
    assert connection["last_audit_at"] is not None


def test_sans_surveillance_des_fuites_ni_la_liste_ni_le_tableau_de_bord_n_en_parlent(leaky_tenant, api, db, connection):
    db.get(models.InventoryConnection, connection[0]).check_leaks = False
    db.commit()

    assert api.get("/inventory/identities/summary").json()["exposure"]["accounts"] == 0
    assert all(a["leak_count"] == 0 for a in api.get("/inventory/identities").json())
