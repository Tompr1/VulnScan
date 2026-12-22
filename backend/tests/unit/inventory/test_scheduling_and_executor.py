from datetime import datetime, timedelta, timezone

import pytest

from app.inventory.scheduling import is_due
from app.scan_jobs.executors import InventoryScanExecutor
from app.scan_jobs.assignment import ScanAssignment
from app.scanner.plugins.base import Finding
from app.scanner.resources import ScanResources
from app.scanner.target import ScanType

NOW = datetime(2026, 11, 21, 6, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("frequency", "last", "due"),
    [
        ("daily", None, True),
        ("daily", NOW - timedelta(hours=23), False),
        ("daily", NOW - timedelta(hours=24), True),
        ("weekly", NOW - timedelta(days=6), False),
        ("weekly", NOW - timedelta(days=7), True),
        ("manual", None, False),
        ("hourly", None, False),
    ],
)
def test_une_connexion_est_synchronisee_selon_sa_frequence(frequency, last, due):
    assert is_due(frequency, last, NOW) is due


class SpyCollector:
    def __init__(self, calls=None):
        self.calls = calls if calls is not None else []

    def collect(self, connection_id, workspace_id):
        self.calls.append(("collect", connection_id, workspace_id))


class StubAudit:
    def __init__(self, calls, findings=()):
        self.calls = calls
        self.findings = list(findings)

    def run(self, connection_id, workspace_id, job_id):
        self.calls.append(("audit", connection_id, workspace_id, job_id))
        return self.findings


def job(meta):
    return ScanAssignment(job_id=9, workspace_id=1, target="intune:Tenant", scan_type="inventory", meta=meta)


def executor(calls, findings=()):
    return InventoryScanExecutor(lambda: SpyCollector(calls), lambda: StubAudit(calls, findings))


async def test_un_job_d_inventaire_collecte_puis_audite_la_connexion_qu_il_designe():
    calls, events = [], []
    issue = Finding("inventory.os_unsupported", "Windows 11 23H2 (W) is no longer supported — PC-04", device_id=7)

    async def progress(*args):
        events.append((args[2], args[-1]))

    findings = await executor(calls, [issue]).execute(job({"inventory_connection_id": 3}), ScanResources.none(), progress)

    assert calls == [("collect", 3, 1), ("audit", 3, 1, 9)]
    assert findings == [issue]
    assert events == [
        ("inventory.collect", "running"), ("inventory.collect", "done"),
        ("inventory.audit", "running"), ("inventory.audit", "done"),
    ]


async def test_un_job_d_inventaire_sans_connexion_est_refuse():
    calls = []

    async def progress(*_):
        return None

    with pytest.raises(ValueError, match="inventory connection"):
        await executor(calls).execute(job({}), ScanResources.none(), progress)
    assert calls == []


def test_un_job_d_inventaire_n_a_pas_besoin_de_profil_ni_d_analyse_ia():
    inventory = executor([])

    assert (ScanType.INVENTORY.requires_profile, inventory.ai_analysis) == (False, False)


class StubDirectory:
    def __init__(self, calls, enabled=True, error=None):
        self.calls = calls
        self.enabled = enabled
        self.error = error

    def is_enabled(self, connection_id, workspace_id):
        return self.enabled

    def collect(self, connection_id, workspace_id):
        self.calls.append(("directory", connection_id, workspace_id))
        if self.error:
            raise self.error


async def run_with_directory(directory):
    calls, events = directory.calls, []

    async def progress(*args):
        events.append((args[0], args[1], args[2], args[-1]))

    inventory = InventoryScanExecutor(lambda: SpyCollector(calls), lambda: StubAudit(calls), lambda: directory)
    await inventory.execute(job({"inventory_connection_id": 3}), ScanResources.none(), progress)
    return calls, events


async def test_les_comptes_de_l_annuaire_sont_collectes_entre_les_appareils_et_l_audit():
    calls, events = await run_with_directory(StubDirectory([]))

    assert calls == [("collect", 3, 1), ("directory", 3, 1), ("audit", 3, 1, 9)]
    assert events == [
        (0, 3, "inventory.collect", "running"), (0, 3, "inventory.collect", "done"),
        (1, 3, "identity.collect", "running"), (1, 3, "identity.collect", "done"),
        (2, 3, "inventory.audit", "running"), (2, 3, "inventory.audit", "done"),
    ]


async def test_sans_option_annuaire_le_job_garde_ses_deux_etapes():
    calls, events = await run_with_directory(StubDirectory([], enabled=False))

    assert calls == [("collect", 3, 1), ("audit", 3, 1, 9)]
    assert [(e[1], e[2]) for e in events] == [(2, "inventory.collect")] * 2 + [(2, "inventory.audit")] * 2


async def test_un_echec_de_l_annuaire_n_empeche_pas_l_audit_des_appareils():
    calls, events = await run_with_directory(StubDirectory([], error=RuntimeError("Graph down")))

    assert calls[-1] == ("audit", 3, 1, 9)
    assert (1, 3, "identity.collect", "error") in events


class StubAccountAudit:
    def __init__(self, calls, findings=(), error=None):
        self.calls = calls
        self.findings = list(findings)
        self.error = error

    def run(self, connection_id, workspace_id, job_id):
        self.calls.append(("account_audit", connection_id, workspace_id, job_id))
        if self.error:
            raise self.error
        return self.findings


DEVICE_ISSUE = Finding("inventory.os_unsupported", "Windows 11 23H2 (W) is no longer supported — PC-04", device_id=7)
ACCOUNT_ISSUE = Finding("identity.admin_without_mfa", "Administrator without MFA — admin@contoso.com", directory_account_id=5)


async def run_with_account_audit(directory, account_audit):
    calls, events = directory.calls, []

    async def progress(*args):
        events.append((args[0], args[1], args[2], args[-1]))

    inventory = InventoryScanExecutor(lambda: SpyCollector(calls), lambda: StubAudit(calls, [DEVICE_ISSUE]),
                                      lambda: directory, lambda: account_audit)
    findings = await inventory.execute(job({"inventory_connection_id": 3}), ScanResources.none(), progress)
    return calls, events, findings


async def test_les_comptes_collectes_sont_audites_apres_les_appareils_et_leurs_constats_s_ajoutent():
    calls = []

    calls, events, findings = await run_with_account_audit(StubDirectory(calls), StubAccountAudit(calls, [ACCOUNT_ISSUE]))

    assert calls == [("collect", 3, 1), ("directory", 3, 1), ("audit", 3, 1, 9), ("account_audit", 3, 1, 9)]
    assert findings == [DEVICE_ISSUE, ACCOUNT_ISSUE]
    assert [(e[0], e[1], e[2]) for e in events[-2:]] == [(3, 4, "identity.audit")] * 2


async def test_une_collecte_de_l_annuaire_en_echec_n_empeche_pas_d_auditer_les_comptes_deja_connus():
    calls = []

    calls, _, findings = await run_with_account_audit(
        StubDirectory(calls, error=RuntimeError("Graph down")), StubAccountAudit(calls, [ACCOUNT_ISSUE]))

    assert calls[-1] == ("account_audit", 3, 1, 9) and ACCOUNT_ISSUE in findings


async def test_un_audit_des_comptes_en_echec_garde_les_constats_des_appareils():
    calls = []

    _, events, findings = await run_with_account_audit(StubDirectory(calls), StubAccountAudit(calls, error=KeyError("odd")))

    assert findings == [DEVICE_ISSUE]
    assert events[-1] == (3, 4, "identity.audit", "error")


async def test_sans_option_annuaire_les_comptes_ne_sont_pas_audites():
    calls = []

    calls, events, _ = await run_with_account_audit(StubDirectory(calls, enabled=False), StubAccountAudit(calls))

    assert all(call[0] != "account_audit" for call in calls)
    assert {e[1] for e in events} == {2}


class StubLeaks:
    def __init__(self, calls, enabled=True, error=None):
        self.calls = calls
        self.enabled = enabled
        self.error = error

    def is_enabled(self, connection_id, workspace_id):
        return self.enabled

    def check(self, connection_id, workspace_id):
        self.calls.append(("leaks", connection_id, workspace_id))
        if self.error:
            raise self.error


async def run_with_leaks(directory, leaks):
    calls, events = directory.calls, []

    async def progress(*args):
        events.append((args[0], args[1], args[2], args[-1]))

    inventory = InventoryScanExecutor(lambda: SpyCollector(calls), lambda: StubAudit(calls, [DEVICE_ISSUE]),
                                      lambda: directory, lambda: StubAccountAudit(calls, [ACCOUNT_ISSUE]), lambda: leaks)
    findings = await inventory.execute(job({"inventory_connection_id": 3}), ScanResources.none(), progress)
    return calls, events, findings


async def test_les_fuites_sont_verifiees_apres_la_collecte_des_comptes_et_avant_leur_audit():
    calls = []

    calls, events, _ = await run_with_leaks(StubDirectory(calls), StubLeaks(calls))

    assert calls == [("collect", 3, 1), ("directory", 3, 1), ("leaks", 3, 1), ("audit", 3, 1, 9), ("account_audit", 3, 1, 9)]
    assert [(e[0], e[1], e[2]) for e in events if e[3] == "done"] == [
        (0, 5, "inventory.collect"), (1, 5, "identity.collect"), (2, 5, "identity.leaks"),
        (3, 5, "inventory.audit"), (4, 5, "identity.audit"),
    ]


async def test_une_verification_des_fuites_en_echec_n_empeche_pas_l_audit_des_comptes():
    calls = []

    calls, events, findings = await run_with_leaks(StubDirectory(calls), StubLeaks(calls, error=RuntimeError("XposedOrNot down")))

    assert (2, 5, "identity.leaks", "error") in events
    assert findings == [DEVICE_ISSUE, ACCOUNT_ISSUE]


async def test_sans_option_fuites_ou_sans_annuaire_les_fuites_ne_sont_pas_verifiees():
    for directory_enabled, leaks_enabled in ((True, False), (False, True)):
        calls = []

        calls, _, _ = await run_with_leaks(StubDirectory(calls, enabled=directory_enabled), StubLeaks(calls, enabled=leaks_enabled))

        assert all(call[0] != "leaks" for call in calls)


class StubProtection:
    def __init__(self, calls, error=None):
        self.calls = calls
        self.error = error

    def check(self, connection_id, workspace_id):
        self.calls.append(("protection", connection_id, workspace_id))
        if self.error:
            raise self.error


async def run_with_protection(directory, protection, leaks=None):
    calls, events = directory.calls, []

    async def progress(*args):
        events.append((args[0], args[1], args[2], args[-1]))

    inventory = InventoryScanExecutor(lambda: SpyCollector(calls), lambda: StubAudit(calls, [DEVICE_ISSUE]),
                                      lambda: directory, lambda: StubAccountAudit(calls, [ACCOUNT_ISSUE]),
                                      (lambda: leaks) if leaks else None, lambda: protection)
    findings = await inventory.execute(job({"inventory_connection_id": 3}), ScanResources.none(), progress)
    return calls, events, findings


async def test_entra_id_protection_est_lu_apres_les_comptes_et_avant_les_fuites_et_l_audit():
    calls = []

    calls, events, _ = await run_with_protection(StubDirectory(calls), StubProtection(calls), StubLeaks(calls))

    assert [c[0] for c in calls] == ["collect", "directory", "protection", "leaks", "audit", "account_audit"]
    assert [(e[0], e[1], e[2]) for e in events if e[3] == "done"][1:3] == [
        (1, 6, "identity.collect"), (2, 6, "identity.protection")]


async def test_entra_id_protection_en_echec_n_empeche_pas_l_audit_des_comptes():
    calls = []

    calls, events, findings = await run_with_protection(
        StubDirectory(calls), StubProtection(calls, error=RuntimeError("IdentityRiskEvent.Read.All missing")))

    assert (2, 5, "identity.protection", "error") in events
    assert findings == [DEVICE_ISSUE, ACCOUNT_ISSUE]


async def test_sans_annuaire_entra_id_protection_n_est_pas_lu():
    calls = []

    calls, events, _ = await run_with_protection(StubDirectory(calls, enabled=False), StubProtection(calls))

    assert all(call[0] != "protection" for call in calls) and {e[1] for e in events} == {2}
