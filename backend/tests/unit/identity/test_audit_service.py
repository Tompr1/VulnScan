"""
Account audit use case: stored accounts -> findings linked to their
account, notes on what could not be checked. In-memory store, real rules.
"""
from datetime import datetime, timedelta, timezone

from app.identity.audit.auditor import IdentityAuditor
from app.identity.audit.base import AccountIssue, IdentityAuditPolicy
from app.identity.audit.rules import default_account_rules, default_directory_rules
from app.identity.audit.service import AuditedAccount, DirectoryState, IdentityAudit, ProtectionState
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole

NOW = datetime(2026, 12, 4, 6, 0, tzinfo=timezone.utc)
GA = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")
COLLECTED = DirectoryState(NOW - timedelta(hours=1), "ok", "3 accounts")


class InMemoryIdentityStore:
    def __init__(self, *accounts: AuditedAccount, state=COLLECTED, policy=IdentityAuditPolicy(), leaks=None, devices=None,
                 protection=ProtectionState()):
        self.accounts = list(accounts)
        self.state = state
        self.policy = policy
        self.leaks = leaks
        self.devices = devices or {}
        self.protection = protection
        self.asked_policy_of = None

    def accounts_to_audit(self, connection_id):
        return self.accounts

    def directory_state(self, connection_id):
        return self.state

    def audit_policy(self, workspace_id):
        self.asked_policy_of = workspace_id
        return self.policy

    def leak_state(self, connection_id):
        return self.leaks

    def user_devices(self, workspace_id):
        return self.devices

    def protection_state(self, connection_id):
        return self.protection


def stored(account_id, upn, **values):
    defaults = dict(created_at=NOW - timedelta(days=400), last_successful_sign_in_at=NOW - timedelta(days=1),
                    auth_methods=(AuthMethod.AUTHENTICATOR_APP,), mfa_registered=True, roles=())
    defaults.update(values)
    return AuditedAccount(account_id, DirectoryAccount(f"ext-{account_id}", upn, **defaults))


BREAKGLASS = stored(1, "breakglass@contoso.onmicrosoft.com", roles=(GA,), auth_methods=(AuthMethod.FIDO2,))
ADMIN_WITHOUT_MFA = stored(2, "admin@contoso.com", display_name="Admin Contoso", roles=(GA,),
                           auth_methods=(AuthMethod.EMAIL,), mfa_registered=False)


def audit(store, auditor=None):
    return IdentityAudit(store, auditor or IdentityAuditor(default_account_rules(), default_directory_rules(), clock=lambda: NOW))


def test_chaque_probleme_devient_un_constat_rattache_a_son_compte():
    store = InMemoryIdentityStore(BREAKGLASS, ADMIN_WITHOUT_MFA)

    [finding] = audit(store).run(connection_id=3, workspace_id=7, job_id=42)

    assert (finding.plugin_id, finding.severity) == ("identity.admin_without_mfa", "critical")
    assert finding.title == "Administrator without MFA — admin@contoso.com"
    assert (finding.directory_account_id, finding.device_id, finding.affected) == (2, None, "admin@contoso.com")
    assert store.asked_policy_of == 7, "the client's own thresholds"


def test_la_preuve_donne_l_identite_du_compte_puis_le_detail_du_probleme():
    account = stored(5, "j.martin@contoso.com", display_name="Jeanne Martin", synced_from_on_premises=True,
                     auth_methods=(AuthMethod.PHONE,), last_successful_sign_in_at=NOW - timedelta(days=200))
    findings = audit(InMemoryIdentityStore(BREAKGLASS, account)).run(3, 7, 42)

    inactive = next(f for f in findings if f.plugin_id == "identity.account_inactive")
    assert inactive.evidence.splitlines() == [
        "Account: j.martin@contoso.com",
        "Name: Jeanne Martin",
        "Type: member, enabled, synchronised from AD",
        "MFA methods: phone",
        f"Last sign-in: {(NOW - timedelta(days=200)).date().isoformat()}",
    ]


def test_un_constat_garde_son_empreinte_d_un_audit_a_l_autre_meme_quand_la_duree_change():
    def inactive_since(days):
        account = stored(5, "j.martin@contoso.com", last_successful_sign_in_at=NOW - timedelta(days=days))
        return audit(InMemoryIdentityStore(BREAKGLASS, account)).run(3, 7, 42)[0]

    first, later = inactive_since(100), inactive_since(130)

    assert first.title != later.title
    assert first.fingerprint == later.fingerprint


def test_le_meme_probleme_sur_deux_comptes_donne_deux_empreintes():
    other = stored(3, "admin2@contoso.com", roles=(GA,), auth_methods=(), mfa_registered=False)

    findings = audit(InMemoryIdentityStore(BREAKGLASS, ADMIN_WITHOUT_MFA, other)).run(3, 7, 42)

    assert len({f.fingerprint for f in findings}) == 2


def test_un_constat_de_l_annuaire_n_est_rattache_a_aucun_compte():
    store = InMemoryIdentityStore(stored(1, "j.martin@contoso.com"))

    [finding] = audit(store).run(3, 7, 42)

    assert (finding.plugin_id, finding.title) == ("identity.emergency_account_missing", "No emergency access account identified")
    assert (finding.directory_account_id, finding.affected) == (None, "Directory")


def test_les_constats_de_l_annuaire_de_deux_connexions_ne_se_confondent_pas():
    store = InMemoryIdentityStore(stored(1, "j.martin@contoso.com"))

    assert audit(store).run(3, 7, 42)[0].fingerprint != audit(store).run(4, 7, 42)[0].fingerprint


def test_ce_qui_n_a_pas_pu_etre_verifie_donne_un_constat_informatif():
    unknown = stored(1, "j.martin@contoso.com", auth_methods=None, mfa_registered=None, roles=None,
                     last_successful_sign_in_at=None, sign_ins_known=False)

    [note] = [f for f in audit(InMemoryIdentityStore(BREAKGLASS, unknown)).run(3, 7, 42) if f.severity == "info"]

    assert (note.plugin_id, note.title) == ("identity.audit_incomplete", "Account audit incomplete")
    assert "MFA registration could not be read for 1 account " in note.description
    assert "Directory.Read.All" in note.description and "Entra ID P1" in note.description
    assert note.directory_account_id is None


def test_un_audit_complet_n_ajoute_aucune_note():
    findings = audit(InMemoryIdentityStore(BREAKGLASS, ADMIN_WITHOUT_MFA)).run(3, 7, 42)

    assert all(f.plugin_id != "identity.audit_incomplete" for f in findings)


def test_apres_une_collecte_en_echec_les_comptes_precedents_sont_audites_et_c_est_dit():
    failed = DirectoryState(datetime(2026, 12, 1, 6, 0, tzinfo=timezone.utc), "error", "Graph API 503")

    findings = audit(InMemoryIdentityStore(BREAKGLASS, ADMIN_WITHOUT_MFA, state=failed)).run(3, 7, 42)

    assert {f.plugin_id for f in findings} == {"identity.admin_without_mfa", "identity.audit_incomplete"}
    note = next(f for f in findings if f.severity == "info")
    assert "Graph API 503" in note.description and "2026-12-01" in note.description


def test_un_annuaire_jamais_collecte_ne_donne_que_la_raison():
    failed = DirectoryState(None, "error", "AADSTS7000215: invalid client secret")

    [note] = audit(InMemoryIdentityStore(state=failed)).run(3, 7, 42)

    assert "invalid client secret" in note.description and "no account was audited" in note.description


def test_un_annuaire_vide_apres_une_collecte_en_echec_ne_pretend_pas_avoir_audite_des_comptes():
    failed = DirectoryState(datetime(2026, 12, 1, 6, 0, tzinfo=timezone.utc), "error", "Graph API 503")

    [note] = audit(InMemoryIdentityStore(state=failed)).run(3, 7, 42)

    assert "no account was audited" in note.description


def test_le_mfa_inconnu_des_invites_et_des_comptes_desactives_n_est_pas_une_lacune():
    unknown = dict(auth_methods=None, mfa_registered=None)
    store = InMemoryIdentityStore(BREAKGLASS, stored(3, "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", account_type=AccountType.GUEST, **unknown),
                                  stored(4, "old@contoso.com", enabled=False, **unknown))

    assert all(f.plugin_id != "identity.audit_incomplete" for f in audit(store).run(3, 7, 42))


def test_un_annuaire_vide_ne_donne_rien():
    assert audit(InMemoryIdentityStore()).run(3, 7, 42) == []


class Exploding:
    def evaluate(self, *args):
        raise KeyError("odd data")


def test_une_regle_qui_echoue_n_empeche_pas_les_autres_et_est_signalee():
    auditor = IdentityAuditor([Exploding(), *default_account_rules()], [Exploding()], clock=lambda: NOW)

    findings = audit(InMemoryIdentityStore(BREAKGLASS, ADMIN_WITHOUT_MFA), auditor).run(3, 7, 42)

    assert "identity.admin_without_mfa" in {f.plugin_id for f in findings}
    note = next(f for f in findings if f.severity == "info")
    assert "3 account checks failed" in note.description  # once per account, once for the directory


def test_un_probleme_sans_compte_garde_sa_preuve():
    from app.identity.audit.service import account_finding

    issue = AccountIssue("too_many_global_admins", "6 Global Administrators", "medium", "d", "r",
                         evidence=(("Global Administrators", "a@x, b@x"),))

    assert account_finding(issue, 3, {}).evidence == "Global Administrators: a@x, b@x"


# ── Leaks ─────────────────────────────────────────────────────────────────────

from app.identity.audit.base import UserDevice  # noqa: E402
from app.identity.audit.service import LeakState  # noqa: E402
from app.identity.leaks.domain import ExposureKind, LeakExposure  # noqa: E402

STOLEN = LeakExposure("j.martin@contoso.com", "xposedornot", "AlienStealerLogs", "AlienStealerLogs",
                      kind=ExposureKind.STEALER_LOG, password_exposed=True, websites=("netflix.com",))
JMARTIN = stored(5, "j.martin@contoso.com", mail="j.martin@contoso.com")


def leak_findings(leaks, devices=None):
    store = InMemoryIdentityStore(BREAKGLASS, JMARTIN, leaks=leaks, devices=devices)
    return audit(store).run(3, 7, 42)


def test_un_infostealer_devient_un_constat_lie_au_compte_et_a_son_appareil():
    devices = {"j.martin@contoso.com": (UserDevice(70, "PC-COMPTA-04"),)}

    [finding] = leak_findings(LeakState(NOW, "ok", "1 domain checked", (STOLEN,)), devices)

    assert (finding.plugin_id, finding.severity) == ("identity.infostealer_credentials", "critical")
    assert (finding.directory_account_id, finding.device_id) == (5, 70)
    assert "Devices of the user: PC-COMPTA-04" in finding.evidence


def test_sans_surveillance_des_fuites_rien_n_est_dit_des_fuites():
    assert leak_findings(None) == []


def test_sans_exposition_les_appareils_ne_sont_pas_lus():
    class NoDevices(InMemoryIdentityStore):
        def user_devices(self, workspace_id):
            raise AssertionError("devices read for nothing")

    assert audit(NoDevices(BREAKGLASS, JMARTIN, leaks=LeakState(NOW, "ok", "", ()))).run(3, 7, 42) == []


def test_une_verification_des_fuites_incomplete_ou_en_echec_est_dite():
    partial = LeakState(NOW, "partial", "1 domain checked. Not checked: xposedornot — fabrikam.com: not verified", ())
    failed = LeakState(NOW, "error", "XposedOrNot refused the API key", (STOLEN,))
    never = LeakState(None, "error", "No leak provider is configured", ())

    notes = {name: next(f for f in leak_findings(state) if f.severity == "info").description
             for name, state in (("partial", partial), ("failed", failed), ("never", never))}

    assert "Data leak check incomplete: 1 domain checked. Not checked: xposedornot — fabrikam.com" in notes["partial"]
    assert "last data leak check failed (XposedOrNot refused the API key): the leaks found until 2026-12-04" in notes["failed"]
    assert "Data leaks were not checked (No leak provider is configured)." in notes["never"]


def test_les_fuites_deja_connues_restent_signalees_quand_la_verification_echoue():
    findings = leak_findings(LeakState(NOW, "error", "XposedOrNot down", (STOLEN,)))

    assert "identity.infostealer_credentials" in {f.plugin_id for f in findings}


# ── Entra ID Protection ───────────────────────────────────────────────────────

from app.identity.protection.domain import LeakedCredentialDetection  # noqa: E402

DETECTION = LeakedCredentialDetection("det-1", "ext-5", "j.martin@contoso.com", NOW - timedelta(days=2), "atRisk", "high")


def protection_findings(protection):
    return audit(InMemoryIdentityStore(BREAKGLASS, JMARTIN, protection=protection)).run(3, 7, 42)


def test_un_mot_de_passe_valide_detecte_par_microsoft_devient_un_constat_critique_du_compte():
    [finding] = protection_findings(ProtectionState(NOW, "ok", "1 detection", (DETECTION,)))

    assert (finding.plugin_id, finding.severity, finding.directory_account_id) == (
        "identity.entra_leaked_credentials", "critical", 5)
    assert finding.title == "Valid password found in a leak by Microsoft — j.martin@contoso.com"


def test_sans_p2_l_audit_n_est_pas_dit_incomplet():
    assert protection_findings(ProtectionState(NOW, "no_p2", "No Microsoft Entra ID P2", ())) == []


def test_une_verification_entra_id_protection_en_echec_est_dite_et_garde_les_detections():
    failed = protection_findings(ProtectionState(NOW, "error", "IdentityRiskEvent.Read.All missing", (DETECTION,)))
    never = protection_findings(ProtectionState(None, "error", "IdentityRiskEvent.Read.All missing", ()))

    assert "identity.entra_leaked_credentials" in {f.plugin_id for f in failed}
    note = next(f for f in failed if f.severity == "info").description
    assert "last Entra ID Protection check failed (IdentityRiskEvent.Read.All missing): the detections read until 2026-12-04" in note
    assert "Leaked credentials detected by Entra ID Protection were not checked (IdentityRiskEvent.Read.All missing)." in (
        next(f for f in never if f.severity == "info").description)
