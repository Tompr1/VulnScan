"""
Account audit rules and policy: each rule on hand-built accounts, the
"unknown is not none" principle, emergency accounts.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.identity.audit.base import AuditContext, IdentityAuditPolicy
from app.identity.audit.rules import (
    EmergencyAccountRule,
    GlobalAdminCountRule,
    GuestRule,
    InactiveAccountRule,
    MfaRule,
    PasswordAgeRule,
    PasswordNeverExpiresRule,
)
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole

NOW = datetime(2026, 12, 4, 6, 0, tzinfo=timezone.utc)
GA = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")
HELPDESK = DirectoryRole("Helpdesk Administrator", "729827e3-9c14-49f7-bb1b-9608f156bbb8")
READER = DirectoryRole("Directory Readers", "88d8e3e3-8f55-4a1e-953a-9b9898b8876b")


def days_ago(days):
    return NOW - timedelta(days=days)


def account(external_id="u1", upn="j.martin@contoso.com", **overrides):
    """An enabled member, well configured: MFA by app, used yesterday."""
    values = dict(
        display_name="Jeanne Martin", created_at=days_ago(400), last_successful_sign_in_at=days_ago(1),
        password_changed_at=days_ago(30), auth_methods=(AuthMethod.AUTHENTICATOR_APP,), mfa_registered=True, roles=(),
    )
    values.update(overrides)
    return DirectoryAccount(external_id, upn, **values)


def guest(**overrides):
    values = dict(account_type=AccountType.GUEST, display_name="Ann (Fabrikam)", auth_methods=None, mfa_registered=None,
                  password_changed_at=None)
    values.update(overrides)
    return account("g1", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", **values)


def breakglass(**overrides):
    values = dict(display_name="Break glass 1", roles=(GA,), auth_methods=(AuthMethod.FIDO2,), last_successful_sign_in_at=None,
                  password_never_expires=True, password_changed_at=days_ago(60))
    values.update(overrides)
    return account("bg1", "breakglass1@contoso.onmicrosoft.com", **values)


def context(*accounts, **policy):
    return AuditContext(NOW, IdentityAuditPolicy(**policy), tuple(accounts))


def check(rule, a, **policy):
    return [(i.rule, i.severity) for i in rule.evaluate(a, context(a, **policy))]


# ── MFA ───────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("roles", "expected"),
    [((), "user_without_mfa", ), ((READER,), "user_without_mfa"), ((HELPDESK,), "admin_without_mfa"), (None, "user_without_mfa")],
)
def test_un_compte_sans_mfa_est_signale_et_critique_s_il_a_un_role_privilegie(roles, expected):
    severity = {"user_without_mfa": "high", "admin_without_mfa": "critical"}[expected]

    assert check(MfaRule(), account(auth_methods=(AuthMethod.EMAIL,), mfa_registered=False, roles=roles)) == [(expected, severity)]


def test_l_administrateur_sans_mfa_nomme_ses_roles_privilegies():
    [issue] = MfaRule().evaluate(account(mfa_registered=False, auth_methods=(), roles=(GA, READER)), context())

    assert "Global Administrator" in issue.description and "Directory Readers" not in issue.description


def test_un_mfa_inconnu_ne_produit_aucun_constat():
    assert check(MfaRule(), account(auth_methods=None, mfa_registered=None)) == []


@pytest.mark.parametrize(
    "overrides",
    [{"enabled": False}, {"account_type": AccountType.GUEST}, {"upn": "breakglass@contoso.onmicrosoft.com"}],
)
def test_comptes_desactives_invites_et_comptes_d_urgence_echappent_a_la_regle_mfa(overrides):
    assert check(MfaRule(), account(mfa_registered=False, auth_methods=(), **overrides)) == []


@pytest.mark.parametrize(
    ("methods", "roles", "expected"),
    [
        ((AuthMethod.PHONE, AuthMethod.EMAIL), (), [("mfa_sms_only", "medium")]),
        ((AuthMethod.PHONE,), (HELPDESK,), [("mfa_sms_only", "high")]),
        ((AuthMethod.PHONE, AuthMethod.AUTHENTICATOR_APP), (), []),
        ((AuthMethod.AUTHENTICATOR_APP,), (), []),
    ],
)
def test_le_sms_comme_seul_second_facteur_est_signale(methods, roles, expected):
    assert check(MfaRule(), account(auth_methods=methods, mfa_registered=True, roles=roles)) == expected


# ── Inactivity ────────────────────────────────────────────────────────────────

def test_un_compte_actif_inutilise_depuis_plus_que_le_seuil_est_signale_avec_sa_duree():
    [issue] = InactiveAccountRule().evaluate(account(last_successful_sign_in_at=days_ago(120)), context())

    assert (issue.rule, issue.title, issue.severity) == ("account_inactive", "Enabled account unused for 120 days", "medium")
    assert issue.subject == "", "no count in what identifies the issue: it would be new every day"


@pytest.mark.parametrize(("days", "flagged"), [(90, False), (91, True)])
def test_le_seuil_d_inactivite_est_exclusif(days, flagged):
    assert bool(check(InactiveAccountRule(), account(last_successful_sign_in_at=days_ago(days)))) is flagged


def test_le_seuil_d_inactivite_vient_de_la_politique_du_client():
    a = account(last_successful_sign_in_at=days_ago(45))

    assert (check(InactiveAccountRule(), a), check(InactiveAccountRule(), a, inactive_days=30)) == (
        [], [("account_inactive", "medium")])


def test_un_compte_jamais_utilise_compte_depuis_sa_creation():
    recent = account(last_successful_sign_in_at=None, created_at=days_ago(10))
    old = account(last_successful_sign_in_at=None, created_at=days_ago(200), roles=(GA,))

    [issue] = InactiveAccountRule().evaluate(old, context())

    assert check(InactiveAccountRule(), recent) == []
    assert (issue.title, issue.severity) == ("Enabled account never used", "high")


def test_sans_les_connexions_l_inactivite_n_est_pas_evaluee():
    unknown = account(last_successful_sign_in_at=None, sign_ins_known=False, created_at=days_ago(900))

    assert check(InactiveAccountRule(), unknown) == []


@pytest.mark.parametrize("overrides", [{"enabled": False}, {"account_type": AccountType.GUEST}])
def test_l_inactivite_ne_vise_que_les_membres_actifs(overrides):
    assert check(InactiveAccountRule(), account(last_successful_sign_in_at=days_ago(400), **overrides)) == []


def test_un_compte_d_urgence_inutilise_est_normal():
    assert check(InactiveAccountRule(), breakglass(last_successful_sign_in_at=days_ago(400))) == []


# ── Passwords ─────────────────────────────────────────────────────────────────

def test_un_mot_de_passe_trop_ancien_est_signale_plus_fort_pour_un_administrateur():
    [issue] = PasswordAgeRule().evaluate(account(password_changed_at=days_ago(500)), context())

    assert (issue.rule, issue.title, issue.severity) == ("password_not_changed", "Password unchanged for 500 days", "low")
    assert check(PasswordAgeRule(), account(password_changed_at=days_ago(500), roles=(GA,))) == [("password_not_changed", "medium")]
    assert check(PasswordAgeRule(), account(password_changed_at=days_ago(500)), password_max_age_days=600) == []


@pytest.mark.parametrize("overrides", [{"password_changed_at": None}, {"enabled": False}, {"password_changed_at": days_ago(365)}])
def test_un_mot_de_passe_sans_date_ou_dans_le_seuil_n_est_pas_signale(overrides):
    assert check(PasswordAgeRule(), account(**overrides)) == []


def test_le_mot_de_passe_d_un_invite_n_est_pas_audite_chez_nous():
    assert check(PasswordAgeRule(), guest(password_changed_at=days_ago(900))) == []


def test_un_mot_de_passe_qui_n_expire_jamais_est_signale_sauf_s_il_vient_de_l_ad_ou_d_un_compte_d_urgence():
    assert check(PasswordNeverExpiresRule(), account(password_never_expires=True)) == [("password_never_expires", "low")]
    assert check(PasswordNeverExpiresRule(), account(password_never_expires=True, synced_from_on_premises=True)) == []
    assert check(PasswordNeverExpiresRule(), breakglass()) == []
    assert check(PasswordNeverExpiresRule(), account()) == []


# ── Guests ────────────────────────────────────────────────────────────────────

def test_un_invite_inactif_ou_jamais_venu_est_signale():
    assert check(GuestRule(), guest(last_successful_sign_in_at=days_ago(100))) == [("guest_inactive", "medium")]
    assert check(GuestRule(), guest(last_successful_sign_in_at=None, created_at=days_ago(31))) == [("guest_never_used", "low")]
    assert check(GuestRule(), guest(last_successful_sign_in_at=None, created_at=days_ago(30))) == []
    assert check(GuestRule(), guest(last_successful_sign_in_at=days_ago(90))) == []


def test_les_seuils_des_invites_viennent_de_la_politique():
    a = guest(last_successful_sign_in_at=days_ago(40))

    assert check(GuestRule(), a, guest_inactive_days=30) == [("guest_inactive", "medium")]


def test_un_invite_avec_un_role_de_lecture_n_est_pas_un_invite_administrateur():
    assert check(GuestRule(), guest(roles=(READER,))) == []


def test_un_invite_administrateur_est_signale_meme_sans_les_connexions():
    a = guest(roles=(HELPDESK,), last_successful_sign_in_at=None, sign_ins_known=False)

    assert check(GuestRule(), a) == [("guest_privileged", "high")]


@pytest.mark.parametrize("a", [account(last_successful_sign_in_at=days_ago(400)), guest(enabled=False, roles=(GA,))])
def test_la_regle_des_invites_ignore_les_membres_et_les_invites_desactives(a):
    assert check(GuestRule(), a) == []


# ── Global Administrators ─────────────────────────────────────────────────────

def admins(count, **overrides):
    return [account(f"u{n}", f"admin{n}@contoso.com", roles=(GA,), **overrides) for n in range(count)]


def test_trop_d_administrateurs_globaux_donne_un_seul_constat_qui_les_liste():
    accounts = [*admins(6), account("u-helpdesk", roles=(HELPDESK,))]

    [issue] = GlobalAdminCountRule().evaluate(context(*accounts))

    assert (issue.rule, issue.title, issue.severity, issue.account) == ("too_many_global_admins", "6 Global Administrators", "medium", None)
    assert dict(issue.evidence)["Global Administrators"].split(", ") == [f"admin{n}@contoso.com" for n in range(6)]


def test_le_nombre_maximal_d_administrateurs_globaux_est_reglable_et_ne_compte_que_les_comptes_actifs():
    assert list(GlobalAdminCountRule().evaluate(context(*admins(5)))) == []
    assert list(GlobalAdminCountRule().evaluate(context(*admins(5), *admins(3, enabled=False)))) == []
    assert len(list(GlobalAdminCountRule().evaluate(context(*admins(3), max_global_admins=2)))) == 1


def test_sans_les_roles_les_administrateurs_globaux_ne_sont_pas_comptes():
    assert list(GlobalAdminCountRule().evaluate(context(*admins(6), account("u-x", roles=None)))) == []


# ── Emergency access accounts ─────────────────────────────────────────────────

def emergency(*accounts, **policy):
    return [(i.rule, i.subject, i.severity) for i in EmergencyAccountRule().evaluate(context(*accounts, **policy))]


def test_un_compte_d_urgence_bien_configure_ne_produit_aucun_constat():
    assert emergency(breakglass(), account()) == []


@pytest.mark.parametrize(
    ("overrides", "problem", "severity"),
    [
        ({"enabled": False}, "disabled", "high"),
        ({"synced_from_on_premises": True}, "synced", "high"),
        ({"roles": (HELPDESK,)}, "not_global_admin", "medium"),
        ({"auth_methods": (AuthMethod.EMAIL,), "mfa_registered": False}, "no_mfa", "high"),
        ({"auth_methods": (AuthMethod.AUTHENTICATOR_APP,), "mfa_registered": True}, "not_phishing_resistant", "medium"),
    ],
)
def test_chaque_defaut_d_un_compte_d_urgence_est_un_constat_distinct(overrides, problem, severity):
    assert emergency(breakglass(**overrides)) == [("emergency_account_misconfigured", problem, severity)]


def test_un_compte_d_urgence_sur_un_domaine_personnalise_est_signale():
    a = account("bg", "break-glass@contoso.com", roles=(GA,), auth_methods=(AuthMethod.FIDO2,))

    assert emergency(a) == [("emergency_account_misconfigured", "custom_domain", "low")]


def test_des_donnees_inconnues_ne_rendent_pas_un_compte_d_urgence_mal_configure():
    assert emergency(breakglass(roles=None, auth_methods=None, mfa_registered=None)) == []


def test_sans_compte_d_urgence_reconnu_un_constat_de_l_annuaire_le_signale():
    assert emergency(account(), *admins(2)) == [("emergency_account_missing", "", "low")]
    assert emergency() == [], "nothing collected: nothing to say"


def test_un_compte_d_urgence_declare_est_reconnu_quelle_que_soit_la_casse_de_son_upn():
    a = DirectoryAccount("u", "SOS@Contoso.onmicrosoft.com")

    assert IdentityAuditPolicy(emergency_accounts=("sos@contoso.onmicrosoft.com",)).is_emergency_account(a)


def test_les_comptes_d_urgence_declares_remplacent_la_reconnaissance_par_le_nom():
    declared = account("u-sos", "sos@contoso.onmicrosoft.com", roles=(GA,), auth_methods=(AuthMethod.FIDO2,))

    found = emergency(declared, breakglass(enabled=False), emergency_accounts=("SOS@contoso.onmicrosoft.com", "sos2@contoso.onmicrosoft.com"))

    assert found == [("emergency_account_missing", "sos2@contoso.onmicrosoft.com", "medium")]


# ── Policy ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("upn", "display_name", "expected"),
    [
        ("breakglass1@contoso.onmicrosoft.com", None, True),
        ("break-glass@contoso.com", None, True),
        ("compte.urgence@contoso.com", None, True),
        ("admin-sos@contoso.com", "Emergency access", True),
        ("bris-de-glace@contoso.com", None, True),
        ("j.martin@emergency-plumbing.com", None, False),  # the domain does not count
        ("j.martin@contoso.com", None, False),
    ],
)
def test_un_compte_d_urgence_est_reconnu_a_son_nom(upn, display_name, expected):
    a = DirectoryAccount("u", upn, display_name=display_name)

    assert IdentityAuditPolicy().is_emergency_account(a) is expected


def test_un_invite_n_est_jamais_reconnu_comme_compte_d_urgence_par_son_nom():
    assert not IdentityAuditPolicy().is_emergency_account(guest(display_name="Emergency contractor"))


def test_la_politique_se_stocke_et_se_relit_a_l_identique():
    policy = IdentityAuditPolicy(30, 180, 60, 14, 3, ("BG1@contoso.onmicrosoft.com",))

    assert IdentityAuditPolicy.from_stored(policy.to_stored()) == policy
    assert policy.emergency_accounts == ("bg1@contoso.onmicrosoft.com",)


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ({}, IdentityAuditPolicy()),
        ({"inactive_days": 0, "max_global_admins": "6"}, IdentityAuditPolicy()),
        ({"inactive_days": True}, IdentityAuditPolicy()),  # a boolean is not a number of days
        ({"inactive_days": 45, "emergency_accounts": ["not-an-upn"]}, IdentityAuditPolicy(inactive_days=45)),
    ],
)
def test_une_politique_stockee_invalide_garde_ses_valeurs_par_defaut(stored, expected):
    assert IdentityAuditPolicy.from_stored(stored) == expected


@pytest.mark.parametrize("values", [{"inactive_days": 0}, {"max_global_admins": 0}, {"emergency_accounts": ("bg",)}])
def test_une_politique_invalide_ne_peut_pas_etre_creee(values):
    with pytest.raises(ValueError):
        IdentityAuditPolicy(**values)
