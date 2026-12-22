"""
Directory dashboard: MFA share, exposed accounts, administrators — what is
unknown is counted as unknown, never as fine.
"""
from datetime import datetime, timezone

from app.identity.dashboard import summarize_directory
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole
from app.identity.leaks.domain import ExposureKind, LeakExposure
from app.identity.protection.domain import LeakedCredentialDetection

GA = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")
HELPDESK = DirectoryRole("Helpdesk Administrator", "729827e3-9c14-49f7-bb1b-9608f156bbb8")
AT = datetime(2026, 11, 30, tzinfo=timezone.utc)


def account(n, methods=(AuthMethod.AUTHENTICATOR_APP,), roles=(), **values):
    return DirectoryAccount(f"u{n}", f"user{n}@contoso.com", mail=f"user{n}@contoso.com", auth_methods=methods,
                            mfa_registered=None if methods is None else bool(methods), roles=roles, **values)


ADMIN = account(1, roles=(GA,), methods=(AuthMethod.FIDO2,))
HELPDESK_NO_MFA = account(2, roles=(HELPDESK,), methods=())
SMS = account(3, methods=(AuthMethod.PHONE,))
UNKNOWN = account(4, methods=None)
DISABLED = account(5, enabled=False, methods=())
GUEST = DirectoryAccount("u6", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", account_type=AccountType.GUEST, roles=())
DIRECTORY = (ADMIN, HELPDESK_NO_MFA, SMS, UNKNOWN, DISABLED, GUEST)


def test_les_comptes_sont_comptes_par_type_et_etat():
    assert summarize_directory(DIRECTORY)["accounts"] == {
        "total": 6, "members": 5, "enabled_members": 4, "guests": 1, "disabled": 1}


def test_la_part_de_mfa_porte_sur_les_membres_actifs_dont_les_methodes_sont_connues():
    assert summarize_directory(DIRECTORY)["mfa"] == {
        "with_mfa": 2, "without_mfa": 1, "unknown": 1, "percent": 67, "sms_only": 1, "phishing_resistant": 1}


def test_sans_aucune_methode_connue_la_part_de_mfa_est_inconnue():
    assert summarize_directory([UNKNOWN])["mfa"]["percent"] is None


def test_les_administrateurs_actifs_et_ceux_sans_mfa_sont_comptes():
    disabled_admin = account(7, roles=(GA,), enabled=False)

    assert summarize_directory([*DIRECTORY, disabled_admin])["admins"] == {
        "known": True, "total": 2, "global": 1, "without_mfa": 1, "guests": 0}


def test_des_roles_illisibles_ne_donnent_pas_zero_administrateur():
    admins = summarize_directory([account(1, roles=None), account(2, roles=None)])["admins"]

    assert admins["known"] is False and admins["total"] is None


def test_les_comptes_exposes_combinent_fuites_infostealers_et_entra_id_protection():
    exposures = [
        LeakExposure("user1@contoso.com", "xposedornot", "Adobe", "Adobe", password_exposed=False),
        LeakExposure("user2@contoso.com", "xposedornot", "AlienStealerLogs", "Stealer", kind=ExposureKind.STEALER_LOG, password_exposed=True),
        LeakExposure("user5@contoso.com", "xposedornot", "Adobe", "Adobe", password_exposed=True),  # disabled: not counted
        LeakExposure("ancien@contoso.com", "xposedornot", "Adobe", "Adobe"),
    ]
    detections = [LeakedCredentialDetection("d1", "u3", "user3@contoso.com", AT, "atRisk"),
                  LeakedCredentialDetection("d2", "u4", "user4@contoso.com", AT, "remediated")]

    assert summarize_directory(DIRECTORY, exposures, detections)["exposure"] == {
        "accounts": 3, "percent": 75, "with_password": 2, "infostealer": 1, "entra_detections": 1,
        "addresses_without_account": 1}


def test_les_comptes_a_probleme_sont_comptes_par_gravite_la_plus_haute():
    issues = summarize_directory(DIRECTORY, worst_issue={"u1": "critical", "u2": "critical", "u3": "medium", "zz": "high"})["issues"]

    assert issues == {"critical": 2, "high": 0, "medium": 1, "low": 0, "with_issues": 3}


def test_un_annuaire_vide_ne_divise_pas_par_zero():
    summary = summarize_directory([])

    assert (summary["mfa"]["percent"], summary["exposure"]["percent"], summary["admins"]["total"]) == (None, None, 0)
