"""
Leak rules: exposures crossed with accounts — infostealers first, then
password leaks dated against the account's last password change.
"""
from datetime import date, datetime, timezone

import pytest

from app.identity.audit.base import AuditContext, UserDevice
from app.identity.audit.leak_rules import BreachRule, InfostealerRule, LeakedAddressWithoutAccountRule
from app.identity.domain import AccountType, DirectoryAccount, DirectoryRole
from app.identity.leaks.domain import ExposureKind, LeakExposure

NOW = datetime(2026, 12, 4, 6, 0, tzinfo=timezone.utc)
JUNE = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
GA = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")


def account(**overrides):
    values = dict(mail="j.martin@contoso.com", aliases=("jm@contoso.com",), password_changed_at=JUNE, roles=())
    values.update(overrides)
    return DirectoryAccount("u1", "j.martin@contoso.com", **values)


def breach(email="j.martin@contoso.com", leak="Adobe", leaked_on=date(2026, 9, 1), password=True, **values):
    return LeakExposure(email, values.pop("source", "hibp"), leak, values.pop("title", leak), leaked_on=leaked_on,
                        password_exposed=password, **values)


def stolen(email="j.martin@contoso.com", websites=("netflix.com",), source="hibp", leak="stealer_logs"):
    return LeakExposure(email, source, leak, "Infostealer logs (HIBP)", kind=ExposureKind.STEALER_LOG,
                        password_exposed=True, websites=websites)


def context(*exposures, accounts=(), devices=None):
    return AuditContext(NOW, accounts=tuple(accounts), exposures=tuple(exposures), devices=devices or {})


def issues(rule, a, *exposures, devices=None):
    return list(rule.evaluate(a, context(*exposures, accounts=(a,), devices=devices)))


# ── Breaches ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("leaked_on", "password", "changed", "title", "severity"),
    [
        (date(2026, 9, 1), True, JUNE, "Password leaked after its last change", "critical"),
        (date(2026, 6, 1), True, JUNE, "Old password leaked", "medium"),  # same day: not after
        (date(2020, 1, 1), True, JUNE, "Old password leaked", "medium"),
        (None, True, JUNE, "Password leaked", "high"),
        (date(2026, 9, 1), True, None, "Password leaked", "high"),
        (date(2026, 9, 1), None, JUNE, "Address in leaked credentials", "medium"),
        (date(2026, 9, 1), False, JUNE, "Address in a data breach", "low"),
    ],
)
def test_la_gravite_d_une_fuite_depend_du_mot_de_passe_et_de_sa_date(leaked_on, password, changed, title, severity):
    [issue] = issues(BreachRule(), account(password_changed_at=changed), breach(leaked_on=leaked_on, password=password))

    assert (issue.rule, issue.title, issue.severity) == ("account_in_breach", f"{title} (Adobe)", severity)


def test_une_fuite_critique_dit_les_deux_dates_et_sa_source():
    [issue] = issues(BreachRule(), account(), breach(published_at=datetime(2026, 10, 2, tzinfo=timezone.utc),
                                                     data_classes=("Email addresses", "Passwords")))

    assert "2026-09-01" in issue.description and "2026-06-01" in issue.description
    assert dict(issue.evidence) == {
        "Addresses": "j.martin@contoso.com", "Leak": "Adobe (hibp)", "Leaked on": "2026-09-01",
        "Published by the provider": "2026-10-02", "Leaked data": "Email addresses, Passwords",
        "Password or hash leaked": "yes", "Account password last changed": "2026-06-01",
    }
    assert issue.references == ("https://haveibeenpwned.com",)
    assert issue.subject == "hibp:Adobe", "the leak identifies the issue: a new leak is a new alert"


def test_une_meme_fuite_sur_deux_adresses_du_compte_donne_un_seul_constat():
    [issue] = issues(BreachRule(), account(), breach(password=False), breach("jm@contoso.com", password=True))

    assert issue.severity == "critical"
    assert dict(issue.evidence)["Addresses"] == "j.martin@contoso.com, jm@contoso.com"


def test_deux_fuites_donnent_deux_constats():
    found = issues(BreachRule(), account(), breach(leak="Adobe"), breach(leak="RecentSaaS"))

    assert [i.subject for i in found] == ["hibp:Adobe", "hibp:RecentSaaS"]


def test_l_adresse_d_un_administrateur_sans_mot_de_passe_est_moyenne():
    [issue] = issues(BreachRule(), account(roles=(GA,)), breach(password=False))

    assert issue.severity == "medium"


@pytest.mark.parametrize("a", [account(enabled=False), account(account_type=AccountType.GUEST)])
def test_les_comptes_desactives_et_invites_ne_sont_pas_concernes(a):
    assert issues(BreachRule(), a, breach()) == [] and issues(InfostealerRule(), a, stolen()) == []


def test_une_fuite_d_une_autre_adresse_ne_concerne_pas_le_compte():
    assert issues(BreachRule(), account(), breach("autre@contoso.com")) == []


def test_un_fournisseur_sans_reference_n_en_donne_pas():
    [issue] = issues(BreachRule(), account(), breach(source="snusbase", leak="snusbase", leaked_on=None))

    assert issue.references == () and issue.subject == "snusbase:snusbase"


# ── Infostealers ──────────────────────────────────────────────────────────────

def test_un_infostealer_est_critique_et_signale_la_connexion_microsoft_capturee():
    [issue] = issues(InfostealerRule(), account(), stolen(websites=("netflix.com", "login.microsoftonline.com")))

    assert (issue.rule, issue.severity, issue.subject) == ("infostealer_credentials", "critical", "hibp:stealer_logs")
    assert dict(issue.evidence)["Microsoft 365 or company sign-in captured"] == "login.microsoftonline.com"
    assert "Microsoft 365 or company sign-in included" in issue.description


@pytest.mark.parametrize(("site", "corporate"), [("intranet.contoso.com", True), ("contoso.com", True),
                                                 ("notcontoso.com", False), ("outlook.office.com", True)])
def test_un_site_de_l_entreprise_capture_est_reconnu(site, corporate):
    [issue] = issues(InfostealerRule(), account(), stolen(websites=(site,)))

    assert (dict(issue.evidence)["Microsoft 365 or company sign-in captured"] != "no") is corporate


def test_un_infostealer_est_rattache_a_l_unique_appareil_de_l_utilisateur():
    one = {"j.martin@contoso.com": (UserDevice(7, "PC-COMPTA-04"),)}
    two = {"j.martin@contoso.com": (UserDevice(7, "PC-COMPTA-04"), UserDevice(8, "MAC-JM"))}

    [single] = issues(InfostealerRule(), account(), stolen(), devices=one)
    [several] = issues(InfostealerRule(), account(), stolen(), devices=two)
    [none] = issues(InfostealerRule(), account(), stolen())

    assert (single.device_id, several.device_id, none.device_id) == (7, None, None)
    assert dict(several.evidence)["Intune devices of the user"] == "PC-COMPTA-04, MAC-JM"
    assert "personal" in dict(none.evidence)["Intune devices of the user"]


def test_une_longue_liste_de_sites_est_tronquee():
    [issue] = issues(InfostealerRule(), account(), stolen(websites=tuple(f"site{n:02}.example" for n in range(20))))

    assert dict(issue.evidence)["Credentials captured for"].endswith("site14.example … and 5 more")


def test_chaque_regle_ne_traite_que_son_type_d_exposition():
    assert issues(InfostealerRule(), account(), breach()) == []
    assert issues(BreachRule(), account(), stolen()) == []


# ── Leaked addresses without an account ───────────────────────────────────────

def test_les_adresses_qui_fuient_sans_compte_forment_un_constat_de_l_annuaire():
    accounts = (account(), account(enabled=False, mail="ancien@contoso.com", aliases=()))
    exposures = (breach(), breach("ancien@contoso.com"), breach("rh@contoso.com"), breach("compta@contoso.com", leak="X"))

    [issue] = LeakedAddressWithoutAccountRule().evaluate(context(*exposures, accounts=accounts))

    assert (issue.title, issue.severity, issue.account) == ("2 leaked addresses match no account", "low", None)
    assert dict(issue.evidence)["Addresses"] == "compta@contoso.com, rh@contoso.com"


def test_un_infostealer_sur_une_adresse_sans_compte_est_grave():
    [issue] = LeakedAddressWithoutAccountRule().evaluate(context(stolen("partage@contoso.com"), accounts=(account(),)))

    assert (issue.title, issue.severity) == ("1 leaked address matches no account", "high")


def test_sans_adresse_orpheline_aucun_constat():
    assert list(LeakedAddressWithoutAccountRule().evaluate(context(breach(), accounts=(account(),)))) == []


def test_un_role_de_lecture_ne_rend_pas_une_fuite_sans_mot_de_passe_plus_grave():
    reader = DirectoryRole("Directory Readers", "88d8e3e3-8f55-4a1e-953a-9b9898b8876b")

    [issue] = issues(BreachRule(), account(roles=(reader,)), breach(password=False))

    assert issue.severity == "low"


def test_les_appareils_sont_retrouves_quelle_que_soit_la_casse_de_l_upn():
    a = DirectoryAccount("u1", "J.Martin@Contoso.com", mail="j.martin@contoso.com")

    [issue] = issues(InfostealerRule(), a, stolen(), devices={"j.martin@contoso.com": (UserDevice(7, "PC-COMPTA-04"),)})

    assert issue.device_id == 7
