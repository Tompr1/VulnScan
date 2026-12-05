from datetime import datetime, timezone

import httpx
import pytest

from app.identity.domain import AccountType, AuthMethod, DirectoryRole
from app.identity.entra.source import EntraDirectorySource
from app.inventory.intune.graph_client import GraphPermissionError
from tests.unit.identity import entra_fixtures as fx
from tests.unit.identity.directory_source_contract import assert_satisfies_directory_source_contract
from tests.unit.inventory.graph_fakes import FakeGraph, graph_page

USERS = "/v1.0/users"
REPORT = "/v1.0/reports/authenticationMethods/userRegistrationDetails"
ROLES = "/v1.0/directoryRoles"
NOW = datetime(2026, 12, 4, 6, 0, tzinfo=timezone.utc)
GLOBAL_ADMIN = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")
HELPDESK = DirectoryRole("Helpdesk Administrator", "729827e3-9c14-49f7-bb1b-9608f156bbb8")


def forbidden(code="Authorization_RequestDenied"):
    return httpx.Response(403, json={"error": {"code": code, "message": "Insufficient privileges to complete the operation."}})


NO_PREMIUM = "Authentication_RequestFromNonPremiumTenantOrB2CTenant"


def users_route(users, sign_ins=True):
    """Answers like Graph: signInActivity is refused when it cannot be read."""
    def handle(request):
        if "signInActivity" in request.url.params.get("$select", "") and sign_ins is not True:
            return forbidden(sign_ins)
        return graph_page(users if sign_ins is True else fx.without_sign_ins(*users))
    return handle


def fake_entra(users=fx.USERS, sign_ins=True, report=True, methods=True, roles=True):
    routes = {("GET", USERS): users_route(users, sign_ins)}
    # report: True (the fixtures), False (refused) or the rows to answer.
    rows = report if isinstance(report, list) else fx.REGISTRATIONS
    routes[("GET", REPORT)] = graph_page(rows) if report is not False else forbidden()
    for user_id, items in fx.METHODS.items():
        routes[("GET", f"{USERS}/{user_id}/authentication/methods")] = graph_page(items) if methods else forbidden()
    if roles:
        routes[("GET", ROLES)] = graph_page([fx.GLOBAL_ADMIN_ROLE, fx.HELPDESK_ROLE])
        for role_id, members in fx.ROLE_MEMBERS.items():
            routes[("GET", f"{ROLES}/{role_id}/members")] = graph_page(members)
        for group_id, members in fx.GROUP_USERS.items():
            routes[("GET", f"/v1.0/groups/{group_id}/transitiveMembers/microsoft.graph.user")] = graph_page(members)
    else:
        routes[("GET", ROLES)] = forbidden()
    return FakeGraph(routes)


def source(graph: FakeGraph) -> EntraDirectorySource:
    return EntraDirectorySource(graph.client(), clock=lambda: NOW)


def by_id(snapshot):
    return {account.external_id: account for account in snapshot.accounts}


def test_la_source_entra_respecte_le_contrat_des_sources_d_annuaire():
    assert_satisfies_directory_source_contract(source(fake_entra()))


def test_un_compte_entra_est_converti_avec_tous_ses_attributs():
    admin = by_id(source(fake_entra()).collect())["u-admin"]

    assert (admin.user_principal_name, admin.display_name, admin.mail) == (
        "admin@contoso.onmicrosoft.com", "Admin Contoso", "admin@contoso.com")
    assert admin.aliases == ("it@contoso.com",)
    assert (admin.enabled, admin.account_type, admin.department, admin.job_title) == (True, AccountType.MEMBER, "IT", "Administrateur")
    assert admin.created_at == datetime(2024, 1, 15, 9, 0, tzinfo=timezone.utc)
    assert admin.password_changed_at == datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    assert (admin.password_never_expires, admin.synced_from_on_premises) == (True, False)
    assert admin.last_sign_in_at == datetime(2026, 12, 3, 8, 0, tzinfo=timezone.utc)
    assert admin.last_non_interactive_sign_in_at == datetime(2026, 12, 4, 5, 0, tzinfo=timezone.utc)


def test_un_compte_invite_et_desactive_est_reconnu():
    guest = by_id(source(fake_entra()).collect())["u-guest"]

    assert (guest.account_type, guest.enabled, guest.aliases) == (AccountType.GUEST, False, ())


def test_une_connexion_jamais_faite_n_a_pas_de_date():
    jmartin = by_id(source(fake_entra()).collect())["u-jmartin"]

    assert (jmartin.last_sign_in_at, jmartin.last_non_interactive_sign_in_at, jmartin.synced_from_on_premises) == (None, None, True)
    assert jmartin.sign_ins_known, "never signed in is known, not unknown"


def test_les_methodes_mfa_viennent_du_rapport_d_enregistrement_en_une_requete():
    graph = fake_entra()

    accounts = by_id(source(graph).collect())

    assert accounts["u-admin"].auth_methods == (AuthMethod.AUTHENTICATOR_APP, AuthMethod.EMAIL, AuthMethod.FIDO2)
    assert (accounts["u-admin"].mfa_registered, accounts["u-jmartin"].mfa_registered) == (True, False)
    assert not any("/authentication/methods" in r.url.path for r in graph.requests)


def test_sans_licence_p1_les_methodes_sont_lues_compte_par_compte_sans_le_mot_de_passe():
    graph = fake_entra(report=False)

    snapshot = source(graph).collect()

    accounts = by_id(snapshot)
    assert accounts["u-admin"].auth_methods == (AuthMethod.AUTHENTICATOR_APP, AuthMethod.FIDO2)
    assert (accounts["u-jmartin"].auth_methods, accounts["u-jmartin"].mfa_registered) == ((AuthMethod.PHONE,), True)
    assert snapshot.unavailable == ()


def test_les_methodes_d_un_invite_ne_sont_pas_demandees_et_restent_inconnues():
    graph = fake_entra(report=False)

    guest = by_id(source(graph).collect())["u-guest"]

    assert (guest.auth_methods, guest.mfa_registered) == (None, None)
    assert not any("u-guest/authentication" in r.url.path for r in graph.requests)


def test_sans_aucune_permission_mfa_les_methodes_restent_inconnues_et_l_absence_est_expliquee():
    graph = fake_entra(report=False, methods=False)

    snapshot = source(graph).collect()

    assert all(a.auth_methods is None and a.mfa_registered is None for a in snapshot.accounts)
    [note] = [n for n in snapshot.unavailable if "MFA" in n]
    assert "AuditLog.Read.All" in note and "UserAuthenticationMethod.Read.All" in note
    assert sum("/authentication/methods" in r.url.path for r in graph.requests) == 1, "stops at the first refusal"


def test_sans_licence_p1_les_comptes_sont_relus_sans_les_dernieres_connexions():
    graph = fake_entra(sign_ins=NO_PREMIUM)

    snapshot = source(graph).collect()

    assert len(snapshot.accounts) == 3
    assert all(a.last_sign_in_at is None and not a.sign_ins_known for a in snapshot.accounts)
    assert any("last sign-ins" in n and "Entra ID P1" in n for n in snapshot.unavailable)


def test_sans_la_permission_des_journaux_les_dernieres_connexions_nomment_la_permission():
    snapshot = source(fake_entra(sign_ins="Authorization_RequestDenied")).collect()

    assert any("last sign-ins" in n and "AuditLog.Read.All" in n for n in snapshot.unavailable)


def test_un_role_donne_directement_ou_par_un_groupe_est_rattache_au_compte():
    accounts = by_id(source(fake_entra()).collect())

    assert accounts["u-admin"].roles == (GLOBAL_ADMIN,)
    assert accounts["u-jmartin"].roles == (HELPDESK,)
    assert (accounts["u-guest"].roles, accounts["u-guest"].is_admin) == ((), False)


def test_sans_permission_sur_les_roles_ils_restent_inconnus_et_non_vides():
    snapshot = source(fake_entra(roles=False)).collect()

    assert all(a.roles is None and a.is_admin is None for a in snapshot.accounts)
    assert any("admin roles" in n and "Directory.Read.All" in n for n in snapshot.unavailable)


def test_sans_permission_sur_les_comptes_la_collecte_echoue_en_nommant_user_read_all():
    graph = FakeGraph({("GET", USERS): forbidden()})

    with pytest.raises(GraphPermissionError, match="User.Read.All"):
        source(graph).collect()


def test_les_comptes_invalides_sont_ecartes_et_comptes_sans_bloquer_la_collecte():
    snapshot = source(fake_entra(users=(fx.ADMIN, fx.INVALID_USER))).collect()

    assert [a.external_id for a in snapshot.accounts] == ["u-admin"]
    assert snapshot.skipped == 1


def test_seuls_les_champs_utiles_sont_demandes_a_graph():
    graph = fake_entra()

    source(graph).collect()

    selected = graph.graph_calls()[0].url.params["$select"].split(",")
    assert {"userPrincipalName", "proxyAddresses", "lastPasswordChangeDateTime", "signInActivity"} <= set(selected)
    assert "employeeId" not in selected and "mobilePhone" not in selected


def test_le_test_d_acces_liste_ce_qui_peut_etre_lu_sans_lever_d_erreur():
    checks = {c.name: c for c in source(fake_entra(report=False, roles=False)).check_access()}

    assert (checks["users"].ok, checks["users"].required) == (True, True)
    assert (checks["mfa_methods"].ok, checks["sign_in_activity"].ok) == (True, True)
    assert not checks["mfa_report"].ok and "AuditLog.Read.All" in checks["mfa_report"].detail
    assert not checks["roles"].ok and not checks["roles"].required


def test_le_test_d_acces_signale_les_comptes_illisibles_comme_bloquants():
    graph = FakeGraph({("GET", USERS): forbidden(), ("GET", REPORT): forbidden(), ("GET", ROLES): forbidden()})

    checks = {c.name: c for c in source(graph).check_access()}

    assert (checks["users"].ok, checks["users"].required) == (False, True)
    assert "User.Read.All" in checks["users"].detail
    assert not checks["mfa_methods"].ok
