from datetime import datetime, timezone

import pytest

from app.identity.domain import AuthMethod, DirectoryAccount, DirectoryRole

AT = datetime(2026, 12, 4, tzinfo=timezone.utc)


def account(**overrides):
    values = {"external_id": "u1", "user_principal_name": "j.martin@contoso.com"}
    values.update(overrides)
    return DirectoryAccount(**values)


@pytest.mark.parametrize("overrides", [{"external_id": " "}, {"user_principal_name": ""}])
def test_un_compte_sans_identifiant_ni_upn_ne_peut_pas_etre_cree(overrides):
    with pytest.raises(ValueError):
        account(**overrides)


def test_une_date_sans_fuseau_est_refusee():
    with pytest.raises(ValueError, match="password_changed_at"):
        account(password_changed_at=datetime(2026, 12, 4))


def test_les_adresses_sont_normalisees_et_l_adresse_principale_n_est_pas_un_alias():
    a = account(mail=" J.Martin@Contoso.com ", aliases=("j.martin@contoso.com", "JM@contoso.com", "jm@contoso.com", "pas-une-adresse"))

    assert (a.mail, a.aliases) == ("j.martin@contoso.com", ("jm@contoso.com",))


def test_les_adresses_d_un_compte_incluent_l_upn_mais_pas_celui_reecrit_d_un_invite():
    member = account(mail="jeanne@contoso.com", aliases=("jm@contoso.com",))
    guest = account(user_principal_name="ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", mail="ann@fabrikam.com")

    assert member.email_addresses == ("j.martin@contoso.com", "jeanne@contoso.com", "jm@contoso.com")
    assert guest.email_addresses == ("ann@fabrikam.com",)


def test_methodes_et_roles_sont_dedoublonnes_et_tries_pour_comparer_deux_collectes():
    role = DirectoryRole("Global Administrator", "62e9")
    a = account(auth_methods=(AuthMethod.PHONE, AuthMethod.FIDO2, AuthMethod.PHONE), roles=(role, role))

    assert a == account(auth_methods=(AuthMethod.FIDO2, AuthMethod.PHONE), roles=(role,))


def test_inconnu_n_est_pas_aucun():
    unknown, none = account(), account(auth_methods=(), roles=())

    assert (unknown.auth_methods, unknown.roles, unknown.is_admin) == (None, None, None)
    assert (none.auth_methods, none.roles, none.is_admin) == ((), (), False)


@pytest.mark.parametrize(
    ("method", "second_factor"),
    [
        (AuthMethod.AUTHENTICATOR_APP, True), (AuthMethod.PHONE, True), (AuthMethod.FIDO2, True),
        (AuthMethod.WINDOWS_HELLO, True), (AuthMethod.EXTERNAL, True),
        (AuthMethod.EMAIL, False), (AuthMethod.SECURITY_QUESTION, False),
        (AuthMethod.TEMPORARY_ACCESS_PASS, False), (AuthMethod.OTHER, False),
    ],
)
def test_seules_les_vraies_methodes_mfa_comptent_comme_second_facteur(method, second_factor):
    assert method.is_second_factor is second_factor


def test_un_role_sans_identifiant_de_modele_est_refuse():
    with pytest.raises(ValueError):
        DirectoryRole("Global Administrator", "")


GA = DirectoryRole("Global Administrator", "62E90394-69F5-4237-9190-012177145E10")
READER = DirectoryRole("Directory Readers", "88d8e3e3-8f55-4a1e-953a-9b9898b8876b")
HELPDESK = DirectoryRole("Helpdesk Administrator", "729827e3-9c14-49f7-bb1b-9608f156bbb8")


def test_un_role_de_lecture_n_est_pas_privilegie_et_l_identifiant_ignore_la_casse():
    assert (GA.is_privileged, GA.is_global_admin) == (True, True)
    assert (HELPDESK.is_privileged, HELPDESK.is_global_admin) == (True, False)
    assert (READER.is_privileged, READER.is_global_admin) == (False, False)


@pytest.mark.parametrize(
    ("roles", "privileged", "global_admin"),
    [(None, None, None), ((), False, False), ((READER,), False, False), ((READER, HELPDESK), True, False), ((GA,), True, True)],
)
def test_privilegie_et_administrateur_global_restent_inconnus_sans_les_roles(roles, privileged, global_admin):
    a = account(roles=roles)

    assert (a.is_privileged, a.is_global_admin) == (privileged, global_admin)


@pytest.mark.parametrize(
    ("registered", "methods", "has_mfa"),
    [
        (None, None, None),
        (None, (AuthMethod.EMAIL,), False),  # a reset method is not a second factor
        (None, (AuthMethod.EMAIL, AuthMethod.PHONE), True),
        (False, (AuthMethod.PHONE,), False),  # the registration report has the last word
        (True, None, True),
    ],
)
def test_le_mfa_vient_du_rapport_sinon_des_methodes_sinon_il_est_inconnu(registered, methods, has_mfa):
    assert account(mfa_registered=registered, auth_methods=methods).has_mfa is has_mfa


def test_les_seconds_facteurs_ecartent_les_methodes_de_reinitialisation():
    a = account(auth_methods=(AuthMethod.EMAIL, AuthMethod.PHONE, AuthMethod.SECURITY_QUESTION))

    assert (a.second_factors, account().second_factors) == ((AuthMethod.PHONE,), None)


def test_seules_les_cles_fido2_et_les_certificats_resistent_au_hameconnage():
    resistant = {m for m in AuthMethod if m.is_phishing_resistant}

    assert resistant == {AuthMethod.FIDO2, AuthMethod.CERTIFICATE}


def test_la_derniere_activite_prefere_la_derniere_connexion_reussie():
    failed_attempt, success = AT, AT.replace(month=10)

    used = account(last_sign_in_at=failed_attempt, last_successful_sign_in_at=success)

    assert used.last_activity_at == success


def test_sans_connexion_reussie_connue_la_derniere_activite_est_la_plus_recente_des_connexions():
    a = account(last_sign_in_at=AT.replace(month=9), last_non_interactive_sign_in_at=AT.replace(month=11))

    assert (a.last_activity_at, account().last_activity_at) == (AT.replace(month=11), None)


def test_des_dates_de_connexion_ne_peuvent_pas_etre_a_la_fois_connues_et_inconnues():
    with pytest.raises(ValueError):
        account(sign_ins_known=False, last_sign_in_at=AT)
    assert account(sign_ins_known=False).last_activity_at is None
