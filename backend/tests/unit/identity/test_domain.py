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
