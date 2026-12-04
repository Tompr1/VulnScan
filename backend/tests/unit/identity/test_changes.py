from datetime import datetime, timezone

from app.identity.changes import AccountChange, AccountChangeKind as K, diff_directory
from app.identity.domain import AuthMethod, DirectoryAccount, DirectoryRole

GA = DirectoryRole("Global Administrator", "62e9")
JUNE = datetime(2026, 6, 1, tzinfo=timezone.utc)
DECEMBER = datetime(2026, 12, 1, tzinfo=timezone.utc)


def account(external_id="u1", upn="j.martin@contoso.com", **overrides):
    values = {"enabled": True, "auth_methods": (AuthMethod.PHONE,), "roles": (), "password_changed_at": JUNE}
    values.update(overrides)
    return DirectoryAccount(external_id, upn, **values)


def diff(before, after):
    return diff_directory({a.external_id: a for a in before}, after)


def test_un_compte_identique_ne_produit_aucun_changement():
    assert diff([account()], [account()]) == []


def test_un_nouveau_compte_n_enregistre_que_son_arrivee():
    assert diff([], [account(roles=(GA,))]) == [AccountChange("u1", K.ACCOUNT_ADDED, "j.martin@contoso.com")]


def test_un_compte_disparu_est_journalise_comme_supprime():
    assert diff([account()], []) == [AccountChange("u1", K.ACCOUNT_REMOVED, "j.martin@contoso.com")]


def test_activation_desactivation_et_renommage_sont_journalises():
    assert diff([account()], [account(enabled=False)]) == [AccountChange("u1", K.ACCOUNT_DISABLED, "j.martin@contoso.com")]
    assert diff([account(enabled=False)], [account()]) == [AccountChange("u1", K.ACCOUNT_ENABLED, "j.martin@contoso.com")]
    assert diff([account()], [account(upn="jeanne.martin@contoso.com")]) == [
        AccountChange("u1", K.UPN_CHANGED, "jeanne.martin@contoso.com", "j.martin@contoso.com", "jeanne.martin@contoso.com")
    ]


def test_un_changement_de_mot_de_passe_garde_les_deux_dates():
    [change] = diff([account()], [account(password_changed_at=DECEMBER)])

    assert (change.kind, change.before, change.after) == (K.PASSWORD_CHANGED, JUNE.isoformat(), DECEMBER.isoformat())


def test_les_methodes_et_roles_ajoutes_ou_retires_sont_journalises():
    before = account(auth_methods=(AuthMethod.PHONE,), roles=())
    after = account(auth_methods=(AuthMethod.FIDO2,), roles=(GA,))

    assert {(c.kind, c.subject) for c in diff([before], [after])} == {
        (K.AUTH_METHOD_ADDED, "fido2"), (K.AUTH_METHOD_REMOVED, "phone"), (K.ROLE_ASSIGNED, "Global Administrator"),
    }
    assert [(c.kind, c.subject) for c in diff([after], [before]) if c.kind is K.ROLE_REMOVED] == [(K.ROLE_REMOVED, "Global Administrator")]


def test_une_donnee_devenue_illisible_ne_journalise_aucun_retrait():
    before = account(auth_methods=(AuthMethod.PHONE,), roles=(GA,))
    after = account(auth_methods=None, roles=None, password_changed_at=None)

    assert diff([before], [after]) == []
