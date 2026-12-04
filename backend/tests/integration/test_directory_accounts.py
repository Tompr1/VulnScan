"""
Directory accounts on a real database: the sync (storage + journal), the
read model, the collection use case and the /inventory/identities API. Only
Microsoft Graph and authentication are replaced.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.api.routes_identities import get_directory_read_model, router as identities_router
from app.core.auth import require_auth
from app.db import models
from app.identity.collector import DirectoryCollector
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole, DirectorySnapshot
from app.identity.entra.source import EntraDirectorySource
from app.identity.repository import SqlDirectoryReadModel, SqlDirectoryRepository
from app.identity.sync import DirectorySync
from app.inventory.domain import Device, InventorySnapshot, Platform
from app.inventory.repository import SqlInventoryRepository
from app.inventory.sync import InventorySync
from tests.unit.identity.test_entra_source import fake_entra

pytestmark = pytest.mark.integration

DAY1 = datetime(2026, 12, 3, 6, 0, tzinfo=timezone.utc)
DAY2 = DAY1 + timedelta(days=1)
GA = DirectoryRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")


@pytest.fixture
def connection(db, workspace):
    row = models.InventoryConnection(workspace_id=1, name="Contoso", tenant_id="t", client_id="c",
                                     client_secret_enc="enc", collect_identities=True)
    other = models.InventoryConnection(workspace_id=2, name="Fabrikam", tenant_id="t", client_id="c", client_secret_enc="enc")
    db.add_all([row, other])
    db.commit()
    return row.id, other.id


def jeanne(**overrides):
    values = dict(
        display_name="Jeanne Martin", mail="j.martin@contoso.com", aliases=("jm@contoso.com",),
        department="Compta", created_at=DAY1 - timedelta(days=300), last_sign_in_at=DAY1,
        password_changed_at=DAY1 - timedelta(days=90), password_never_expires=True,
        auth_methods=(AuthMethod.PHONE,), mfa_registered=True, roles=(),
    )
    values.update(overrides)
    return DirectoryAccount("u-jm", "j.martin@contoso.com", **values)


def sync(session_factory, connection_id, accounts, at, workspace_id=1):
    snapshot = DirectorySnapshot.of("entra_id", accounts, at)
    return DirectorySync(SqlDirectoryRepository(session_factory)).apply(connection_id, workspace_id, snapshot)


def test_un_compte_enregistre_est_relu_a_l_identique(session_factory, connection):
    sync(session_factory, connection[0], [jeanne(roles=(GA,))], DAY1)

    assert SqlDirectoryRepository(session_factory).active_accounts(connection[0]) == {"u-jm": jeanne(roles=(GA,))}


def test_des_donnees_inconnues_restent_inconnues_apres_enregistrement(session_factory, connection):
    unknown = jeanne(auth_methods=None, mfa_registered=None, roles=None)

    sync(session_factory, connection[0], [unknown], DAY1)

    stored = SqlDirectoryRepository(session_factory).active_accounts(connection[0])["u-jm"]
    assert (stored.auth_methods, stored.mfa_registered, stored.roles) == (None, None, None)


def test_la_deuxieme_synchro_journalise_les_changements_et_les_comptes_disparus(session_factory, connection, db):
    guest = DirectoryAccount("u-guest", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", account_type=AccountType.GUEST)
    sync(session_factory, connection[0], [jeanne(), guest], DAY1)

    result = sync(session_factory, connection[0], [jeanne(roles=(GA,), auth_methods=(AuthMethod.FIDO2,))], DAY2)

    assert (result.accounts, result.added, result.removed) == (1, 0, 1)
    account_id = db.query(models.DirectoryAccount).filter_by(external_id="u-jm").one().id
    changes = SqlDirectoryReadModel(session_factory).account_detail(1, account_id)["changes"]
    assert {(c["kind"], c["subject"]) for c in changes} >= {
        ("role_assigned", "Global Administrator"), ("auth_method_added", "fido2"), ("auth_method_removed", "phone"),
    }
    removed = db.query(models.DirectoryAccount).filter_by(external_id="u-guest").one()
    assert removed.removed_at is not None
    assert set(SqlDirectoryRepository(session_factory).active_accounts(connection[0])) == {"u-jm"}


def test_un_compte_revenu_dans_l_annuaire_redevient_actif(session_factory, connection, db):
    sync(session_factory, connection[0], [jeanne()], DAY1)
    sync(session_factory, connection[0], [], DAY2)

    sync(session_factory, connection[0], [jeanne()], DAY2 + timedelta(days=1))

    assert db.query(models.DirectoryAccount).one().removed_at is None


def test_la_liste_filtre_par_type_etat_et_recherche_y_compris_les_alias(session_factory, connection):
    guest = DirectoryAccount("u-guest", "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", mail="ann@fabrikam.com",
                             account_type=AccountType.GUEST, enabled=False)
    sync(session_factory, connection[0], [jeanne(), guest], DAY1)
    read = SqlDirectoryReadModel(session_factory)

    assert [a["external_id"] for a in read.list_accounts(1, account_type="guest")] == ["u-guest"]
    assert [a["external_id"] for a in read.list_accounts(1, enabled=True)] == ["u-jm"]
    assert [a["external_id"] for a in read.list_accounts(1, search="JM@CONTOSO")] == ["u-jm"]


def test_la_fiche_d_un_compte_donne_ses_attributs_et_ses_appareils(session_factory, connection):
    sync(session_factory, connection[0], [jeanne(roles=(GA,))], DAY1)
    devices = InventorySnapshot("intune", (
        Device("d1", "PC-COMPTA-04", Platform.WINDOWS, user_principal_name="J.Martin@contoso.com"),
        Device("d2", "PC-RH-01", Platform.WINDOWS, user_principal_name="rh@contoso.com"),
    ), DAY1)
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[0], 1, devices)
    same_upn_elsewhere = InventorySnapshot("intune", (
        Device("d9", "PC-AUTRE-CLIENT", Platform.WINDOWS, user_principal_name="j.martin@contoso.com"),), DAY1)
    InventorySync(SqlInventoryRepository(session_factory)).apply(connection[1], 2, same_upn_elsewhere)
    read = SqlDirectoryReadModel(session_factory)

    detail = read.account_detail(1, read.list_accounts(1)[0]["id"])

    assert [d["name"] for d in detail["devices"]] == ["PC-COMPTA-04"]
    assert (detail["mail"], detail["aliases"], detail["auth_methods"], detail["mfa_registered"]) == (
        "j.martin@contoso.com", ["jm@contoso.com"], ["phone"], True)
    assert (detail["is_admin"], detail["roles"][0]["name"]) == (True, "Global Administrator")
    assert (detail["password_never_expires"], detail["last_sign_in_at"]) == (True, DAY1.isoformat())


def test_les_comptes_d_un_client_sont_invisibles_pour_un_autre(session_factory, connection):
    sync(session_factory, connection[0], [jeanne()], DAY1)
    read = SqlDirectoryReadModel(session_factory)
    account_id = read.list_accounts(1)[0]["id"]

    assert (read.list_accounts(2), read.account_detail(2, account_id)) == ([], None)


# ── Collection use case ───────────────────────────────────────────────────────

def collector(session_factory, graph):
    return DirectoryCollector(session_factory, lambda credentials: EntraDirectorySource(graph.client(), clock=lambda: DAY1),
                              decrypt=lambda secret: "s3cr3t", clock=lambda: DAY2)


def test_la_collecte_enregistre_les_comptes_et_un_statut_ok(session_factory, connection, db):
    result = collector(session_factory, fake_entra()).collect(connection[0], 1)

    stored = db.get(models.InventoryConnection, connection[0])
    assert result.accounts == 3
    assert (stored.identity_sync_status, stored.identity_sync_at.replace(tzinfo=timezone.utc)) == ("ok", DAY2)
    assert stored.identity_sync_message.startswith("3 accounts, 3 added")
    assert stored.last_sync_status is None, "the device sync status is not touched"


def test_une_collecte_incomplete_est_partielle_et_dit_quoi_accorder(session_factory, connection, db):
    collector(session_factory, fake_entra(roles=False)).collect(connection[0], 1)

    stored = db.get(models.InventoryConnection, connection[0])
    assert stored.identity_sync_status == "partial"
    assert "Directory.Read.All" in stored.identity_sync_message


def test_une_collecte_en_echec_est_enregistree_puis_propagee(session_factory, connection, db):
    from tests.unit.inventory.graph_fakes import FakeGraph
    from tests.unit.identity.test_entra_source import forbidden

    with pytest.raises(Exception, match="User.Read.All"):
        collector(session_factory, FakeGraph({("GET", "/v1.0/users"): forbidden()})).collect(connection[0], 1)

    stored = db.get(models.InventoryConnection, connection[0])
    assert (stored.identity_sync_status, stored.identity_sync_at) == ("error", None)


def test_l_option_annuaire_est_lue_sur_la_connexion_du_client(session_factory, connection):
    collecting = collector(session_factory, fake_entra())

    assert collecting.is_enabled(connection[0], 1) is True
    assert collecting.is_enabled(connection[1], 2) is False
    assert collecting.is_enabled(connection[0], 2) is False, "another client's connection"


# ── /inventory/identities ─────────────────────────────────────────────────────

@pytest.fixture
def claims(workspace, session_de):
    return session_de(1, "viewer")


@pytest.fixture
def api(session_factory, claims):
    app = FastAPI()
    app.include_router(identities_router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({
        get_db: test_db,
        require_auth: lambda: claims,
        get_directory_read_model: lambda: SqlDirectoryReadModel(session_factory),
    })
    return TestClient(app)


def test_un_lecteur_voit_la_liste_et_la_fiche_des_comptes(api, session_factory, connection):
    sync(session_factory, connection[0], [jeanne()], DAY1)

    accounts = api.get("/inventory/identities", params={"q": "martin", "account_type": "member"}).json()
    detail = api.get(f"/inventory/identities/{accounts[0]['id']}")

    assert [a["user_principal_name"] for a in accounts] == ["j.martin@contoso.com"]
    assert detail.status_code == 200 and detail.json()["changes"][0]["kind"] == "account_added"


def test_un_compte_d_un_autre_client_est_introuvable(api, session_factory, connection, claims, session_de):
    sync(session_factory, connection[1], [jeanne()], DAY1, workspace_id=2)
    other_id = SqlDirectoryReadModel(session_factory).list_accounts(2)[0]["id"]

    assert api.get(f"/inventory/identities/{other_id}").status_code == 404
    assert api.get("/inventory/identities").json() == []


def test_un_type_de_compte_inconnu_est_refuse(api, connection):
    assert api.get("/inventory/identities", params={"account_type": "robot"}).status_code == 422
