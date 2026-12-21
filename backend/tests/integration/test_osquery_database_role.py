"""
Le rôle PostgreSQL de la passerelle des agents (PostgreSQL seulement :
lancer avec V0CDAY_TEST_DATABASE_URL).

La base elle-même garde la passerelle dans un client à la fois : même une
requête fautive ou un code détourné ne lit ni n'écrit les appareils d'un
autre client, et rien d'autre que les tables osquery n'est accessible.
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from app.db import models
from app.osquery import keys
from app.osquery.database import GATEWAY_ROLE, ensure_gateway_role, scope_to_client
from app.osquery.gateway import NodeIdentity, OsqueryGateway
from app.osquery.enrollment import NodeStatus
from app.osquery.live.delivery import Answer, LiveDelivery
from app.osquery.collection import Snapshot
from app.osquery.packages import DEFAULT_VERSION, asset
from app.osquery.protocol import HostFacts
from app.osquery.updater import UpdateDelivery
from tests.fakes import FakeClock
from tests.integration.conftest import POSTGRES_URL

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not POSTGRES_URL, reason="PostgreSQL seulement (V0CDAY_TEST_DATABASE_URL)"),
]

MOT_DE_PASSE = "mot-de-passe-de-la-passerelle-'quote"


@pytest.fixture
def base(db, workspace):
    """Deux clients avec chacun un appareil, et le rôle de la passerelle."""
    db.add_all([
        models.OsquerySettings(id=1, workspace_id=1, public_id="clientAaaaaaaaa01", enroll_secret_hash=keys.digest("sa"),
                               enroll_secret_enc="chiffre-a"),
        models.OsquerySettings(id=2, workspace_id=2, public_id="clientBbbbbbbbb02", enroll_secret_hash=keys.digest("sb"),
                               enroll_secret_enc="chiffre-b"),
    ])
    db.flush()
    db.add_all([
        models.OsqueryNode(id=1, workspace_id=1, settings_id=1, host_identifier="pc-a", status="active", hostname="pc-a"),
        models.OsqueryNode(id=2, workspace_id=2, settings_id=2, host_identifier="pc-b", status="active", hostname="pc-b"),
        models.User(id=50, email="admin@corp.local", password_hash="x"),
        *(models.OsqueryLiveQuery(id=ws, workspace_id=ws, title=f"question {ws}", statements_json='{"windows": "select 1"}',
                                  target="all", expires_at=datetime.now(timezone.utc) + timedelta(hours=1)) for ws in (1, 2)),
    ])
    db.flush()
    db.add_all([models.OsqueryLiveAnswer(id=ws, workspace_id=ws, query_id=ws, node_id=ws, system="windows") for ws in (1, 2)])
    db.commit()
    assert ensure_gateway_role(db, MOT_DE_PASSE)
    return db


@pytest.fixture
def passerelle_db(base):
    url = make_url(POSTGRES_URL).set(username=GATEWAY_ROLE, password=MOT_DE_PASSE)
    engine = create_engine(url)
    yield sessionmaker(bind=engine, autoflush=False)
    engine.dispose()


def refuse(session, sql, **params) -> bool:
    try:
        session.execute(text(sql), params)
        session.commit()
        return False
    except DBAPIError:
        session.rollback()
        return True


def test_sans_client_designe_la_passerelle_ne_voit_aucun_appareil(passerelle_db):
    with passerelle_db() as session:
        assert session.execute(text("SELECT count(*) FROM osquery_nodes")).scalar_one() == 0


def test_une_fois_le_client_designe_la_passerelle_ne_voit_que_ses_appareils(passerelle_db):
    with passerelle_db() as session:
        scope_to_client(session, 1)

        visibles = session.execute(text("SELECT hostname FROM osquery_nodes ORDER BY id")).scalars().all()
        par_le_voisin = session.execute(text("SELECT count(*) FROM osquery_nodes WHERE workspace_id = 2")).scalar_one()

    assert visibles == ["pc-a"] and par_le_voisin == 0


def test_la_designation_du_client_ne_dure_que_la_transaction(passerelle_db):
    with passerelle_db() as session:
        scope_to_client(session, 1)
        session.commit()

        assert session.execute(text("SELECT count(*) FROM osquery_nodes")).scalar_one() == 0


def test_la_passerelle_ne_peut_ni_creer_ni_modifier_un_appareil_d_un_autre_client(passerelle_db, base):
    with passerelle_db() as session:
        scope_to_client(session, 1)
        creation = refuse(session, "INSERT INTO osquery_nodes (workspace_id, settings_id, host_identifier, status, "
                                   "first_enrolled_at, last_enrolled_at, enroll_count) "
                                   "VALUES (2, 2, 'intrus', 'active', now(), now(), 1)")
        scope_to_client(session, 1)
        modifies = session.execute(text("UPDATE osquery_nodes SET hostname = 'pirate' WHERE id = 2")).rowcount
        session.commit()
        scope_to_client(session, 1)
        deplacement = refuse(session, "UPDATE osquery_nodes SET workspace_id = 2 WHERE id = 1")

    base.expire_all()
    assert creation and modifies == 0 and deplacement
    assert [(n.id, n.workspace_id, n.hostname) for n in base.query(models.OsqueryNode).order_by(models.OsqueryNode.id)] == [
        (1, 1, "pc-a"), (2, 2, "pc-b")]


def test_la_passerelle_n_ecrit_pas_d_evenement_chez_un_autre_client(passerelle_db):
    with passerelle_db() as session:
        scope_to_client(session, 1)

        assert refuse(session, "INSERT INTO osquery_node_events (workspace_id, kind, host_identifier, detail, at) "
                               "VALUES (2, 'enrolled', 'x', '', now())")


def test_la_passerelle_remet_les_questions_et_garde_les_reponses_avec_ses_seuls_droits(passerelle_db, base):
    livraison = LiveDelivery(passerelle_db, lambda: datetime.now(timezone.utc))
    appareil = NodeIdentity(1, 1, 1, "pc-a", NodeStatus.ACTIVE)

    questions = livraison.questions_for(appareil)
    gardees = livraison.keep(appareil, [Answer(1, [{"a": "1"}], False, None), Answer(2, [{"a": "1"}], False, None)])

    base.expire_all()
    assert list(questions) == ["v0live_1"] and gardees == 1
    assert [(r.id, r.status) for r in base.query(models.OsqueryLiveAnswer).order_by(models.OsqueryLiveAnswer.id)] == [
        (1, "answered"), (2, "waiting")]


@pytest.mark.parametrize("sql", [
    "INSERT INTO osquery_live_queries (workspace_id, title, statements_json, target, created_by, created_at, expires_at) "
    "VALUES (1, 'x', '{}', 'all', '', now(), now())",
    "UPDATE osquery_live_queries SET statements_json = '{}'",
    "UPDATE osquery_live_queries SET expires_at = now()",
    "DELETE FROM osquery_live_queries",
    "SELECT created_by FROM osquery_live_queries",
    "INSERT INTO osquery_live_answers (workspace_id, query_id, node_id, system, status, attempts, rows_json, row_count, truncated) "
    "VALUES (1, 1, 1, 'windows', 'waiting', 0, '[]', 0, false)",
    "UPDATE osquery_live_answers SET query_id = 1",
    "UPDATE osquery_live_answers SET node_id = 1",
    "DELETE FROM osquery_live_answers",
])
def test_un_appareil_qui_prendrait_la_passerelle_ne_peut_rien_faire_executer_aux_autres(passerelle_db, sql):
    with passerelle_db() as session:
        scope_to_client(session, 1)

        assert refuse(session, sql)


def test_la_passerelle_ne_voit_ni_question_ni_reponse_d_un_autre_client(passerelle_db):
    with passerelle_db() as session:
        scope_to_client(session, 1)

        assert session.execute(text("SELECT id FROM osquery_live_queries")).scalars().all() == [1]
        assert session.execute(text("SELECT id FROM osquery_live_answers")).scalars().all() == [1]
        assert session.execute(text("UPDATE osquery_live_answers SET status = 'answered' WHERE id = 2")).rowcount == 0


def test_la_passerelle_ne_supprime_aucun_appareil(passerelle_db):
    with passerelle_db() as session:
        scope_to_client(session, 1)

        assert refuse(session, "DELETE FROM osquery_nodes WHERE id = 1")


def test_la_passerelle_ne_lit_pas_le_secret_chiffre(passerelle_db):
    with passerelle_db() as session:
        assert refuse(session, "SELECT enroll_secret_enc FROM osquery_settings")
        assert refuse(session, "SELECT * FROM osquery_settings")
        lisible = session.execute(text("SELECT public_id, enroll_secret_hash FROM osquery_settings ORDER BY id")).all()

    assert [r.public_id for r in lisible] == ["clientAaaaaaaaa01", "clientBbbbbbbbb02"]


def test_la_passerelle_ne_modifie_pas_les_reglages_des_clients(passerelle_db):
    with passerelle_db() as session:
        assert refuse(session, "UPDATE osquery_settings SET require_approval = false")


@pytest.mark.parametrize("table", ["users", "credentials", "findings", "workspaces", "audit_logs", "probes",
                                   "inventory_devices", "workspace_settings", "scan_jobs", "integrations"])
def test_la_passerelle_n_accede_a_aucune_autre_table(passerelle_db, table):
    with passerelle_db() as session:
        assert refuse(session, f"SELECT 1 FROM {table} LIMIT 1")


def test_le_role_de_la_passerelle_n_a_aucun_privilege_d_administration(base):
    role = base.execute(text(
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication FROM pg_roles WHERE rolname = :r"
    ), {"r": GATEWAY_ROLE}).one()

    assert tuple(role) == (False, False, False, False, False)


def test_recreer_le_role_a_chaque_demarrage_ne_change_rien(base, passerelle_db):
    assert ensure_gateway_role(base, MOT_DE_PASSE)

    with passerelle_db() as session:
        scope_to_client(session, 2)
        assert session.execute(text("SELECT hostname FROM osquery_nodes")).scalars().all() == ["pc-b"]


def test_la_passerelle_inscrit_et_reconnait_les_appareils_avec_son_seul_role(passerelle_db, base):
    passerelle = OsqueryGateway(passerelle_db, FakeClock().utc_now, default_max_devices=100)

    a = passerelle.enroll("clientAaaaaaaaa01", "sa", "uuid-commun", HostFacts(hostname="nouveau-a"), "10.0.0.1")
    b = passerelle.enroll("clientBbbbbbbbb02", "sb", "uuid-commun", HostFacts(hostname="nouveau-b"), "10.0.0.2")
    croise = passerelle.enroll("clientBbbbbbbbb02", "sa", "uuid-autre", HostFacts(), "10.0.0.3")

    assert a.node_key and b.node_key and croise.node_key is None
    assert passerelle.authenticate("clientAaaaaaaaa01", a.node_key, "10.0.0.1").workspace_id == 1
    assert passerelle.authenticate("clientBbbbbbbbb02", a.node_key, "10.0.0.1") is None
    base.expire_all()
    assert sorted((n.workspace_id, n.hostname) for n in base.query(models.OsqueryNode)) == [
        (1, "nouveau-a"), (1, "pc-a"), (2, "nouveau-b"), (2, "pc-b")]


def test_la_passerelle_n_ecrit_ni_ne_lit_les_resultats_d_un_autre_client(passerelle_db, base):
    base.add(models.OsqueryResult(workspace_id=2, node_id=2, query_name="v0_programs", rows_json='[{"name": "b"}]'))
    base.commit()
    with passerelle_db() as session:
        scope_to_client(session, 1)
        lus = session.execute(text("SELECT count(*) FROM osquery_results")).scalar_one()
        modifies = session.execute(text("UPDATE osquery_results SET rows_json = '[]'")).rowcount
        session.commit()
        scope_to_client(session, 1)
        creation = refuse(session, "INSERT INTO osquery_results (workspace_id, node_id, query_name, rows_json, row_count, "
                                   "truncated, collected_at, received_at) VALUES (2, 2, 'v0_apps', '[]', 0, false, now(), now())")
        scope_to_client(session, 2)
        suppression = refuse(session, "DELETE FROM osquery_results")

    base.expire_all()
    assert lus == 0 and modifies == 0 and creation and suppression
    assert [r.rows_json for r in base.query(models.OsqueryResult)] == ['[{"name": "b"}]']


def test_la_passerelle_garde_les_instantanes_avec_son_seul_role(passerelle_db, base):
    from datetime import datetime, timezone

    from app.osquery.collection import Snapshot
    from app.osquery.gateway import NodeIdentity
    from app.osquery.enrollment import NodeStatus
    passerelle = OsqueryGateway(passerelle_db, FakeClock().utc_now, default_max_devices=100)
    moment = datetime(2026, 12, 20, tzinfo=timezone.utc)
    instantanes = {
        "v0_os_version": Snapshot("v0_os_version", [{"name": "Ubuntu", "version": "24.04.1 LTS", "codename": "noble"}], False, moment),
        "v0_deb_packages": Snapshot("v0_deb_packages", [{"name": "openssl", "version": "3.0.13"}], False, moment),
    }

    gardes = passerelle.store_results(NodeIdentity(1, 1, 1, "pc-a", NodeStatus.ACTIVE), instantanes)
    ailleurs = passerelle.store_results(NodeIdentity(2, 1, 1, "pc-b", NodeStatus.ACTIVE), instantanes)

    base.expire_all()
    assert gardes == 2 and ailleurs == 0
    assert sorted((r.workspace_id, r.node_id, r.query_name) for r in base.query(models.OsqueryResult)) == [
        (1, 1, "v0_deb_packages"), (1, 1, "v0_os_version")]
    assert base.get(models.OsqueryNode, 1).os_release == "noble"


def test_la_passerelle_sait_ce_qui_manque_au_premier_inventaire_avec_son_seul_role(passerelle_db, base):
    passerelle = OsqueryGateway(passerelle_db, lambda: datetime.now(timezone.utc), default_max_devices=10)

    attendues = passerelle.awaited_queries(NodeIdentity(1, 1, 1, "pc-a", NodeStatus.ACTIVE))
    chez_le_voisin = passerelle.awaited_queries(NodeIdentity(2, 1, 1, "pc-b", NodeStatus.ACTIVE))

    assert "v0_programs" in attendues and chez_le_voisin == frozenset()


def test_la_passerelle_reconnait_un_programme_de_mise_a_jour_dans_son_seul_client(passerelle_db, base):
    cle = "ab" * 32
    base.query(models.OsquerySettings).update({"auto_update": True})
    base.query(models.OsqueryNode).filter_by(id=1).update({"updater_key_hash": keys.digest(cle)})
    base.commit()
    mises_a_jour = UpdateDelivery(passerelle_db, "/nulle/part")

    assert mises_a_jour.visit("clientAaaaaaaaa01", cle, "linux-deb-x64", "5.23.1").known
    assert not mises_a_jour.visit("clientBbbbbbbbb02", cle, "linux-deb-x64", "5.23.1").known


def test_la_passerelle_donne_une_mise_a_jour_avec_son_seul_role(passerelle_db, base, tmp_path):
    cle, paquet = "ab" * 32, asset(DEFAULT_VERSION, "linux-deb-x64")
    (tmp_path / DEFAULT_VERSION).mkdir()
    with open(tmp_path / DEFAULT_VERSION / paquet.name, "wb") as fichier:
        fichier.truncate(paquet.size)
    base.query(models.OsquerySettings).update({"auto_update": True, "rollout_version": DEFAULT_VERSION, "rollout_open": True})
    base.query(models.OsqueryNode).filter_by(id=1).update({"updater_key_hash": keys.digest(cle), "status": "active"})
    base.commit()

    offre = UpdateDelivery(passerelle_db, tmp_path).visit("clientAaaaaaaaa01", cle, "linux-deb-x64", "5.23.1").offer

    base.expire_all()
    noeud = base.get(models.OsqueryNode, 1)
    assert offre.version == noeud.update_sent_version == DEFAULT_VERSION and noeud.update_sent_at and noeud.updater_seen_at


def test_la_passerelle_ne_peut_pas_activer_les_mises_a_jour(passerelle_db):
    with passerelle_db() as session:
        assert refuse(session, "UPDATE osquery_settings SET auto_update = true")
        assert refuse(session, "UPDATE osquery_settings SET osquery_version = '5.22.1'")
        assert refuse(session, "UPDATE osquery_settings SET rollout_open = true, rollout_stopped_at = NULL")


def test_la_passerelle_garde_l_etat_du_programme_avec_son_seul_role(passerelle_db, base):
    maintenant = datetime.now(timezone.utc)
    passerelle = OsqueryGateway(passerelle_db, lambda: maintenant, default_max_devices=10)
    lignes = [{"filename": f"key_{'ab' * 32}", "mtime": "1"}, {"filename": "update_updated_5.24.1_linux-deb-x64", "mtime": "1"}]

    passerelle.store_results(NodeIdentity(1, 1, 1, "pc-a", NodeStatus.ACTIVE),
                             {"v0_updater_linux": Snapshot("v0_updater_linux", lignes, False, maintenant)})

    base.expire_all()
    assert base.get(models.OsqueryNode, 1).update_result == "updated"
    assert base.query(models.OsqueryNodeEvent).filter_by(kind="agent_updated", workspace_id=1).count() == 1


@pytest.mark.parametrize("etat, attendu", [("active", "uninstalled"), ("trashed", "trashed"), ("blocked", "blocked")])
def test_la_passerelle_note_une_desinstallation_avec_son_seul_role(passerelle_db, base, etat, attendu):
    cle = "ab" * 32
    base.query(models.OsqueryNode).filter_by(id=1).update({"updater_key_hash": keys.digest(cle), "status": etat, "node_key_hash": "h"})
    base.commit()
    mises_a_jour = UpdateDelivery(passerelle_db, "/nulle/part")

    ailleurs, ici = mises_a_jour.removed("clientBbbbbbbbb02", cle, "script"), mises_a_jour.removed("clientAaaaaaaaa01", cle, "script")

    base.expire_all()
    noeud = base.get(models.OsqueryNode, 1)
    assert (ailleurs, ici) == (False, True)
    assert noeud.status == attendu and noeud.uninstalled_at is not None
    assert base.query(models.OsqueryNodeEvent).filter_by(kind="uninstalled", node_id=1).count() == 1


def test_un_appareil_de_la_corbeille_se_signale_avec_le_seul_role_de_la_passerelle(passerelle_db, base):
    maintenant = datetime.now(timezone.utc)
    base.query(models.OsqueryNode).filter_by(id=1).update(
        {"node_key_hash": keys.digest("cle-de-pc-a"), "status": "trashed", "trashed_at": maintenant - timedelta(days=1)})
    base.commit()

    OsqueryGateway(passerelle_db, lambda: maintenant, default_max_devices=10).authenticate("clientAaaaaaaaa01", "cle-de-pc-a", "1.2.3.4")

    base.expire_all()
    assert base.get(models.OsqueryNode, 1).last_seen_at == maintenant and base.get(models.OsqueryNode, 1).status == "trashed"
