"""
Le journal d'activité se garde douze mois et ne se retouche pas : seule la
conservation supprime des lignes, et PostgreSQL refuse tout le reste.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.activity import retention
from app.activity.protection import APPEND_ONLY_SQL
from app.activity.retention import ActivityRetention
from app.db import models
from tests.integration.conftest import POSTGRES_URL

pytestmark = pytest.mark.integration

MAINTENANT = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def ligne(db, age_jours, **champs):
    db.add(models.AuditLog(action="POST /scan/jobs", event="scan.launched", resource=f"j-{age_jours}",
                           created_at=MAINTENANT - timedelta(days=age_jours), **champs))
    db.commit()


def session(db, nom, debut, fin=None):
    debut = MAINTENANT - timedelta(days=debut)
    db.add(models.UserSession(id=nom, user_id=1, email="a@msp.example", started_at=debut, last_seen_at=debut,
                              expires_at=debut + timedelta(hours=12),
                              ended_at=MAINTENANT - timedelta(days=fin) if fin is not None else None))
    db.commit()


def conservation(session_factory, jours=365, heure=lambda: MAINTENANT):
    return ActivityRetention(session_factory, heure, jours)


def restantes(db):
    db.expire_all()
    return [r.resource for r in db.query(models.AuditLog).filter_by(event="scan.launched").order_by(models.AuditLog.id)]


@pytest.fixture
def verrou(db):
    """Le verrou posé au démarrage, deux fois : il ne doit pas gêner le second."""
    if POSTGRES_URL:
        for sql in APPEND_ONLY_SQL * 2:
            db.execute(text(sql))
        db.commit()


def test_seules_les_lignes_de_plus_de_douze_mois_partent_et_le_journal_le_dit(session_factory, db, verrou):
    for age in (400, 366, 364, 0):
        ligne(db, age)

    assert conservation(session_factory).run_if_due() == 2

    assert restantes(db) == ["j-364", "j-0"]
    trace = db.query(models.AuditLog).filter_by(event="activity.trimmed").one()
    assert trace.actor_email == "system" and json.loads(trace.details_json)["rows"] == 2


def test_une_session_part_douze_mois_apres_sa_fin(session_factory, db):
    session(db, "expiree", debut=400)
    session(db, "terminee-recemment", debut=370, fin=360)
    session(db, "recente", debut=1)

    conservation(session_factory).run_if_due()

    db.expire_all()
    assert {s.id for s in db.query(models.UserSession)} == {"terminee-recemment", "recente"}


def test_la_conservation_passe_au_demarrage_puis_une_fois_par_jour(session_factory, db):
    heure = [MAINTENANT]
    garde = conservation(session_factory, heure=lambda: heure[0])
    ligne(db, 400)
    assert garde.run_if_due() == 1

    ligne(db, 400)
    heure[0] += timedelta(hours=23)
    assert garde.run_if_due() == 0
    heure[0] += timedelta(hours=2)
    assert garde.run_if_due() == 1


@pytest.mark.parametrize("jours", [0, -5])
def test_une_duree_nulle_ou_negative_garde_tout(session_factory, db, jours):
    ligne(db, 4000)

    assert conservation(session_factory, jours).run_if_due() == 0
    assert restantes(db) == ["j-4000"]


def test_un_gros_arriere_part_par_lots(session_factory, db, verrou, monkeypatch):
    monkeypatch.setattr(retention, "_BATCH", 3)
    for _ in range(7):
        ligne(db, 500)
    ligne(db, 1)

    assert conservation(session_factory).run_if_due() == 7
    assert restantes(db) == ["j-1"]


def test_rien_a_supprimer_n_ajoute_rien_au_journal(session_factory, db):
    ligne(db, 1)

    conservation(session_factory).run_if_due()

    assert db.query(models.AuditLog).count() == 1


@pytest.mark.skipif(not POSTGRES_URL, reason="le verrou est dans PostgreSQL, la base de production")
@pytest.mark.parametrize("sql", ["UPDATE audit_logs SET actor_email = 'autre'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"])
def test_postgresql_refuse_de_modifier_ou_d_effacer_le_journal(session_factory, db, verrou, sql):
    ligne(db, 1)

    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text(sql))
    db.rollback()

    assert restantes(db) == ["j-1"]


@pytest.mark.skipif(not POSTGRES_URL, reason="le verrou est dans PostgreSQL, la base de production")
def test_la_permission_de_la_conservation_ne_dure_que_sa_transaction(session_factory, db, verrou):
    ligne(db, 400)
    ligne(db, 1)
    with session_factory() as autre:
        ActivityRetention(lambda: autre, lambda: MAINTENANT, 365).run_if_due()
        with pytest.raises(DBAPIError, match="append-only"):
            autre.execute(text("DELETE FROM audit_logs"))
