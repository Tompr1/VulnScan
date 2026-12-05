"""
SQLAlchemy persistence of the leak exposures of a connection's domains.

Exposures accumulate: a check that does not return one (provider down,
domain not verified any more, h8mail failing silently) leaves it in place.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.db import models
from app.identity.domain import AccountType
from app.identity.leaks.domain import ExposureKind, LeakExposure, monitored_domain

SessionFactory = Callable[[], Session]


class SqlLeakRepository:
    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def monitored_domains(self, connection_id: int) -> list[str]:
        """The mail domains of the directory's member accounts."""
        with self._session_factory() as db:
            return monitored_domains_of(db, connection_id)

    def save(self, connection_id: int, workspace_id: int, exposures: Sequence[LeakExposure], at: datetime) -> int:
        """Store the exposures; returns how many were not known before."""
        with self._session_factory() as db:
            rows = {
                (row.source, row.leak, row.email): row
                for row in db.query(models.LeakExposure).filter(models.LeakExposure.connection_id == connection_id)
            }
            new = 0
            for exposure in {e.key: e for e in exposures}.values():
                row = rows.get(exposure.key)
                if row is None:
                    row = models.LeakExposure(workspace_id=workspace_id, connection_id=connection_id, source=exposure.source,
                                              leak=exposure.leak[:255], email=exposure.email[:255], first_seen_at=at)
                    db.add(row)
                    rows[exposure.key] = row
                    new += 1
                _copy(exposure, row, at)
            db.commit()
            return new

    def exposures(self, connection_id: int) -> list[LeakExposure]:
        with self._session_factory() as db:
            rows = db.query(models.LeakExposure).filter(models.LeakExposure.connection_id == connection_id).order_by(
                models.LeakExposure.id
            )
            return [exposure_of(row) for row in rows]


def monitored_domains_of(db: Session, connection_id: int) -> list[str]:
    rows = db.query(
        models.DirectoryAccount.user_principal_name, models.DirectoryAccount.mail, models.DirectoryAccount.aliases_json
    ).filter(
        models.DirectoryAccount.connection_id == connection_id,
        models.DirectoryAccount.removed_at.is_(None),
        models.DirectoryAccount.account_type == AccountType.MEMBER.value,
    )
    domains = set()
    for upn, mail, aliases in rows:
        for address in (upn, mail, *json.loads(aliases or "[]")):
            domain = monitored_domain(address)
            if domain:
                domains.add(domain)
    return sorted(domains)


def _copy(exposure: LeakExposure, row: models.LeakExposure, at: datetime) -> None:
    row.title = exposure.title[:512]
    row.kind = exposure.kind.value
    row.leaked_on = exposure.leaked_on
    row.published_at = exposure.published_at
    row.data_classes_json = json.dumps(list(exposure.data_classes))
    # A provider that cannot tell this time does not erase what it said before.
    if exposure.password_exposed is not None or row.password_exposed is None:
        row.password_exposed = exposure.password_exposed
    row.websites_json = json.dumps(sorted(set(json.loads(row.websites_json or "[]")) | set(exposure.websites)))
    row.last_seen_at = at


def exposure_of(row: models.LeakExposure) -> LeakExposure:
    published = row.published_at
    if published is not None and published.tzinfo is None:  # SQLite
        published = published.replace(tzinfo=timezone.utc)
    return LeakExposure(
        email=row.email, source=row.source, leak=row.leak, title=row.title, kind=ExposureKind(row.kind),
        leaked_on=row.leaked_on, published_at=published,
        data_classes=tuple(json.loads(row.data_classes_json or "[]")),
        password_exposed=row.password_exposed, websites=tuple(json.loads(row.websites_json or "[]")),
    )
