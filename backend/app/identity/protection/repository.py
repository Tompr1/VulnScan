"""
SQLAlchemy persistence of the leaked credentials detected by Entra ID
Protection, by connection.

A detection is identified by its Graph id; its state is updated at each
check (the user changed the password, an admin dismissed it…). One Entra no
longer returns (detections are kept 90 days there) stays as last seen.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.db import models
from app.identity.protection.domain import LeakedCredentialDetection

SessionFactory = Callable[[], Session]


class SqlCredentialRiskRepository:
    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def save(self, connection_id: int, workspace_id: int, detections: Sequence[LeakedCredentialDetection],
             at: datetime) -> int:
        """Store the detections; returns how many were not known before."""
        with self._session_factory() as db:
            rows = {
                row.detection_id: row
                for row in db.query(models.CredentialRiskDetection).filter(
                    models.CredentialRiskDetection.connection_id == connection_id
                )
            }
            new = 0
            for detection in {d.id: d for d in detections}.values():
                row = rows.get(detection.id)
                if row is None:
                    row = models.CredentialRiskDetection(workspace_id=workspace_id, connection_id=connection_id,
                                                         detection_id=detection.id, first_seen_at=at)
                    db.add(row)
                    rows[detection.id] = row
                    new += 1
                _copy(detection, row, at)
            db.commit()
            return new

    def detections(self, connection_id: int) -> list[LeakedCredentialDetection]:
        with self._session_factory() as db:
            rows = db.query(models.CredentialRiskDetection).filter(
                models.CredentialRiskDetection.connection_id == connection_id
            ).order_by(models.CredentialRiskDetection.id)
            return [detection_of(row) for row in rows]


def _copy(detection: LeakedCredentialDetection, row: models.CredentialRiskDetection, at: datetime) -> None:
    row.user_external_id = detection.user_id
    row.user_principal_name = detection.user_principal_name[:255]
    row.risk_state = detection.risk_state
    row.risk_level = detection.risk_level
    row.risk_detail = detection.risk_detail
    row.detected_at = detection.detected_at
    row.activity_at = detection.activity_at
    row.last_updated_at = detection.last_updated_at
    row.last_seen_at = at


def detection_of(row: models.CredentialRiskDetection) -> LeakedCredentialDetection:
    return LeakedCredentialDetection(
        id=row.detection_id, user_id=row.user_external_id, user_principal_name=row.user_principal_name,
        detected_at=_utc(row.detected_at), risk_state=row.risk_state, risk_level=row.risk_level,
        risk_detail=row.risk_detail, activity_at=_utc(row.activity_at), last_updated_at=_utc(row.last_updated_at),
    )


def _utc(moment: datetime | None) -> datetime | None:
    if moment is not None and moment.tzinfo is None:  # SQLite
        return moment.replace(tzinfo=timezone.utc)
    return moment
