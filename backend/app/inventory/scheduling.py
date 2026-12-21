"""
When inventory connections are synced automatically (daily / weekly).

osquery devices come and go one by one: a new one does not wait for the next
day, nor does one that was uninstalled or put in the trash, and a client without any device is not audited (its first audit is the
baseline the alerts compare with).
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from sqlalchemy.orm import Session

from app.db import models
from app.inventory.osquery.source import departed_devices, waiting_devices
from app.inventory.source import OSQUERY

logger = logging.getLogger(__name__)


class SyncFrequency(StrEnum):
    MANUAL = "manual"
    DAILY = "daily"
    WEEKLY = "weekly"


_INTERVALS = {SyncFrequency.DAILY: timedelta(days=1), SyncFrequency.WEEKLY: timedelta(days=7)}
# At most one early sync every ten minutes, however many devices come and go.
_CHANGED_DEVICES_INTERVAL = timedelta(minutes=10)


def is_due(frequency: str, last_attempt_at: datetime | None, now: datetime) -> bool:
    """Due when never attempted, or when the interval since the last attempt
    (queued or finished) has elapsed. Manual connections are never due."""
    try:
        interval = _INTERVALS.get(SyncFrequency(frequency))
    except ValueError:
        return False
    if interval is None:
        return False
    return last_attempt_at is None or now - last_attempt_at >= interval


def queue_due_syncs(
    session_factory: Callable[[], Session],
    queue_sync: Callable[[Session, models.InventoryConnection], None],
    now: datetime,
) -> int:
    """Queue a sync for every enabled connection that is due; returns how many."""
    queued = 0
    with session_factory() as db:
        for connection in db.query(models.InventoryConnection).filter(models.InventoryConnection.enabled.is_(True)):
            last_attempt = _latest(connection.last_sync_requested_at, connection.last_sync_at)
            try:
                if not _connection_due(db, connection, last_attempt, now):
                    continue
                queue_sync(db, connection)
                queued += 1
            except Exception as exc:  # one failing connection must not block the others
                logger.warning("Could not queue inventory sync for connection #%d: %s", connection.id, exc)
    return queued


def _connection_due(db: Session, connection: models.InventoryConnection, last_attempt: datetime | None, now: datetime) -> bool:
    due = is_due(connection.sync_frequency, last_attempt, now)
    if connection.provider != OSQUERY or connection.sync_frequency == SyncFrequency.MANUAL:
        return due
    if last_attempt is not None and (due or now - last_attempt < _CHANGED_DEVICES_INTERVAL):
        return due
    return waiting_devices(db, connection, now) or departed_devices(db, connection)


def _latest(*moments: datetime | None) -> datetime | None:
    present = [m if m.tzinfo else m.replace(tzinfo=timezone.utc) for m in moments if m is not None]
    return max(present, default=None)
