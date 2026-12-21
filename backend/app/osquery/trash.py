"""
The trash: where an administrator puts the devices a client no longer follows.

A device put there leaves the client's devices and its inventory at once, and
its osquery is refused. It can be restored, as it was, or deleted for good.
After OSQUERY_TRASH_DAYS it is deleted on its own, except:

- a device whose osquery still calls: it was not uninstalled, and once deleted
  it would enroll again as a new device. The trash says so until someone runs
  the uninstaller on it;
- a device that was blocked: deleting it would let it enroll again.

Uninstalling osquery itself happens on the machine (installers/uninstall-*):
the platform never makes a device run anything.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.db import models
from app.osquery.enrollment import NodeStatus

logger = logging.getLogger("v0cday.osquery.trash")

TRASHED, RESTORED, FORGOTTEN, EXPIRED = "trashed", "restored", "forgotten", "trash_expired"


def still_installed(node: models.OsqueryNode) -> bool:
    """Its osquery called after it was put in the trash, and nothing told
    since that it was uninstalled."""
    seen, trashed = _utc(node.last_seen_at), _utc(node.trashed_at)
    if seen is None or trashed is None or seen <= trashed:
        return False
    removed = _utc(node.uninstalled_at)
    return removed is None or seen > removed


def deleted_at(node: models.OsqueryNode, keep: timedelta) -> datetime | None:
    """When the trash deletes it on its own; None: never, as things stand."""
    if keep <= timedelta(0) or node.trashed_at is None or node.trashed_from == NodeStatus.BLOCKED.value:
        return None
    since = _utc(node.trashed_at)
    return (max(since, _utc(node.last_seen_at)) if still_installed(node) else since) + keep


def put_in(node: models.OsqueryNode, now: datetime) -> None:
    """Its key is kept: restored before its osquery called, nothing changed for it."""
    node.trashed_from, node.status, node.trashed_at = node.status, NodeStatus.TRASHED.value, now
    node.update_requested_version = node.update_sent_version = node.update_sent_at = None


def take_out(node: models.OsqueryNode) -> None:
    """As it was; osquery was uninstalled meanwhile: it says so."""
    was = node.trashed_from or NodeStatus.ACTIVE.value
    gone = node.uninstalled_at is not None and was != NodeStatus.BLOCKED.value
    node.status = NodeStatus.UNINSTALLED.value if gone else was
    if gone:
        node.node_key_hash = None
    node.trashed_at = node.trashed_from = None


def delete(db: Session, node: models.OsqueryNode) -> None:
    """The device and what it sent. Its history stays, detached (SQLite does
    not apply ON DELETE SET NULL). The caller commits."""
    db.query(models.OsqueryNodeEvent).filter(models.OsqueryNodeEvent.node_id == node.id).update(
        {models.OsqueryNodeEvent.node_id: None}, synchronize_session=False
    )
    for kept in (models.OsqueryResult, models.OsqueryLiveAnswer):
        db.query(kept).filter(kept.node_id == node.id).delete(synchronize_session=False)
    db.delete(node)


class TrashRetention:
    """Called every minute by the scheduler, works once an hour."""

    _PERIOD = timedelta(hours=1)

    def __init__(self, session_factory: Callable[[], Session], clock: Callable[[], datetime], keep_days: int) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._keep = timedelta(days=keep_days)
        self._last_run: datetime | None = None

    def run_if_due(self) -> int:
        """Devices deleted for good."""
        now = self._clock()
        if self._keep <= timedelta(0) or (self._last_run is not None and now - self._last_run < self._PERIOD):
            return 0
        self._last_run = now
        N, deleted = models.OsqueryNode, 0
        with self._session_factory() as db:
            old = db.query(N).filter(N.status == NodeStatus.TRASHED.value, N.trashed_at <= now - self._keep).order_by(N.id).all()
            for node in old:
                due = deleted_at(node, self._keep)
                if due is None or due > now:
                    continue
                db.add(models.OsqueryNodeEvent(workspace_id=node.workspace_id, node_id=None, kind=EXPIRED,
                                               host_identifier=node.host_identifier, detail=node.hostname or "", at=now))
                delete(db, node)
                deleted += 1
            db.commit()
        if deleted:
            logger.info("osquery trash: %d device(s) deleted for good", deleted)
        return deleted


def _utc(moment: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; columns are UTC."""
    return moment if moment is None or moment.tzinfo else moment.replace(tzinfo=timezone.utc)
