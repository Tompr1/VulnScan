"""
The activity log and the sessions are kept for a set time, then deleted: they
hold addresses and names, which are not to be kept for ever. The only code
that deletes rows of the log.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.activity.catalog import LOG_TRIMMED
from app.activity.protection import allow_deletion
from app.activity.record import record_background
from app.db import models

logger = logging.getLogger("v0cday.activity")

_PERIOD = timedelta(days=1)
_BATCH = 10_000  # per transaction: the log stays writable meanwhile


class ActivityRetention:
    """Called every minute by the scheduler: works once a day, the first time
    right after a start, so that frequent deploys never postpone it."""

    def __init__(self, session_factory: Callable[[], Session], clock: Callable[[], datetime], keep_days: int) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._keep_days = keep_days  # 0 or less: for ever
        self._last_run: datetime | None = None

    def run_if_due(self) -> int:
        """Rows of the log deleted."""
        now = self._clock()
        if self._keep_days <= 0 or (self._last_run is not None and now - self._last_run < _PERIOD):
            return 0
        self._last_run = now
        before = now - timedelta(days=self._keep_days)
        session, log = models.UserSession, models.AuditLog
        with self._session_factory() as db:
            rows = self._delete(db, log, log.created_at < before)
            # A session is past once over: ended, or expired.
            sessions = self._delete(db, session, func.coalesce(session.ended_at, session.expires_at) < before)
            if rows:
                record_background(db, LOG_TRIMMED, rows=rows, sessions=sessions, older_than_days=self._keep_days)
                logger.info("Activity log: %d rows older than %d days deleted", rows, self._keep_days)
        return rows

    @staticmethod
    def _delete(db: Session, model, condition) -> int:
        total = 0
        while True:
            allow_deletion(db)
            # Not synchronized with loaded objects: there are none.
            done = db.execute(
                delete(model).where(model.id.in_(select(model.id).where(condition).limit(_BATCH))),
                execution_options={"synchronize_session": False},
            ).rowcount
            db.commit()
            total += done
            if done < _BATCH:
                return total
