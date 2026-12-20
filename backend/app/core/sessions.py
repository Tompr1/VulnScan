"""
Sessions of the web interface, kept in the database so that they can be ended.

A token is valid on its own for hours: signing out in the browser only forgets
it. Each token therefore names the session it belongs to (``sid``), and a
request is accepted only while that session is open. The rows are kept once
ended: they tell who was connected, from where, and until when.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Mapping

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.db import models

# Life of a token; opening a client issues a new one and extends the session.
SESSION_TTL = timedelta(hours=12)
# Open pages poll every few seconds: the last activity is precise to this.
_SEEN_PRECISION = timedelta(minutes=1)
_MAX_USER_AGENT = 512


class EndReason(str, Enum):
    SIGNED_OUT = "signed_out"
    REVOKED = "revoked"  # by a super admin
    PASSWORD_CHANGED = "password_changed"
    ACCOUNT_DELETED = "account_deleted"
    PURGED = "purged"  # python -m app.purge


class UserSessions:
    """The caller commits, except for ``is_open``."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def open(self, user: models.User, ip: str, location: str | None, user_agent: str) -> models.UserSession:
        now = _now()
        session = models.UserSession(
            id=uuid.uuid4().hex, user_id=user.id, email=user.email,
            ip=ip[:64], location=location, user_agent=user_agent[:_MAX_USER_AGENT],
            started_at=now, last_seen_at=now, expires_at=now + SESSION_TTL,
        )
        self._db.add(session)
        return session

    def is_open(self, claims: Mapping[str, Any]) -> bool:
        """Is the session of this (verified) token still open? Notes the
        activity, in its own small commit."""
        session = self._db.get(models.UserSession, claims["sid"]) if claims.get("sid") else None
        if session is None or session.ended_at is not None or session.user_id != claims.get("uid"):
            return False
        now = _now()
        if now - _aware(session.last_seen_at) >= _SEEN_PRECISION:
            session.last_seen_at = now
            self._db.commit()
        return True

    def extend(self, session_id: str) -> None:
        self._db.execute(update(models.UserSession).where(models.UserSession.id == session_id)
                         .values(expires_at=_now() + SESSION_TTL))

    def end(self, session_id: str, reason: EndReason) -> None:
        self._end(reason, models.UserSession.id == session_id)

    def end_all_of(self, user_id: int, reason: EndReason, keep: str | None = None) -> None:
        """End the sessions of an account, all but ``keep`` (the current one)."""
        conditions = [models.UserSession.user_id == user_id]
        if keep is not None:
            conditions.append(models.UserSession.id != keep)
        self._end(reason, *conditions)

    def end_everyone(self, reason: EndReason) -> None:
        self._end(reason)

    def _end(self, reason: EndReason, *conditions) -> None:
        self._db.execute(
            update(models.UserSession)
            .where(models.UserSession.ended_at.is_(None), *conditions)
            .values(ended_at=_now(), end_reason=reason.value)
            .execution_options(synchronize_session="fetch")
        )


def is_active(session: models.UserSession) -> bool:
    """Neither ended nor expired."""
    return session.ended_at is None and _aware(session.expires_at) > _now()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(moment: datetime) -> datetime:
    # SQLite gives back naive datetimes, in UTC.
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
