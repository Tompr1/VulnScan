"""
Reading the activity log: filtered, newest first, page by page, and as a
file. Super admins only (app.api.routes_activity): it spans every client.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.activity.catalog import ACTIONS_BY_CODE, NEW_ADDRESS, SIGN_IN_FAILURES, Category
from app.activity.record import SYSTEM
from app.core.spreadsheet import safe_cell
from app.db import models

ROOT = "root"  # the "client" of what was done outside any client
_EXPORT_PAGE = 1000
# Done by a stranger or by the platform, but about the account they name.
_ABOUT_AN_ACCOUNT = ("session.login", SIGN_IN_FAILURES.code, NEW_ADDRESS.code)

COLUMNS = (
    "Date (UTC)", "User", "Client", "Action", "Category", "Outcome", "Object type", "Object", "Object ID", "Details",
    "IP address", "Location", "Browser", "Session", "Request", "Status code",
)


@dataclass(frozen=True)
class ActivityFilter:
    """What to read; a field left out does not filter."""

    user: str | None = None  # an account's address; with it, the failed sign-ins aimed at it and its alerts
    client: str | None = None  # a client's id, or ROOT
    category: Category | None = None
    event: str | None = None  # code of an action
    outcome: str | None = None
    ip: str | None = None  # its beginning is enough
    session_id: str | None = None
    text: str | None = None  # in the object, the details or the address of the account
    since: datetime | None = None
    until: datetime | None = None  # excluded

    def conditions(self) -> list[Any]:
        log = models.AuditLog
        found: list[Any] = []
        if self.user:
            email = _clean(self.user).lower()
            found.append(or_(func.lower(log.actor_email) == email,
                             log.event.in_(_ABOUT_AN_ACCOUNT) & (func.lower(log.resource) == email)))
        if self.client == ROOT:
            found.append(log.workspace_id.is_(None))
        elif self.client:
            # What Root did to the client (renamed it, moved its scans) is about it too.
            found.append(or_(log.workspace_id == int(self.client),
                             (log.resource_type == "client") & (log.resource_id == str(int(self.client)))))
        if self.category is not None:
            codes = [code for code, action in ACTIONS_BY_CODE.items() if action.category is self.category]
            named = log.event.in_(codes)
            # Rows from before actions had names, or whose action is gone.
            found.append(or_(named, log.event.not_in(list(ACTIONS_BY_CODE))) if self.category is Category.OTHER else named)
        if self.event:
            found.append(log.event == _clean(self.event))
        if self.outcome:
            found.append(log.outcome == _clean(self.outcome))
        if self.ip:
            found.append(log.ip.startswith(_clean(self.ip), autoescape=True))
        if self.session_id:
            found.append(log.session_id == _clean(self.session_id))
        if self.text:
            found.append(or_(*(column.icontains(_clean(self.text), autoescape=True)
                               for column in (log.resource, log.details_json, log.actor_email))))
        if self.since is not None:
            found.append(log.created_at >= _utc(self.since))
        if self.until is not None:
            found.append(log.created_at < _utc(self.until))
        return found


def page(db: Session, wanted: ActivityFilter, limit: int, before: int | None = None) -> dict[str, Any]:
    """The latest rows, or those older than the row ``before``; ``next`` is
    the ``before`` of the following page, None on the last one."""
    rows = _rows(db, wanted, limit + 1, before)
    return {"items": [to_json(row) for row in rows[:limit]], "next": rows[limit - 1].id if len(rows) > limit else None}


def choices(db: Session) -> dict[str, Any]:
    """What the log can be filtered on. Deleted accounts and clients are
    listed as long as something of them is left to read."""
    users = {email for (email,) in db.execute(select(models.User.email))}
    signed_in = {email for (email,) in db.execute(select(models.UserSession.email).distinct())}
    clients = dict(db.execute(select(models.Workspace.id, models.Workspace.name)).all())
    logged = db.execute(
        select(models.AuditLog.workspace_id, func.max(models.AuditLog.workspace_name))
        .where(models.AuditLog.workspace_id.is_not(None)).group_by(models.AuditLog.workspace_id)
    ).all()
    gone = {client_id: name for client_id, name in logged if client_id not in clients}
    return {
        "users": sorted(
            [{"email": email, "deleted": email not in users} for email in users | signed_in], key=lambda u: u["email"].lower(),
        ) + [{"email": SYSTEM, "deleted": False}],
        "clients": sorted(
            [{"id": i, "name": n, "deleted": False} for i, n in clients.items()]
            + [{"id": i, "name": n or f"Client #{i}", "deleted": True} for i, n in gone.items()],
            key=lambda c: (c["deleted"], c["name"].lower()),
        ),
        "actions": sorted(
            ({"event": a.code, "label": a.label, "category": a.category.value} for a in ACTIONS_BY_CODE.values()),
            key=lambda a: a["label"],
        ),
    }


def to_json(row: models.AuditLog) -> dict[str, Any]:
    action = ACTIONS_BY_CODE.get(row.event)
    return {
        "id": row.id,
        "at": _utc(row.created_at).isoformat(),
        "event": row.event,
        "label": action.label if action else row.event or row.action,
        "category": (action.category if action else Category.OTHER).value,
        "outcome": row.outcome,
        "status_code": row.status_code,
        "user": row.actor_email,
        "client": {"id": row.workspace_id, "name": row.workspace_name or f"Client #{row.workspace_id}"}
        if row.workspace_id is not None else None,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "resource": row.resource,
        "details": _details(row.details_json),
        "request": row.action,
        "ip": row.ip,
        "location": row.location,
        "user_agent": row.user_agent,
        "session_id": row.session_id,
    }


def newest_id(db: Session) -> int:
    return db.scalar(select(func.max(models.AuditLog.id))) or 0


def csv_lines(open_session: Callable[[], Session], wanted: ActivityFilter, newest: int) -> Iterator[bytes]:
    """The whole selection up to the row ``newest``, read by pages: a year of
    log must not be held in memory. Opens its own session, since it runs
    while the answer is sent."""
    yield "\ufeff".encode()  # Excel reads the accents
    yield _csv([COLUMNS])
    before = newest + 1
    while True:
        with open_session() as db:
            rows = _rows(db, wanted, _EXPORT_PAGE, before)
            if rows:
                yield _csv(_csv_row(to_json(row)) for row in rows)
        if len(rows) < _EXPORT_PAGE:
            return
        before = rows[-1].id


def _rows(db: Session, wanted: ActivityFilter, limit: int, before: int | None) -> list[models.AuditLog]:
    query = select(models.AuditLog).where(*wanted.conditions()).order_by(models.AuditLog.id.desc()).limit(limit)
    if before is not None:
        query = query.where(models.AuditLog.id < before)
    return list(db.scalars(query))


def _csv_row(item: dict[str, Any]) -> list[str]:
    cells = (
        item["at"][:19].replace("T", " "), item["user"], item["client"]["name"] if item["client"] else "", item["label"],
        item["category"], item["outcome"], item["resource_type"], item["resource"], item["resource_id"],
        json.dumps(item["details"], ensure_ascii=False) if item["details"] else "", item["ip"], item["location"],
        item["user_agent"], item["session_id"], item["request"], item["status_code"],
    )
    return [safe_cell("" if cell is None else str(cell)) for cell in cells]


def _csv(rows) -> bytes:
    buffer = io.StringIO()
    csv.writer(buffer, delimiter=";").writerows(rows)
    return buffer.getvalue().encode()


def _details(raw: str | None) -> dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _clean(text: str) -> str:
    return text.strip().replace("\x00", "")  # PostgreSQL refuses NUL characters


def _utc(moment: datetime) -> datetime:
    # SQLite gives back naive datetimes, in UTC, and compares them as text.
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
