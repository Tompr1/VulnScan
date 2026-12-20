"""
/activity — the activity log, for super admins only: who did what, on which
client, from where. Read-only: no route changes or deletes a row.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.activity import journal
from app.activity.catalog import Category
from app.activity.record import describe
from app.api.deps import get_db, require_global_admin
from app.core.config import settings
from app.db.session import SessionLocal

router = APIRouter(prefix="/activity", tags=["activity"], dependencies=[Depends(require_global_admin)])


def get_session_factory() -> Callable[[], Session]:
    return SessionLocal


def _filter(
    user: str | None = Query(None, max_length=255),
    client: str | None = Query(None, pattern=r"^(root|\d{1,9})$"),
    category: Category | None = None,
    event: str | None = Query(None, max_length=64),
    outcome: Literal["success", "denied", "failed"] | None = None,
    ip: str | None = Query(None, max_length=64),
    session_id: str | None = Query(None, max_length=32),
    q: str | None = Query(None, max_length=200),
    since: datetime | None = None,
    until: datetime | None = None,
) -> journal.ActivityFilter:
    return journal.ActivityFilter(user=user, client=client, category=category, event=event, outcome=outcome, ip=ip,
                                  session_id=session_id, text=q, since=since, until=until)


@router.get("")
def list_activity(
    wanted: journal.ActivityFilter = Depends(_filter),
    before: int | None = Query(None, ge=1),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """The latest rows first; ``next``, when set, is the ``before`` of the
    following page."""
    return journal.page(db, wanted, limit, before)


@router.get("/choices")
def list_choices(db: Session = Depends(get_db)):
    """The accounts, clients and actions the log can be filtered on, and how
    many days it is kept (0: for ever)."""
    return {**journal.choices(db), "keep_days": max(settings.ACTIVITY_RETENTION_DAYS, 0)}


@router.get("/export")
def export_activity(
    request: Request,
    wanted: journal.ActivityFilter = Depends(_filter),
    db: Session = Depends(get_db),
    open_session: Callable[[], Session] = Depends(get_session_factory),
):
    """Everything the filters select now, as CSV. Exporting is itself
    recorded, after what the file holds."""
    describe(request, filters={name: value for name, value in vars(wanted).items() if value is not None})
    name = f"v0cday-activity-{datetime.now(timezone.utc):%Y%m%d-%H%M}.csv"
    return StreamingResponse(journal.csv_lines(open_session, wanted, journal.newest_id(db)), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})
