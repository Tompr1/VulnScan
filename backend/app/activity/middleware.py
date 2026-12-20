"""
Writes the activity log: one row per recorded request, whatever its outcome.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi import FastAPI, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.activity.catalog import Action, Category, action_of
from app.activity.record import activity_entry
from app.core.geoip import resolve as geoip_resolve
from app.core.net import client_ip
from app.db import models

logger = logging.getLogger("v0cday.activity")

# An open page asks for its record again every few seconds: a session reading
# the same one is recorded once per period.
VIEW_PERIOD = timedelta(hours=1)


def install_activity_log(app: FastAPI, open_session: Callable[[], Session]) -> None:
    @app.middleware("http")
    async def activity_log(request: Request, call_next):
        try:
            response = await call_next(request)
        except Exception:
            # Answered with a 500 further out: the attempt is recorded too.
            await _record(request, 500, open_session)
            raise
        await _record(request, response.status_code, open_session)
        return response


async def _record(request: Request, status_code: int, open_session: Callable[[], Session]) -> None:
    """Never raises: the log must not break the request it describes."""
    try:
        route = request.scope.get("route")
        action = action_of(request.method, getattr(route, "path", None))
        if action is None:
            return
        entry = activity_entry(action, request, status_code, client_ip(request))
        # In a worker thread: a commit here would block the event loop.
        await run_in_threadpool(_write, action, entry, open_session)
    except Exception as exc:
        logger.warning("Activity not recorded for %s %s: %s", request.method, request.url.path, exc)


def _write(action: Action, entry: dict[str, Any], open_session: Callable[[], Session]) -> None:
    with open_session() as db:
        if action.category is Category.VIEW and not _is_new_view(db, entry):
            return
        # The names are copied: the row must still read well once the client is gone.
        client = db.get(models.Workspace, entry["workspace_id"]) if entry["workspace_id"] is not None else None
        db.add(models.AuditLog(**entry, workspace_name=client.name if client else "", location=geoip_resolve(entry["ip"])))
        db.commit()


def _is_new_view(db: Session, entry: dict[str, Any]) -> bool:
    """Whether this session has not just read this record. Without a valid
    session nothing was shown, and there is no one to name."""
    if entry["session_id"] is None:
        return False
    same = ("session_id", "workspace_id", "event", "resource_id", "resource", "outcome")
    return db.query(models.AuditLog.id).filter(
        *(getattr(models.AuditLog, name) == entry[name] for name in same),
        models.AuditLog.created_at > datetime.now(timezone.utc) - VIEW_PERIOD,
    ).first() is None
