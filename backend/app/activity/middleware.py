"""
Writes the activity log: one row per recorded request, whatever its outcome.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from fastapi import FastAPI, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.activity.catalog import action_of
from app.activity.record import activity_entry
from app.core.geoip import resolve as geoip_resolve
from app.core.net import client_ip
from app.db import models

logger = logging.getLogger("v0cday.activity")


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
        await run_in_threadpool(_write, entry, open_session)
    except Exception as exc:
        logger.warning("Activity not recorded for %s %s: %s", request.method, request.url.path, exc)


def _write(entry: dict[str, Any], open_session: Callable[[], Session]) -> None:
    with open_session() as db:
        # The names are copied: the row must still read well once the client is gone.
        client = db.get(models.Workspace, entry["workspace_id"]) if entry["workspace_id"] is not None else None
        db.add(models.AuditLog(**entry, workspace_name=client.name if client else "", location=geoip_resolve(entry["ip"])))
        db.commit()
