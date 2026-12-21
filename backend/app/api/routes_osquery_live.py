"""
/osquery/live — asking a client's devices a question now, and reading what
they answer.

- everyone with access to the client reads the catalogue, the validated
  queries asked and their answers;
- analysts and administrators ask a validated query, and cancel one;
- administrators only write their own SQL, and read what it brought back:
  its text goes to the activity log, even when it is refused.

Nothing here talks to a device: devices collect their questions from the
agent gateway (app.osquery.live.delivery).
"""
from __future__ import annotations

import csv
import json
import os
import re
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask

from app.activity.record import describe
from app.api.deps import get_db, require_role
from app.core.spreadsheet import safe_cell
from app.db import models
from app.osquery import collection
from app.osquery.live import catalog
from app.osquery.live.limits import MAX_ROWS
from app.osquery.live.service import (
    Author, LiveQueries, LiveQueryNotFound, LiveQueryRefused, Target, TooManyOpenQueries,
)
from app.osquery.live.sql import MAX_SQL

router = APIRouter(prefix="/osquery/live", tags=["osquery"])

_READERS = ("admin", "analyst", "viewer")


class AskBody(BaseModel):
    target: Literal["all", "windows", "macos", "linux", "devices"] = "all"
    node_ids: list[int] = Field(default_factory=list, max_length=5000)  # when target is "devices"
    # How long devices may still answer: one that is off answers when it is back.
    minutes: int = Field(default=60, ge=5, le=7 * 24 * 60)


class CatalogBody(AskBody):
    catalog_id: str = Field(max_length=64)
    value: str | None = Field(default=None, max_length=1000)


class SqlBody(AskBody):
    sql: str = Field(max_length=4 * MAX_SQL)
    title: str = Field(default="", max_length=255)


def _live(db: Session) -> LiveQueries:
    return LiveQueries(db, lambda: datetime.now(timezone.utc))


@router.get("/catalog")
def get_catalog(_user=Depends(require_role(*_READERS))):
    return [
        {"id": q.id, "title": q.title, "description": q.description, "category": q.category, "sql": dict(q.sql),
         "parameter": {"label": q.parameter.label, "placeholder": q.parameter.placeholder} if q.parameter else None}
        for q in catalog.QUERIES
    ]


# ─── Asking ───────────────────────────────────────────────────────────────────

@router.post("/queries")
def ask_query(request: Request, body: CatalogBody, user=Depends(require_role("admin", "analyst")), db: Session = Depends(get_db)):
    live = _live(db)
    describe(request, catalog_id=body.catalog_id, value=body.value, target=_said(body))
    return _asked(request, live, user, lambda: live.ask_catalog(
        user["ws"], body.catalog_id, body.value, _target(body), timedelta(minutes=body.minutes), _author(user)))


@router.post("/sql")
def ask_sql(request: Request, body: SqlBody, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    live = _live(db)
    # Before it is checked: a refused query is recorded with its text too.
    describe(request, sql=body.sql[:MAX_SQL], target=_said(body))
    return _asked(request, live, user, lambda: live.ask_sql(
        user["ws"], body.sql, body.title, _target(body), timedelta(minutes=body.minutes), _author(user)))


def _asked(request: Request, live: LiveQueries, user: dict, ask) -> dict[str, Any]:
    try:
        query = ask()
    except LiveQueryNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except LiveQueryRefused as exc:
        raise HTTPException(422, str(exc)) from None
    except TooManyOpenQueries as exc:
        raise HTTPException(409, str(exc)) from None
    counts = live.counts([query])[query.id]
    describe(request, resource=query.title, resource_id=query.id, devices=sum(counts.values()))
    return _query(live, query, counts)


@router.post("/queries/{query_id}/cancel")
def cancel_query(request: Request, query_id: int, user=Depends(require_role("admin", "analyst")), db: Session = Depends(get_db)):
    live = _live(db)
    try:
        query = live.cancel(user["ws"], query_id, _is_admin(user))
    except LiveQueryNotFound:
        raise HTTPException(404, "live query not found") from None
    describe(request, resource=query.title)
    return _query(live, query, live.counts([query])[query.id])


# ─── Reading ──────────────────────────────────────────────────────────────────

@router.get("/queries")
def list_queries(limit: int = Query(default=50, ge=1, le=200), user=Depends(require_role(*_READERS)), db: Session = Depends(get_db)):
    live = _live(db)
    queries = live.recent(user["ws"], _is_admin(user), limit)
    counts = live.counts(queries)
    return [_query(live, query, counts[query.id]) for query in queries]


@router.get("/queries/{query_id}")
def get_query(query_id: int, limit: int = Query(default=2000, ge=1, le=10000), user=Depends(require_role(*_READERS)),
              db: Session = Depends(get_db)):
    """The query, where each device stands, and the first rows answered."""
    live = _live(db)
    query = _found(live, user, query_id)
    now = datetime.now(timezone.utc)
    answers = live.answers(query)
    # Counted on what was just read, not asked again: an answer may arrive in
    # between, and a query said to be over would show a device still waiting.
    counts = dict(Counter(live.state(query, answer.status) for answer, _ in answers))
    return {
        **_query(live, query, counts),
        "statements": json.loads(query.statements_json),
        "row_count": sum(answer.row_count for answer, _ in answers),
        "max_rows_per_device": MAX_ROWS,
        "devices": [
            {"node_id": node.id, "name": _name(node), "system": answer.system, "state": live.state(query, answer.status),
             "row_count": answer.row_count, "truncated": answer.truncated, "error": answer.error,
             "answered_at": _iso(answer.answered_at), "live_since": _iso(node.live_since), "last_seen_at": _iso(node.last_seen_at),
             "connectivity": collection.connectivity(node.last_seen_at, now)}
            for answer, node in answers
        ],
        "rows": [{"node_id": node.id, "device": _name(node), "values": row} for node, row in islice(live.rows(query), limit)],
    }


@router.get("/queries/{query_id}/export")
def export_answers(request: Request, query_id: int, user=Depends(require_role(*_READERS)), db: Session = Depends(get_db)):
    """Every row answered, as CSV. Written to a file first: the columns are
    only known once every device's rows were read."""
    live = _live(db)
    query = _found(live, user, query_id)
    columns = list(dict.fromkeys(name for _node, row in live.rows(query) for name in row))
    handle, path = tempfile.mkstemp(suffix=".csv")
    try:
        with os.fdopen(handle, "w", encoding="utf-8-sig", newline="") as output:
            writer = csv.writer(output, delimiter=";")
            writer.writerow([safe_cell(name) for name in ("device", *columns)])
            for node, row in live.rows(query):
                writer.writerow([safe_cell(_name(node)), *(safe_cell(row.get(name, "")) for name in columns)])
    except BaseException:
        os.unlink(path)
        raise
    describe(request, resource=query.title)
    slug = re.sub(r"[^a-z0-9]+", "-", query.title.lower()).strip("-")[:60] or "query"
    return FileResponse(path, media_type="text/csv; charset=utf-8", filename=f"v0cday-{slug}-{query.id}.csv",
                        background=BackgroundTask(os.unlink, path))


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _found(live: LiveQueries, user: dict, query_id: int) -> models.OsqueryLiveQuery:
    try:
        return live.get(user["ws"], query_id, _is_admin(user))
    except LiveQueryNotFound:
        raise HTTPException(404, "live query not found") from None


def _is_admin(user: dict) -> bool:
    return user["role"] == "admin"


def _author(user: dict) -> Author:
    return Author(user.get("uid"), str(user.get("sub") or ""))


def _target(body: AskBody) -> Target:
    return Target(body.target, tuple(body.node_ids) if body.target == "devices" else ())


def _said(body: AskBody) -> Any:
    return {"device_ids": body.node_ids[:50], "devices": len(body.node_ids)} if body.target == "devices" else body.target


def _name(node: models.OsqueryNode) -> str:
    return node.hostname or node.host_identifier


def _query(live: LiveQueries, query: models.OsqueryLiveQuery, counts: dict[str, int]) -> dict[str, Any]:
    return {
        "id": query.id, "catalog_id": query.catalog_id, "title": query.title, "value": query.value, "target": query.target,
        "created_by": query.created_by, "created_at": _iso(query.created_at), "expires_at": _iso(query.expires_at),
        "cancelled_at": _iso(query.cancelled_at), "open": live.is_open(counts), "counts": counts, "devices_total": sum(counts.values()),
    }


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).isoformat()
