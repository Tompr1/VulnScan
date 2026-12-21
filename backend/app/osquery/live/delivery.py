"""
Handing live queries to a device and taking its answers back (the agent
gateway's side): osquery's distributed read and write.

A device only gets the questions written for it, and only answers those: the
answer's row is looked up by device and by client, never by what the body
claims alone. Everything it sends is checked and cut to size.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from app.db import models
from app.osquery.collection import clean_rows, clean_value
from app.osquery.database import scope_to_client
from app.osquery.enrollment import NodeStatus
from app.osquery.gateway import NodeIdentity
from app.osquery.live.limits import MAX_ANSWER_BYTES, MAX_ROWS, bounded

_NAME = re.compile(r"^v0live_(\d{1,9})$")
# Questions handed over at once; the others follow a few seconds later.
_PER_READ = 5
# A device that took a question and said nothing (switched off, crashed) is
# asked again, once: a query that brings a device down is not insisted on.
_ASK_AGAIN_AFTER = timedelta(minutes=5)
_MAX_ATTEMPTS = 2
# After a question, the device comes back every 5 seconds for this long:
# whoever asks a question often asks a second one.
ACCELERATE_SECONDS = 60

_answers = models.OsqueryLiveAnswer.__table__
_queries = models.OsqueryLiveQuery.__table__
_nodes = models.OsqueryNode.__table__


@dataclass(frozen=True)
class Answer:
    id: int
    rows: list[dict[str, str]]
    truncated: bool
    error: str | None


class LiveDelivery:
    def __init__(self, session_factory: Callable[[], Session], clock: Callable[[], datetime]) -> None:
        self._session_factory = session_factory
        self._clock = clock

    def questions_for(self, identity: NodeIdentity) -> dict[str, str]:
        """{name: SQL} the device must run now. Nothing for a device waiting
        for approval."""
        if identity.status != NodeStatus.ACTIVE:
            return {}
        with self._session_factory() as db:
            scope_to_client(db, identity.workspace_id)
            now = self._clock()
            db.execute(update(_nodes).where(_nodes.c.id == identity.id, _nodes.c.workspace_id == identity.workspace_id,
                                            _nodes.c.live_since.is_(None)).values(live_since=now))
            found = db.execute(
                select(_answers.c.id, _answers.c.system, _queries.c.statements_json)
                .join(_queries, _queries.c.id == _answers.c.query_id)
                .where(
                    _answers.c.node_id == identity.id, _answers.c.workspace_id == identity.workspace_id,
                    _queries.c.workspace_id == identity.workspace_id,
                    _queries.c.cancelled_at.is_(None), _queries.c.expires_at > now,
                    or_(_answers.c.status == "waiting",
                        and_(_answers.c.status == "sent", _answers.c.attempts < _MAX_ATTEMPTS, _answers.c.sent_at < now - _ASK_AGAIN_AFTER)),
                )
                .order_by(_answers.c.id).limit(_PER_READ)
            ).all()
            questions = {}
            for row in found:
                statement = json.loads(row.statements_json).get(row.system)
                if statement:
                    questions[f"v0live_{row.id}"] = bounded(statement)
            if found:
                db.execute(update(_answers).where(_answers.c.id.in_([row.id for row in found]))
                           .values(status="sent", sent_at=now, attempts=_answers.c.attempts + 1))
            db.commit()
            return questions

    def keep(self, identity: NodeIdentity, answers: list[Answer]) -> int:
        """Store the answers to questions this device was handed and has not
        answered yet, unless they were cancelled. Returns how many were kept."""
        if not answers or identity.status != NodeStatus.ACTIVE:
            return 0
        with self._session_factory() as db:
            scope_to_client(db, identity.workspace_id)
            now = self._clock()
            awaited = set(db.execute(
                select(_answers.c.id).join(_queries, _queries.c.id == _answers.c.query_id)
                .where(_answers.c.id.in_([a.id for a in answers]), _answers.c.node_id == identity.id,
                       _answers.c.workspace_id == identity.workspace_id, _answers.c.status == "sent",
                       _queries.c.cancelled_at.is_(None))
            ).scalars())
            for answer in answers:
                if answer.id in awaited:
                    db.execute(update(_answers).where(_answers.c.id == answer.id).values(
                        status="failed" if answer.error is not None else "answered", answered_at=now, error=answer.error,
                        rows_json=json.dumps(answer.rows, separators=(",", ":"), ensure_ascii=False),
                        row_count=len(answer.rows), truncated=answer.truncated,
                    ))
            db.commit()
            return len(awaited)


def read_answers(body: dict[str, Any]) -> list[Answer]:
    """osquery's distributed write: rows, status code and error message by
    query name."""
    queries, statuses, messages = (body.get(key) if isinstance(body.get(key), dict) else {} for key in ("queries", "statuses", "messages"))
    answers = []
    for name in list(dict.fromkeys([*queries, *statuses]))[: 4 * _PER_READ]:
        known = _NAME.match(name)
        if not known:
            continue
        rows = queries.get(name)
        kept, truncated = clean_rows(rows if isinstance(rows, list) else [], MAX_ROWS)
        kept, too_large = _within(kept, MAX_ANSWER_BYTES)
        failed = str(statuses.get(name, 0)) != "0"
        error = (clean_value(messages.get(name))[:500] or "osquery could not run the query") if failed else None
        answers.append(Answer(int(known.group(1)), kept, truncated or too_large, error))
    return answers


def _within(rows: list[dict[str, str]], limit: int) -> tuple[list[dict[str, str]], bool]:
    size, kept = 0, []
    for row in rows:
        size += len(json.dumps(row, ensure_ascii=False).encode())
        if size > limit:
            return kept, True
        kept.append(row)
    return kept, False
