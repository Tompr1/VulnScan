"""
Asking a live query to a client's devices, following it and reading its
answers (the platform's side).

Every operation names the client it acts on; a query or a device of another
client is "not found". The answers of an administrator's own SQL are for
administrators only, as its launch is: ``may_read_sql`` says who asks.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, defer

from app.db import models
from app.osquery.enrollment import NodeStatus
from app.osquery.live import catalog, sql
from app.osquery.live.sql import LINUX, MACOS, SYSTEMS, WINDOWS

ALL, DEVICES = "all", "devices"
TARGETS = (ALL, *SYSTEMS, DEVICES)

# States of an answer: the first five are stored, the others follow from the query's.
WAITING, SENT, ANSWERED, FAILED, UNSUPPORTED = "waiting", "sent", "answered", "failed", "unsupported"
NO_ANSWER, CANCELLED = "no_answer", "cancelled"

MIN_LIFETIME, MAX_LIFETIME = timedelta(minutes=5), timedelta(days=7)
# Queries of one client devices may still answer: each costs every device some work.
MAX_OPEN = 10
_BATCH = 500


class LiveQueryNotFound(LookupError):
    pass


class LiveQueryRefused(ValueError):
    """The query cannot be asked as it is; the message says why."""


class TooManyOpenQueries(RuntimeError):
    pass


@dataclass(frozen=True)
class Target:
    kind: str = ALL
    node_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class Author:
    user_id: int | None
    name: str


def system_of(platform: str | None) -> str | None:
    """The system of a device, from osquery's os_version.platform ("windows",
    "darwin", or the Linux distribution); None until it is known."""
    return {None: None, "": None, "windows": WINDOWS, "darwin": MACOS}.get(platform, LINUX)


class LiveQueries:
    def __init__(self, db: Session, clock: Callable[[], datetime]) -> None:
        self._db = db
        self._clock = clock

    # ── Asking ───────────────────────────────────────────────────────────────

    def ask_catalog(self, workspace_id: int, query_id: str, value: str | None, target: Target, lifetime: timedelta,
                    author: Author) -> models.OsqueryLiveQuery:
        query = catalog.BY_ID.get(query_id)
        if query is None:
            raise LiveQueryRefused("This query is not in the catalogue")
        try:
            statements = query.statements(value)
        except catalog.InvalidValue as exc:
            raise LiveQueryRefused(str(exc)) from None
        kept = catalog.checked_value(query.parameter, value) if query.parameter else None
        return self._ask(workspace_id, statements, target, lifetime, author, title=query.title, catalog_id=query.id, value=kept)

    def ask_sql(self, workspace_id: int, text: str, title: str, target: Target, lifetime: timedelta,
                author: Author) -> models.OsqueryLiveQuery:
        """An administrator's own SQL: the caller checks who asks."""
        try:
            systems = sql.supported_systems(text)
        except sql.SqlRefused as exc:
            raise LiveQueryRefused(str(exc)) from None
        return self._ask(workspace_id, {system: text.strip() for system in systems}, target, lifetime, author,
                         title=(title or "").strip()[:255] or "SQL query")

    def _ask(self, workspace_id: int, statements: dict[str, str], target: Target, lifetime: timedelta, author: Author,
             *, title: str, catalog_id: str | None = None, value: str | None = None) -> models.OsqueryLiveQuery:
        if not MIN_LIFETIME <= lifetime <= MAX_LIFETIME:
            raise LiveQueryRefused("A query stays open between 5 minutes and 7 days")
        now = self._clock()
        if len(self._open(workspace_id, now)) >= MAX_OPEN:
            raise TooManyOpenQueries(f"{MAX_OPEN} queries are still open for this client: cancel one or wait for its end")
        nodes = self._targeted(workspace_id, target)
        if not nodes:
            raise LiveQueryRefused("No active device matches this choice")
        if not any(system_of(node.platform) in statements for node in nodes):
            raise LiveQueryRefused("None of these devices runs a system this query exists for")
        query = models.OsqueryLiveQuery(
            workspace_id=workspace_id, catalog_id=catalog_id, title=title, value=value, target=target.kind,
            statements_json=json.dumps(statements, ensure_ascii=False), created_by_user_id=author.user_id,
            created_by=author.name[:255], created_at=now, expires_at=now + lifetime,
        )
        self._db.add(query)
        self._db.flush()
        self._db.add_all(
            models.OsqueryLiveAnswer(
                workspace_id=workspace_id, query_id=query.id, node_id=node.id, system=system_of(node.platform) or "",
                status=WAITING if system_of(node.platform) in statements else UNSUPPORTED,
            ) for node in nodes
        )
        self._db.commit()
        self._db.refresh(query)
        return query

    def _targeted(self, workspace_id: int, target: Target) -> list[models.OsqueryNode]:
        """The active devices meant. A chosen device that is another client's,
        or not active, makes the whole choice wrong: it is never left out in
        silence."""
        N = models.OsqueryNode
        if target.kind not in TARGETS:
            raise LiveQueryRefused("Unknown choice of devices")
        active = self._db.query(N).filter(N.workspace_id == workspace_id, N.status == NodeStatus.ACTIVE.value).order_by(N.id)
        if target.kind == DEVICES:
            wanted = set(target.node_ids)
            nodes = [node for node in active if node.id in wanted]
            if len(nodes) != len(wanted):
                raise LiveQueryNotFound("One of these devices is unknown or not active")
            return nodes
        return [node for node in active if target.kind == ALL or system_of(node.platform) == target.kind]

    def cancel(self, workspace_id: int, query_id: int, may_read_sql: bool) -> models.OsqueryLiveQuery:
        """No device is asked any more, and an answer still on its way is dropped."""
        query = self.get(workspace_id, query_id, may_read_sql)
        if query.cancelled_at is None and _utc(query.expires_at) > self._clock():
            query.cancelled_at = self._clock()
            self._db.commit()
            self._db.refresh(query)
        return query

    # ── Following ────────────────────────────────────────────────────────────

    def get(self, workspace_id: int, query_id: int, may_read_sql: bool) -> models.OsqueryLiveQuery:
        Q = models.OsqueryLiveQuery
        query = self._db.query(Q).filter(Q.workspace_id == workspace_id, Q.id == query_id).first()
        if query is None or (query.catalog_id is None and not may_read_sql):
            raise LiveQueryNotFound("live query not found")
        return query

    def recent(self, workspace_id: int, may_read_sql: bool, limit: int = 50) -> list[models.OsqueryLiveQuery]:
        Q = models.OsqueryLiveQuery
        query = self._db.query(Q).filter(Q.workspace_id == workspace_id)
        if not may_read_sql:
            query = query.filter(Q.catalog_id.isnot(None))
        return query.order_by(Q.created_at.desc(), Q.id.desc()).limit(limit).all()

    def counts(self, queries: Sequence[models.OsqueryLiveQuery]) -> dict[int, dict[str, int]]:
        """Devices by state, for each query."""
        A, by_id = models.OsqueryLiveAnswer, {query.id: query for query in queries}
        found: dict[int, dict[str, int]] = {query_id: {} for query_id in by_id}
        rows = self._db.query(A.query_id, A.status, func.count(A.id)).filter(A.query_id.in_(by_id)).group_by(A.query_id, A.status)
        for query_id, status, number in rows:
            state = self.state(by_id[query_id], status)
            found[query_id][state] = found[query_id].get(state, 0) + number
        return found

    def answers(self, query: models.OsqueryLiveQuery) -> list[tuple[models.OsqueryLiveAnswer, models.OsqueryNode]]:
        """Each device asked with its answer, without the rows."""
        A, N = models.OsqueryLiveAnswer, models.OsqueryNode
        return (
            self._db.query(A, N).options(defer(A.rows_json)).join(N, N.id == A.node_id)
            .filter(A.query_id == query.id, A.workspace_id == query.workspace_id)
            .order_by(func.lower(N.hostname), N.id).all()
        )

    def rows(self, query: models.OsqueryLiveQuery) -> Iterator[tuple[models.OsqueryNode, dict[str, str]]]:
        """Every row answered, device by device: only one device's rows are in
        memory at a time (a whole fleet may answer gigabytes)."""
        A = models.OsqueryLiveAnswer
        for answer, node in self.answers(query):
            if answer.row_count:
                text = self._db.execute(select(A.rows_json).where(A.id == answer.id)).scalar_one_or_none()
                for row in json.loads(text or "[]"):
                    yield node, row

    def state(self, query: models.OsqueryLiveQuery, status: str) -> str:
        """What a stored status means now that the query may be over."""
        if status not in (WAITING, SENT):
            return status
        if query.cancelled_at is not None:
            return CANCELLED
        return NO_ANSWER if _utc(query.expires_at) <= self._clock() else status

    @staticmethod
    def is_open(counts: dict[str, int]) -> bool:
        """Whether an answer may still come."""
        return bool(counts.get(WAITING) or counts.get(SENT))

    def _open(self, workspace_id: int, now: datetime) -> set[int]:
        Q, A = models.OsqueryLiveQuery, models.OsqueryLiveAnswer
        return set(self._db.execute(
            select(Q.id).join(A, A.query_id == Q.id)
            .where(Q.workspace_id == workspace_id, Q.cancelled_at.is_(None), Q.expires_at > now, A.status.in_((WAITING, SENT)))
            .distinct()
        ).scalars())


class LiveQueryRetention:
    """Answers describe people's machines: they are deleted after a set time.
    Called every minute by the scheduler, works once a day."""

    _PERIOD = timedelta(days=1)

    def __init__(self, session_factory: Callable[[], Session], clock: Callable[[], datetime], keep_days: int) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._keep_days = keep_days  # 0 or less: for ever
        self._last_run: datetime | None = None

    def run_if_due(self) -> int:
        """Queries deleted, with their answers."""
        now = self._clock()
        if self._keep_days <= 0 or (self._last_run is not None and now - self._last_run < self._PERIOD):
            return 0
        self._last_run = now
        Q, A = models.OsqueryLiveQuery, models.OsqueryLiveAnswer
        with self._session_factory() as db:
            old = db.execute(select(Q.id).where(Q.expires_at < now - timedelta(days=self._keep_days))).scalars().all()
            for start in range(0, len(old), _BATCH):
                ids = old[start:start + _BATCH]
                db.execute(delete(A).where(A.query_id.in_(ids)))
                db.execute(delete(Q).where(Q.id.in_(ids)))
                db.commit()
        return len(old)


def _utc(moment: datetime) -> datetime:
    """SQLite returns naive datetimes; columns are UTC."""
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
