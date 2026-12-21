"""
What the agent gateway does with the database: resolve the client named in
the URL, enroll a device, recognise a device by its node key, keep the
snapshots an active device sends.

The client always comes from the URL's public id, never from the body. Each
operation is one transaction scoped to that client (row-level security on
PostgreSQL) and every query filters on it as well, so a node key, a host
identifier or a secret of one client means nothing on another's address.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import Row, func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import models
from app.osquery import collection, keys, rollout, updater
from app.osquery.database import lock_client, scope_to_client
from app.osquery.enrollment import EnrollmentPolicy, NodeStatus, Refusal, SecretState, admit, host_identifier
from app.osquery.collection import Snapshot
from app.osquery.protocol import HostFacts

logger = logging.getLogger("v0cday.osquery.gateway")

SessionFactory = Callable[[], Session]

ENROLLED, RE_ENROLLED, REFUSED = "enrolled", "re_enrolled", "refused"
AGENT_UPDATED, UPDATE_FAILED = "agent_updated", "agent_update_failed"
# A device seen again within this delay is not written again.
_SEEN_WRITE_INTERVAL = timedelta(seconds=60)
# osquery retries a refused enrollment forever (a blocked device, a wrong
# secret): the same refusal is recorded once within this delay.
_REFUSAL_REPEAT = timedelta(hours=1)
_COUNTED = (NodeStatus.PENDING.value, NodeStatus.ACTIVE.value)
# Whose node key opens nothing.
_SHUT_OUT = (NodeStatus.BLOCKED.value, NodeStatus.UNINSTALLED.value, NodeStatus.TRASHED.value)

_settings = models.OsquerySettings.__table__
_nodes = models.OsqueryNode.__table__
_events = models.OsqueryNodeEvent.__table__
_results = models.OsqueryResult.__table__


@dataclass(frozen=True)
class ClientScope:
    settings_id: int
    workspace_id: int
    secrets: SecretState
    policy: EnrollmentPolicy


@dataclass(frozen=True)
class Enrolled:
    node_key: str | None
    status: NodeStatus | None = None
    refusal: Refusal | None = None


@dataclass(frozen=True)
class NodeIdentity:
    id: int
    workspace_id: int
    settings_id: int
    host_identifier: str
    status: NodeStatus


class OsqueryGateway:
    def __init__(self, session_factory: SessionFactory, clock: Callable[[], datetime], default_max_devices: int) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._default_max_devices = default_max_devices

    def now(self) -> datetime:
        return self._clock()

    def enroll(self, public_id: str, secret: str | None, raw_host_identifier: object, facts: HostFacts, ip: str) -> Enrolled:
        with self._session_factory() as db:
            client = self._client(db, public_id)
            if client is None:
                return Enrolled(None, refusal=Refusal.UNKNOWN_CLIENT)
            now = self._clock()
            scope_to_client(db, client.workspace_id)
            identifier = host_identifier(raw_host_identifier)
            if not client.secrets.accepts(secret, now, keys.matches):
                return self._refuse(db, client, Refusal.WRONG_SECRET, identifier or "", ip, now)
            if identifier is None:
                return self._refuse(db, client, Refusal.NO_IDENTIFIER, "", ip, now)
            lock_client(db, client.settings_id)
            try:
                return self._enroll(db, client, identifier, facts, ip, now)
            except IntegrityError:  # two enrollments of one device at once, without the lock (SQLite)
                db.rollback()
                logger.info("Concurrent enrollment of one device of client %d: it will try again", client.workspace_id)
                return Enrolled(None, refusal=Refusal.RETRY)

    def authenticate(self, public_id: str, node_key: str | None, ip: str) -> NodeIdentity | None:
        """The device signing with this node key at this client's address;
        None when unknown there, blocked or in the trash (osquery then
        enrolls again)."""
        if not node_key:
            return None
        with self._session_factory() as db:
            client = self._client(db, public_id)
            if client is None:
                return None
            scope_to_client(db, client.workspace_id)
            row = db.execute(
                select(_nodes.c.id, _nodes.c.host_identifier, _nodes.c.status, _nodes.c.last_seen_at, _nodes.c.last_seen_ip)
                .where(_nodes.c.settings_id == client.settings_id, _nodes.c.workspace_id == client.workspace_id,
                       _nodes.c.node_key_hash == keys.digest(node_key))
            ).first()
            if row is None:
                return None
            now = self._clock()
            if row.status in _SHUT_OUT:
                if row.status == NodeStatus.TRASHED.value:
                    _still_there(db, row, ip, now)
                    db.commit()
                return None
            if _seen_long_ago(row.last_seen_at, now) or row.last_seen_ip != ip[:64]:
                db.execute(update(_nodes).where(_nodes.c.id == row.id).values(last_seen_at=now, last_seen_ip=ip[:64]))
                db.commit()
            return NodeIdentity(row.id, client.workspace_id, client.settings_id, row.host_identifier, NodeStatus(row.status))

    def awaited_queries(self, identity: NodeIdentity) -> frozenset[str]:
        """What is still missing from the first inventory of a device that
        has just enrolled, or was just approved, and what tells whether the
        update it was given went well; nothing the rest of the time."""
        if identity.status != NodeStatus.ACTIVE:
            return frozenset()
        with self._session_factory() as db:
            scope_to_client(db, identity.workspace_id)
            node = db.execute(
                select(_nodes.c.platform, _nodes.c.last_enrolled_at, _nodes.c.decided_at, _nodes.c.update_sent_at,
                       _nodes.c.update_result, _nodes.c.update_version, _nodes.c.update_reported_at, _nodes.c.osquery_version)
                .where(_nodes.c.id == identity.id, _nodes.c.workspace_id == identity.workspace_id)
            ).first()
            if node is None:
                return frozenset()
            now = self._clock()
            # Given an update: how it went is wanted soon, the others wait for
            # it. Then osquery's own version, which may come a little later.
            answered = node.update_result == updater.UPDATED and node.osquery_version != node.update_version
            since_update = _utc(node.update_sent_at or (node.update_reported_at if answered else None))
            updating = since_update is not None and now - since_update < rollout.IN_PROGRESS_FOR
            after_update = frozenset(
                q.name for q in collection.missing_queries(node.platform, (), (collection.SYSTEM, collection.UPDATER))
            ) if updating else frozenset()
            since = max(_utc(m) for m in (node.last_enrolled_at, node.decided_at) if m is not None)
            if now - since >= collection.FIRST_INVENTORY_WINDOW:
                return after_update
            received = set(db.execute(
                select(_results.c.query_name).where(_results.c.node_id == identity.id, _results.c.workspace_id == identity.workspace_id)
            ).scalars())
        return after_update | frozenset(q.name for q in collection.missing_queries(node.platform, received))

    def store_results(self, identity: NodeIdentity, snapshots: dict[str, Snapshot]) -> int:
        """Keep the latest snapshot of each query of an active device, and
        what its system snapshots say about it. Returns the snapshots kept:
        none for a device waiting for approval or blocked meanwhile."""
        if not snapshots:
            return 0
        with self._session_factory() as db:
            scope_to_client(db, identity.workspace_id)
            if self._status(db, identity) != NodeStatus.ACTIVE.value:
                return 0
            now = self._clock()
            columns = {"last_result_at": now}
            known = {
                row.query_name: row for row in db.execute(
                    select(_results.c.id, _results.c.query_name, _results.c.collected_at)
                    .where(_results.c.node_id == identity.id, _results.c.workspace_id == identity.workspace_id)
                )
            }
            kept = 0
            for snapshot in snapshots.values():
                of_updater = snapshot.name in collection.UPDATER_QUERIES
                rows = updater.without_key(snapshot.rows) if of_updater else snapshot.rows
                values = {
                    "rows_json": json.dumps(rows, separators=(",", ":"), ensure_ascii=False),
                    "row_count": len(rows), "truncated": snapshot.truncated,
                    "collected_at": snapshot.collected_at, "received_at": now,
                }
                row = known.get(snapshot.name)
                if row is None:
                    db.execute(insert(_results).values(workspace_id=identity.workspace_id, node_id=identity.id,
                                                       query_name=snapshot.name, **values))
                elif _utc(row.collected_at) <= snapshot.collected_at:  # an older one sent late is dropped
                    db.execute(update(_results).where(_results.c.id == row.id).values(**values))
                else:
                    continue
                kept += 1
                if of_updater:
                    columns.update(self._updater_columns(db, identity, updater.read_state(snapshot.rows, now), now))
            if any(name in collection.SUMMARY_QUERIES for name in snapshots):
                columns.update(collection.summarize(self._summary_snapshots(db, identity)).columns())
            db.execute(update(_nodes).where(_nodes.c.id == identity.id, _nodes.c.workspace_id == identity.workspace_id)
                       .values(**columns))
            try:
                db.commit()
            except IntegrityError:  # two batches of one device at once: the next one brings it again
                db.rollback()
                logger.info("Concurrent results of device %d: dropped, osquery sends them again", identity.id)
                return 0
            return kept

    def record_error(self, identity: NodeIdentity, message: str) -> None:
        """The last error osquery reported on this device."""
        with self._session_factory() as db:
            scope_to_client(db, identity.workspace_id)
            db.execute(update(_nodes).where(_nodes.c.id == identity.id, _nodes.c.workspace_id == identity.workspace_id)
                       .values(last_error=message, last_error_at=self._clock()))
            db.commit()

    # ── Internals ────────────────────────────────────────────────────────────

    @staticmethod
    def _status(db: Session, identity: NodeIdentity) -> str | None:
        return db.execute(
            select(_nodes.c.status).where(_nodes.c.id == identity.id, _nodes.c.workspace_id == identity.workspace_id,
                                          _nodes.c.settings_id == identity.settings_id)
        ).scalar()

    @staticmethod
    def _updater_columns(db: Session, identity: NodeIdentity, state: updater.UpdaterState, now: datetime) -> dict:
        """The state of the device's update program; an attempt not seen yet
        joins the device's history."""
        known = db.execute(
            select(_nodes.c.update_result, _nodes.c.update_version, _nodes.c.update_at, _nodes.c.update_sent_at,
                   _nodes.c.update_requested_version)
            .where(_nodes.c.id == identity.id, _nodes.c.workspace_id == identity.workspace_id)
        ).one()
        if state.update and (state.update, state.version, state.updated_at) != (known.update_result, known.update_version, _utc(known.update_at)):
            done = state.update == updater.UPDATED
            _record(db, identity.workspace_id, identity.id, AGENT_UPDATED if done else UPDATE_FAILED, identity.host_identifier,
                    state.version if done else f"{state.version} {state.update}", "", now)
            columns = {**state.columns(), "update_reported_at": now}
            if known.update_sent_at is not None:  # the answer to what it was given
                columns |= {"update_sent_at": None, "update_sent_version": None}
                if known.update_requested_version == state.version:
                    columns["update_requested_version"] = None
            return columns
        return state.columns()

    @staticmethod
    def _summary_snapshots(db: Session, identity: NodeIdentity) -> dict[str, list[dict[str, str]]]:
        rows = db.execute(
            select(_results.c.query_name, _results.c.rows_json)
            .where(_results.c.node_id == identity.id, _results.c.workspace_id == identity.workspace_id,
                   _results.c.query_name.in_(collection.SUMMARY_QUERIES))
        )
        return {row.query_name: json.loads(row.rows_json or "[]") for row in rows}

    def _client(self, db: Session, public_id: str) -> ClientScope | None:
        # Named columns only: the gateway's role may not read the encrypted secret.
        row = db.execute(
            select(_settings.c.id, _settings.c.workspace_id, _settings.c.enabled, _settings.c.enroll_secret_hash,
                   _settings.c.previous_secret_hash, _settings.c.previous_secret_expires_at,
                   _settings.c.require_approval, _settings.c.max_devices)
            .where(_settings.c.public_id == public_id)
        ).first()
        if row is None or not row.enabled:
            return None
        return ClientScope(
            settings_id=row.id,
            workspace_id=row.workspace_id,
            secrets=SecretState(row.enroll_secret_hash, row.previous_secret_hash, _utc(row.previous_secret_expires_at)),
            policy=EnrollmentPolicy(bool(row.require_approval), row.max_devices if row.max_devices is not None else self._default_max_devices),
        )

    def _enroll(self, db: Session, client: ClientScope, identifier: str, facts: HostFacts, ip: str, now: datetime) -> Enrolled:
        known = db.execute(
            select(_nodes.c.id, _nodes.c.status, _nodes.c.enroll_count, _nodes.c.last_seen_at, _nodes.c.uninstalled_at,
                   _nodes.c.trashed_from)
            .where(_nodes.c.settings_id == client.settings_id, _nodes.c.workspace_id == client.workspace_id,
                   _nodes.c.host_identifier == identifier)
        ).first()
        counted = db.execute(
            select(func.count()).select_from(_nodes)
            .where(_nodes.c.settings_id == client.settings_id, _nodes.c.workspace_id == client.workspace_id,
                   _nodes.c.status.in_(_COUNTED), _nodes.c.host_identifier != identifier)
        ).scalar_one()
        reinstalled = known is not None and known.uninstalled_at is not None and known.trashed_from != NodeStatus.BLOCKED.value
        admission = admit(NodeStatus(known.status) if known else None, client.policy, counted, reinstalled)
        if admission.refusal is Refusal.IN_TRASH:
            # The trash says it, instead of a line of history an hour.
            _still_there(db, known, ip, now)
            db.commit()
            return Enrolled(None, refusal=admission.refusal)
        if not admission.admitted:
            return self._refuse(db, client, admission.refusal, identifier, ip, now, known.id if known else None)

        node_key = keys.new_secret()
        values = {
            "node_key_hash": keys.digest(node_key), "status": admission.status.value, "last_enrolled_at": now,
            "last_seen_at": now, "last_seen_ip": ip[:64], **_facts(facts),
        }
        if known is None:
            node_id = db.execute(insert(_nodes).values(
                workspace_id=client.workspace_id, settings_id=client.settings_id, host_identifier=identifier,
                first_enrolled_at=now, enroll_count=1, **values,
            )).inserted_primary_key[0]
            kind = ENROLLED
        else:
            node_id = known.id
            db.execute(update(_nodes).where(_nodes.c.id == node_id).values(
                enroll_count=(known.enroll_count or 0) + 1, decided_at=None, decided_by_user_id=None,
                uninstalled_at=None, trashed_at=None, trashed_from=None, **values,
            ))
            kind = RE_ENROLLED
        _record(db, client.workspace_id, node_id, kind, identifier, f"status={admission.status.value}", ip, now)
        db.commit()
        return Enrolled(node_key, admission.status)

    @staticmethod
    def _refuse(db: Session, client: ClientScope, refusal: Refusal, identifier: str, ip: str, now: datetime,
                node_id: int | None = None) -> Enrolled:
        already = db.execute(
            select(_events.c.id).where(
                _events.c.workspace_id == client.workspace_id, _events.c.kind == REFUSED,
                _events.c.host_identifier == identifier[:255], _events.c.detail == refusal.value,
                _events.c.ip == ip[:64], _events.c.at > now - _REFUSAL_REPEAT,
            ).limit(1)
        ).first()
        if already is None:
            _record(db, client.workspace_id, node_id, REFUSED, identifier, refusal.value, ip, now)
        db.commit()
        return Enrolled(None, refusal=refusal)


def _still_there(db: Session, node: Row, ip: str, now: datetime) -> None:
    """A device in the trash called: osquery is still installed on it."""
    if _seen_long_ago(node.last_seen_at, now):
        db.execute(update(_nodes).where(_nodes.c.id == node.id).values(last_seen_at=now, last_seen_ip=ip[:64]))


def _record(db: Session, workspace_id: int, node_id: int | None, kind: str, identifier: str, detail: str, ip: str,
            now: datetime) -> None:
    db.execute(insert(_events).values(
        workspace_id=workspace_id, node_id=node_id, kind=kind, host_identifier=identifier[:255], detail=detail,
        ip=ip[:64], at=now,
    ))


def _facts(facts: HostFacts) -> dict:
    return {
        "hostname": facts.hostname, "hardware_uuid": facts.hardware_uuid, "hardware_serial": facts.hardware_serial,
        "platform": facts.platform, "os_name": facts.os_name, "os_version": facts.os_version,
        "osquery_version": facts.osquery_version,
    }


def _seen_long_ago(last_seen_at: datetime | None, now: datetime) -> bool:
    seen = _utc(last_seen_at)
    return seen is None or now - seen >= _SEEN_WRITE_INTERVAL


def _utc(moment: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; columns are UTC."""
    if moment is None or moment.tzinfo is not None:
        return moment
    return moment.replace(tzinfo=timezone.utc)
