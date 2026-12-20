"""
What the agent gateway does with the database: resolve the client named in
the URL, enroll a device, recognise a device by its node key.

The client always comes from the URL's public id, never from the body. Each
operation is one transaction scoped to that client (row-level security on
PostgreSQL) and every query filters on it as well, so a node key, a host
identifier or a secret of one client means nothing on another's address.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import models
from app.osquery import keys
from app.osquery.database import lock_client, scope_to_client
from app.osquery.enrollment import EnrollmentPolicy, NodeStatus, Refusal, SecretState, admit, host_identifier
from app.osquery.protocol import HostFacts

logger = logging.getLogger("v0cday.osquery.gateway")

SessionFactory = Callable[[], Session]

ENROLLED, RE_ENROLLED, REFUSED = "enrolled", "re_enrolled", "refused"
# A device seen again within this delay is not written again.
_SEEN_WRITE_INTERVAL = timedelta(seconds=60)
_COUNTED = (NodeStatus.PENDING.value, NodeStatus.ACTIVE.value)

_settings = models.OsquerySettings.__table__
_nodes = models.OsqueryNode.__table__
_events = models.OsqueryNodeEvent.__table__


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
        None when unknown there or blocked (osquery then enrolls again)."""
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
            if row is None or row.status == NodeStatus.BLOCKED.value:
                return None
            now = self._clock()
            if _seen_long_ago(row.last_seen_at, now) or row.last_seen_ip != ip[:64]:
                db.execute(update(_nodes).where(_nodes.c.id == row.id).values(last_seen_at=now, last_seen_ip=ip[:64]))
                db.commit()
            return NodeIdentity(row.id, client.workspace_id, client.settings_id, row.host_identifier, NodeStatus(row.status))

    # ── Internals ────────────────────────────────────────────────────────────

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
            select(_nodes.c.id, _nodes.c.status, _nodes.c.enroll_count)
            .where(_nodes.c.settings_id == client.settings_id, _nodes.c.workspace_id == client.workspace_id,
                   _nodes.c.host_identifier == identifier)
        ).first()
        counted = db.execute(
            select(func.count()).select_from(_nodes)
            .where(_nodes.c.settings_id == client.settings_id, _nodes.c.workspace_id == client.workspace_id,
                   _nodes.c.status.in_(_COUNTED), _nodes.c.host_identifier != identifier)
        ).scalar_one()
        admission = admit(NodeStatus(known.status) if known else None, client.policy, counted)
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
                enroll_count=(known.enroll_count or 0) + 1, decided_at=None, decided_by_user_id=None, **values,
            ))
            kind = RE_ENROLLED
        _record(db, client.workspace_id, node_id, kind, identifier, f"status={admission.status.value}", ip, now)
        db.commit()
        return Enrolled(node_key, admission.status)

    @staticmethod
    def _refuse(db: Session, client: ClientScope, refusal: Refusal, identifier: str, ip: str, now: datetime,
                node_id: int | None = None) -> Enrolled:
        _record(db, client.workspace_id, node_id, REFUSED, identifier, refusal.value, ip, now)
        db.commit()
        return Enrolled(None, refusal=refusal)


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
