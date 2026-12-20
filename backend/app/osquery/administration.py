"""
What a client's administrators do with osquery: turn it on, read and rotate
the enrollment secret, require approval of new devices, and decide on
devices (approve a pending one, block one, forget a blocked one so that it
may enroll again).

Every operation names the client it acts on; a device of another client is
"not found", never touched.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import models
from app.osquery import keys
from app.osquery.collection import ONLINE_WINDOW
from app.osquery.enrollment import NodeStatus

APPROVED, BLOCKED, FORGOTTEN = "approved", "blocked", "forgotten"
MAX_GRACE = timedelta(days=7)


class OsqueryNotEnabled(LookupError):
    """The client has not turned osquery on."""


class NodeNotFound(LookupError):
    pass


class DecisionNotAllowed(ValueError):
    """The decision does not apply to the device in its current state."""


class OsqueryAdministration:
    def __init__(self, db: Session, clock: Callable[[], datetime], encrypt: Callable[[str], str],
                 decrypt: Callable[[str], str]) -> None:
        self._db = db
        self._clock = clock
        self._encrypt = encrypt
        self._decrypt = decrypt

    # ── Settings ─────────────────────────────────────────────────────────────

    def settings_of(self, workspace_id: int) -> models.OsquerySettings | None:
        return self._db.query(models.OsquerySettings).filter(models.OsquerySettings.workspace_id == workspace_id).first()

    def configure(self, workspace_id: int, *, enabled: bool | None = None,
                  require_approval: bool | None = None) -> models.OsquerySettings:
        """Change the settings; turning osquery on the first time gives the
        client its address and secret."""
        row = self.settings_of(workspace_id)
        if row is None:
            if not enabled:
                raise OsqueryNotEnabled("Turn osquery on for this client first")
            secret = keys.new_secret()
            row = models.OsquerySettings(
                workspace_id=workspace_id, public_id=keys.new_public_id(), enabled=True,
                enroll_secret_hash=keys.digest(secret), enroll_secret_enc=self._encrypt(secret),
                require_approval=bool(require_approval), created_at=self._clock(),
            )
            self._db.add(row)
        else:
            if enabled is not None:
                row.enabled = enabled
            if require_approval is not None:
                row.require_approval = require_approval
        self._db.commit()
        self._db.refresh(row)
        return row

    def enroll_secret(self, workspace_id: int) -> str:
        return self._decrypt(self._required(workspace_id).enroll_secret_enc)

    def rotate_secret(self, workspace_id: int, grace: timedelta) -> models.OsquerySettings:
        """A new secret; the current one is still accepted for ``grace`` (at
        most a week), the time to deploy installers holding the new one.
        Devices already enrolled are not affected: they sign with their own
        node key."""
        if grace < timedelta(0) or grace > MAX_GRACE:
            raise ValueError("The previous secret may stay valid between 0 and 7 days")
        row = self._required(workspace_id)
        now = self._clock()
        secret = keys.new_secret()
        row.previous_secret_hash = row.enroll_secret_hash if grace else None
        row.previous_secret_expires_at = now + grace if grace else None
        row.enroll_secret_hash = keys.digest(secret)
        row.enroll_secret_enc = self._encrypt(secret)
        row.secret_rotated_at = now
        self._db.commit()
        self._db.refresh(row)
        return row

    def counts(self, workspace_id: int) -> dict[str, int]:
        rows = (
            self._db.query(models.OsqueryNode.status, func.count(models.OsqueryNode.id))
            .filter(models.OsqueryNode.workspace_id == workspace_id)
            .group_by(models.OsqueryNode.status)
        )
        found = dict(rows.all())
        return {status.value: found.get(status.value, 0) for status in NodeStatus}

    def connectivity_counts(self, workspace_id: int) -> dict[str, int]:
        """Active devices heard from within ONLINE_WINDOW, and the others."""
        since = self._clock() - ONLINE_WINDOW
        active = (
            self._db.query(models.OsqueryNode)
            .filter(models.OsqueryNode.workspace_id == workspace_id, models.OsqueryNode.status == NodeStatus.ACTIVE.value)
        )
        online = active.filter(models.OsqueryNode.last_seen_at >= since).count()
        return {"online": online, "silent": active.count() - online}

    # ── Devices ──────────────────────────────────────────────────────────────

    def node(self, workspace_id: int, node_id: int) -> models.OsqueryNode:
        return self._node(workspace_id, node_id)

    def results(self, workspace_id: int, node_id: int) -> dict[str, models.OsqueryResult]:
        """The latest snapshot of each query of one of the client's devices."""
        node = self._node(workspace_id, node_id)
        rows = (
            self._db.query(models.OsqueryResult)
            .filter(models.OsqueryResult.workspace_id == workspace_id, models.OsqueryResult.node_id == node.id)
            .all()
        )
        return {row.query_name: row for row in rows}

    def nodes(self, workspace_id: int, status: NodeStatus | None = None) -> list[models.OsqueryNode]:
        query = self._db.query(models.OsqueryNode).filter(models.OsqueryNode.workspace_id == workspace_id)
        if status is not None:
            query = query.filter(models.OsqueryNode.status == status.value)
        return query.order_by(models.OsqueryNode.status, func.lower(models.OsqueryNode.hostname), models.OsqueryNode.id).all()

    def events(self, workspace_id: int, node_id: int | None = None, limit: int = 100) -> list[models.OsqueryNodeEvent]:
        query = self._db.query(models.OsqueryNodeEvent).filter(models.OsqueryNodeEvent.workspace_id == workspace_id)
        if node_id is not None:
            query = query.filter(models.OsqueryNodeEvent.node_id == node_id)
        return query.order_by(models.OsqueryNodeEvent.at.desc(), models.OsqueryNodeEvent.id.desc()).limit(limit).all()

    def approve(self, workspace_id: int, node_id: int, user_id: int | None) -> models.OsqueryNode:
        node = self._node(workspace_id, node_id)
        if node.status != NodeStatus.PENDING.value:
            raise DecisionNotAllowed("Only a device waiting for approval can be approved")
        return self._decide(node, NodeStatus.ACTIVE, APPROVED, user_id)

    def block(self, workspace_id: int, node_id: int, user_id: int | None) -> models.OsqueryNode:
        """The device's key stops working and it cannot enroll again until
        it is forgotten."""
        node = self._node(workspace_id, node_id)
        if node.status == NodeStatus.BLOCKED.value:
            raise DecisionNotAllowed("The device is already blocked")
        node.node_key_hash = None
        return self._decide(node, NodeStatus.BLOCKED, BLOCKED, user_id)

    def forget(self, workspace_id: int, node_id: int, user_id: int | None) -> str:
        """Delete a blocked device: it may enroll again, as a new device.
        Its events stay. Returns its name."""
        node = self._node(workspace_id, node_id)
        if node.status != NodeStatus.BLOCKED.value:
            raise DecisionNotAllowed("Block the device before forgetting it")
        name = node.hostname or node.host_identifier
        # Its history stays, detached (SQLite does not apply ON DELETE SET NULL).
        self._db.query(models.OsqueryNodeEvent).filter(models.OsqueryNodeEvent.node_id == node.id).update(
            {models.OsqueryNodeEvent.node_id: None}, synchronize_session=False
        )
        self._event(node, FORGOTTEN, user_id, node_id=None)
        self._db.query(models.OsqueryResult).filter(models.OsqueryResult.node_id == node.id).delete(synchronize_session=False)
        self._db.delete(node)
        self._db.commit()
        return name

    # ── Internals ────────────────────────────────────────────────────────────

    def _required(self, workspace_id: int) -> models.OsquerySettings:
        row = self.settings_of(workspace_id)
        if row is None:
            raise OsqueryNotEnabled("osquery is not turned on for this client")
        return row

    def _node(self, workspace_id: int, node_id: int) -> models.OsqueryNode:
        node = (
            self._db.query(models.OsqueryNode)
            .filter(models.OsqueryNode.workspace_id == workspace_id, models.OsqueryNode.id == node_id)
            .first()
        )
        if node is None:
            raise NodeNotFound("device not found")
        return node

    def _decide(self, node: models.OsqueryNode, status: NodeStatus, kind: str, user_id: int | None) -> models.OsqueryNode:
        node.status = status.value
        node.decided_at = self._clock()
        node.decided_by_user_id = user_id
        self._event(node, kind, user_id)
        self._db.commit()
        self._db.refresh(node)
        return node

    def _event(self, node: models.OsqueryNode, kind: str, user_id: int | None, node_id: int | None | object = ...) -> None:
        self._db.add(models.OsqueryNodeEvent(
            workspace_id=node.workspace_id, node_id=node.id if node_id is ... else node_id, kind=kind,
            host_identifier=node.host_identifier, detail=f"user={user_id}" if user_id else "", at=self._clock(),
        ))
