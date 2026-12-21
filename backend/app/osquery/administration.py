"""
What a client's administrators do with osquery: turn it on, choose the
version of its installers, read and rotate the enrollment secret, require
approval of new devices, hand out temporary download links, and decide on
devices (approve a pending one, block one, put one in the trash, restore it,
or delete it for good: it may then enroll again as a new device).

Every operation names the client it acts on; a device of another client is
"not found", never touched.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import models
from app.inventory.source import OSQUERY
from app.osquery import keys, trash
from app.osquery.collection import ONLINE_WINDOW
from app.osquery.packages import VERSIONS, chosen_version
from app.osquery.enrollment import NodeStatus
from app.osquery.rollout import UPDATED, Rollout
from app.osquery.updates import AgentState, agent_state, count_states

APPROVED, BLOCKED = "approved", "blocked"
UPDATE_ASKED = "update_asked"
MAX_GRACE = timedelta(days=7)
# A download link lasts a week at most.
MAX_LINK_LIFETIME = timedelta(days=7)


class OsqueryNotEnabled(LookupError):
    """The client has not turned osquery on."""


class NodeNotFound(LookupError):
    pass


class LinkNotFound(LookupError):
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

    def configure(self, workspace_id: int, *, enabled: bool | None = None, require_approval: bool | None = None,
                  osquery_version: str | None = None, silent_days: int | None = None,
                  auto_update: bool | None = None) -> models.OsquerySettings:
        """Change the settings; turning osquery on the first time gives the
        client its address and secret, and its inventory a source."""
        if osquery_version is not None and osquery_version not in VERSIONS:
            raise ValueError(f"osquery {osquery_version} is not offered (choose one of {', '.join(VERSIONS)})")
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
        if osquery_version is not None:
            row.osquery_version = osquery_version
        if auto_update is not None:
            row.auto_update = auto_update
        if silent_days is not None:
            row.inventory_silent_days = silent_days
        self._add_inventory_source(workspace_id)
        self._db.flush()
        self._rollout(row).advance()
        self._db.commit()
        self._db.refresh(row)
        return row

    def _add_inventory_source(self, workspace_id: int) -> None:
        C = models.InventoryConnection
        if self._db.query(C.id).filter(C.workspace_id == workspace_id, C.provider == OSQUERY).first() is None:
            self._db.add(C(workspace_id=workspace_id, provider=OSQUERY, name="osquery agents", tenant_id="", client_id="",
                           client_secret_enc="", sync_frequency="daily", created_at=self._clock()))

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

    def agent_counts(self, workspace_id: int, target: str) -> dict[str, int]:
        """The client's active devices, by the state of their osquery."""
        N = models.OsqueryNode
        versions = (
            self._db.query(N.osquery_version, func.count(N.id))
            .filter(N.workspace_id == workspace_id, N.status == NodeStatus.ACTIVE.value)
            .group_by(N.osquery_version)
        )
        return count_states(versions.all(), target)

    def updater_counts(self, workspace_id: int) -> dict[str, int]:
        """The client's active devices: those with the update program, those
        without it, and those whose last update failed."""
        N = models.OsqueryNode
        active = self._db.query(func.count(N.id)).filter(N.workspace_id == workspace_id, N.status == NodeStatus.ACTIVE.value)
        installed = active.filter(N.updater_key_hash.isnot(None)).scalar()
        return {"installed": installed, "missing": active.scalar() - installed,
                "failed": active.filter(N.update_result.isnot(None), N.update_result != UPDATED).scalar()}

    # ── Updates ──────────────────────────────────────────────────────────────

    def rollout(self, workspace_id: int) -> dict[str, Any] | None:
        """Where the client's automatic updates stand; None: updated by hand."""
        row = self.settings_of(workspace_id)
        return self._rollout(row).view() if row else None

    def resume_rollout(self, workspace_id: int, user_id: int | None) -> models.OsquerySettings:
        row = self._required(workspace_id, locked=True)
        self._rollout(row).resume(user_id)
        self._db.commit()
        return row

    def open_rollout(self, workspace_id: int, user_id: int | None) -> models.OsquerySettings:
        row = self._required(workspace_id, locked=True)
        self._rollout(row).open(user_id)
        self._db.commit()
        return row

    def set_pilot(self, workspace_id: int, node_id: int, pilot: bool) -> models.OsqueryNode:
        """A pilot updates before the client's other devices."""
        node = self._node(workspace_id, node_id)
        node.update_pilot = pilot
        self._db.commit()
        self._db.refresh(node)
        return node

    def ask_update(self, workspace_id: int, node_id: int, user_id: int | None) -> models.OsqueryNode:
        """This device updates at its next visit, whatever the rollout says."""
        node = self._node(workspace_id, node_id)
        version = self.version_of(self._required(workspace_id))
        if node.status != NodeStatus.ACTIVE.value:
            raise DecisionNotAllowed("Only an active device can be updated")
        if node.updater_key_hash is None:
            raise DecisionNotAllowed("This device does not have the update program: run the current installer on it")
        if agent_state(node.osquery_version, version) is not AgentState.OUTDATED:
            raise DecisionNotAllowed(f"This device is not behind osquery {version}")
        node.update_requested_version = version
        # What it says next of an earlier update is not the answer to this one.
        node.update_sent_version = node.update_sent_at = None
        self._event(node, UPDATE_ASKED, user_id)
        self._db.commit()
        self._db.refresh(node)
        return node

    def cancel_update(self, workspace_id: int, node_id: int) -> models.OsqueryNode:
        node = self._node(workspace_id, node_id)
        node.update_requested_version = None
        self._db.commit()
        self._db.refresh(node)
        return node

    def _rollout(self, row: models.OsquerySettings) -> Rollout:
        return Rollout(self._db, row, self._clock())

    @staticmethod
    def version_of(row: models.OsquerySettings) -> str:
        """The client's version, or the newest when it chose none or one no
        longer offered."""
        return chosen_version(row.osquery_version)

    # ── Download links ───────────────────────────────────────────────────────

    def create_link(self, workspace_id: int, label: str, lifetime: timedelta,
                    user_id: int | None) -> tuple[models.OsqueryDownloadLink, str]:
        """A link to the client's installers; the token is returned once."""
        if lifetime <= timedelta(0) or lifetime > MAX_LINK_LIFETIME:
            raise ValueError("A download link lasts between one hour and 7 days")
        settings_row = self._required(workspace_id)
        if not settings_row.enabled:
            raise OsqueryNotEnabled("Enrollment is off for this client")
        token = keys.new_secret()
        now = self._clock()
        link = models.OsqueryDownloadLink(
            workspace_id=workspace_id, token_hash=keys.digest(token), label=(label or "").strip()[:120],
            created_by_user_id=user_id, created_at=now, expires_at=now + lifetime,
        )
        self._db.add(link)
        self._db.commit()
        self._db.refresh(link)
        return link, token

    def links(self, workspace_id: int) -> list[models.OsqueryDownloadLink]:
        return (
            self._db.query(models.OsqueryDownloadLink)
            .filter(models.OsqueryDownloadLink.workspace_id == workspace_id)
            .order_by(models.OsqueryDownloadLink.created_at.desc(), models.OsqueryDownloadLink.id.desc())
            .all()
        )

    def revoke_link(self, workspace_id: int, link_id: int) -> models.OsqueryDownloadLink:
        link = (
            self._db.query(models.OsqueryDownloadLink)
            .filter(models.OsqueryDownloadLink.workspace_id == workspace_id, models.OsqueryDownloadLink.id == link_id)
            .first()
        )
        if link is None:
            raise LinkNotFound("download link not found")
        if link.revoked_at is None:
            link.revoked_at = self._clock()
            self._db.commit()
            self._db.refresh(link)
        return link

    def resolve_link(self, token: str | None) -> tuple[models.OsqueryDownloadLink, models.OsquerySettings] | None:
        """The link this token opens and its client's settings; None when the
        token is unknown, the link expired or was revoked, or the client
        turned enrollment off."""
        if not token or len(token) > 256:
            return None
        link = (
            self._db.query(models.OsqueryDownloadLink)
            .filter(models.OsqueryDownloadLink.token_hash == keys.digest(token))
            .first()
        )
        if link is None or link.revoked_at is not None or _aware(link.expires_at) <= self._clock():
            return None
        settings_row = self.settings_of(link.workspace_id)
        if settings_row is None or not settings_row.enabled:
            return None
        return link, settings_row

    def link_used(self, link: models.OsqueryDownloadLink) -> None:
        link.download_count = (link.download_count or 0) + 1
        link.last_used_at = self._clock()
        self._db.commit()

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
        else:
            query = query.filter(models.OsqueryNode.status != NodeStatus.TRASHED.value)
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
        if node.status == NodeStatus.TRASHED.value:
            raise DecisionNotAllowed("Restore the device from the trash before blocking it")
        node.node_key_hash = None
        return self._decide(node, NodeStatus.BLOCKED, BLOCKED, user_id)

    # ── Trash ────────────────────────────────────────────────────────────────

    def trashed(self, workspace_id: int) -> list[models.OsqueryNode]:
        N = models.OsqueryNode
        return (self._db.query(N).filter(N.workspace_id == workspace_id, N.status == NodeStatus.TRASHED.value)
                .order_by(N.trashed_at.desc(), N.id.desc()).all())

    def put_in_trash(self, workspace_id: int, node_id: int, user_id: int | None) -> models.OsqueryNode:
        node = self._node(workspace_id, node_id)
        if node.status == NodeStatus.TRASHED.value:
            raise DecisionNotAllowed("The device is already in the trash")
        trash.put_in(node, self._clock())
        self._event(node, trash.TRASHED, user_id)
        self._db.commit()
        self._db.refresh(node)
        return node

    def restore(self, workspace_id: int, node_id: int, user_id: int | None) -> models.OsqueryNode:
        node = self._node(workspace_id, node_id)
        if node.status != NodeStatus.TRASHED.value:
            raise DecisionNotAllowed("The device is not in the trash")
        trash.take_out(node)
        self._event(node, trash.RESTORED, user_id)
        self._db.commit()
        self._db.refresh(node)
        return node

    def forget(self, workspace_id: int, node_id: int, user_id: int | None) -> str:
        """Delete for good a device of the trash, or a blocked one: it may
        enroll again, as a new device. Its events stay. Returns its name."""
        node = self._node(workspace_id, node_id)
        if node.status not in (NodeStatus.BLOCKED.value, NodeStatus.TRASHED.value):
            raise DecisionNotAllowed("Put the device in the trash before deleting it")
        name = node.hostname or node.host_identifier
        self._event(node, trash.FORGOTTEN, user_id, node_id=None)
        trash.delete(self._db, node)
        self._db.commit()
        return name

    # ── Internals ────────────────────────────────────────────────────────────

    def _required(self, workspace_id: int, locked: bool = False) -> models.OsquerySettings:
        """``locked``: the scheduler moves rollouts at the same time."""
        query = self._db.query(models.OsquerySettings).filter(models.OsquerySettings.workspace_id == workspace_id)
        row = (query.populate_existing().with_for_update() if locked else query).first()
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


def _aware(moment: datetime) -> datetime:
    """SQLite returns naive datetimes; columns are UTC."""
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
