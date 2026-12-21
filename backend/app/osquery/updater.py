"""
Automatic updates of osquery on the devices.

osquery cannot update itself. The installer adds a small program next to it
(installers/update-unix.sh, update-windows.ps1), run every 5 minutes with
administrator rights, which asks the gateway whether its device should move
to another version, downloads the official package from the platform, checks
its SHA-256 and its publisher's signature, and installs it.

What the platform may make it do is only that: the answer is a version number
and a digest, never a command. The program builds the address and the file
name itself, refuses an older version than the one installed, and refuses a
package its publisher did not sign (no signature exists for .deb: there, the
digest given by the platform is the only check).

The program and its device are tied together by osquery itself: the program
keeps its state as the *names* of empty files in a folder only administrators
write to, and osquery reports that folder with the rest of the inventory, on
its own authenticated channel (query v0_updater):

    key_<64 hex>                          the random key it signs its requests with
    check_<result>_<version>_<platform>   its last visit; <version>: installed
    update_<result>_<version>_<platform>  its last attempt; <version>: wanted

The date of each file is the date of the event.

Which devices update, and when, is decided by app.osquery.rollout.

With the same key, a device tells that osquery is gone: the uninstall script
once it has removed everything, or this program when it finds osquery removed
by other means (Windows' own list of programs, a package manager). That only
ever takes the device out of what the platform follows.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import Row, insert, or_, select, update
from sqlalchemy.orm import Session

from app.db import models
from app.osquery import keys
from app.osquery.database import lock_client, scope_to_client
from app.osquery.enrollment import NodeStatus
from app.osquery.packages import PLATFORM_BY_ID, Asset, PackageStore, PackageUnavailable, UnknownPackage, asset, chosen_version
from app.osquery.rollout import UPDATED, Device, Stage, at_once, failed_recently, in_progress, stage_of, visits_alone
from app.osquery.updates import AgentState, agent_state

logger = logging.getLogger("v0cday.osquery.updater")

# What an attempt or a visit can end with: anything else is ignored.
CHECK_RESULTS = ("ok", "no-contact", "no-downloader", "bad-answer")
UPDATE_RESULTS = (UPDATED, "download", "digest", "signature", "install", "start")
UNINSTALLED = "uninstalled"  # in the device's history
# Who found osquery gone: the uninstall script that removed it, or the update program.
REMOVED_BY = ("script", "program")

_KEY = re.compile(r"key_([0-9a-f]{64})")
_CHECK = re.compile(rf"check_({'|'.join(CHECK_RESULTS)})_(\d+\.\d+\.\d+|unknown)_([a-z0-9-]+)")
_UPDATE = re.compile(rf"update_({'|'.join(UPDATE_RESULTS)})_(\d+\.\d+\.\d+)_([a-z0-9-]+)")

_settings = models.OsquerySettings.__table__
_nodes = models.OsqueryNode.__table__
_events = models.OsqueryNodeEvent.__table__


# ── What osquery reports of the program ──────────────────────────────────────

@dataclass(frozen=True)
class UpdaterState:
    """What the device's folder says; all None: no program there."""

    key_hash: str | None = None
    platform: str | None = None
    check: str | None = None
    checked_at: datetime | None = None
    update: str | None = None
    version: str | None = None
    updated_at: datetime | None = None

    def columns(self) -> dict[str, str | datetime | None]:
        return {
            "updater_key_hash": self.key_hash, "updater_platform": self.platform, "updater_check": self.check,
            "updater_checked_at": self.checked_at, "update_result": self.update, "update_version": self.version,
            "update_at": self.updated_at,
        }


def read_state(rows: list[dict[str, str]], now: datetime) -> UpdaterState:
    """The rows of v0_updater, read defensively like all a device sends."""
    found: dict[str, str | datetime | None] = {}
    for row in rows:
        name, at = row.get("filename", ""), _moment(row.get("mtime"), now)
        if key := _KEY.fullmatch(name):
            found["key_hash"] = keys.digest(key[1])
        elif (check := _CHECK.fullmatch(name)) and check[3] in PLATFORM_BY_ID:
            found |= {"check": check[1], "platform": check[3], "checked_at": at}
        elif (update := _UPDATE.fullmatch(name)) and update[3] in PLATFORM_BY_ID:
            found |= {"update": update[1], "version": update[2], "updated_at": at}
    return UpdaterState(**found)


def without_key(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """The rows as they are kept: the key itself is never stored."""
    return [row for row in rows if not row.get("filename", "").startswith("key_")]


def _moment(value: str | None, now: datetime) -> datetime:
    try:
        moment = datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return now
    return min(moment, now)  # a clock ahead of ours


# ── What the gateway answers the program ─────────────────────────────────────

@dataclass(frozen=True)
class Offer:
    version: str
    asset: Asset
    path: Path
    asked: bool = False  # by an administrator: even if it failed today

    def text(self) -> str:
        """One "name=value" per line: read by a shell script."""
        return (f"action=update\nversion={self.version}\nsha256={self.asset.sha256}\nsize={self.asset.size}\n"
                + ("retry=yes\n" if self.asked else ""))


NOTHING = "action=none\n"


# Between the answer and the end of the download that follows it.
_DOWNLOAD_WITHIN = timedelta(hours=2)
_CLIENT_COLUMNS = (_settings.c.id, _settings.c.workspace_id, _settings.c.enabled, _settings.c.auto_update,
                   _settings.c.osquery_version, _settings.c.rollout_version, _settings.c.rollout_open,
                   _settings.c.rollout_stopped_at)


@dataclass(frozen=True)
class Visit:
    """What a request of the update program came to."""

    known: bool
    offer: Offer | None = None


class UpdateDelivery:
    """Whether a device should update now, with the gateway's own rights: it
    reads what the platform decided, notes what it hands out, and only serves
    the packages the platform put in ``directory`` (PackageShare)."""

    def __init__(self, session_factory: Callable[[], Session], directory: str | Path,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        self._session_factory = session_factory
        self._directory = Path(directory)
        self._clock = clock

    def visit(self, public_id: str, key: str | None, platform: str | None, installed: str | None) -> Visit:
        """The program asks whether to update. An offer takes one of the
        client's places until the device says how it went."""
        with self._session_factory() as db:
            found = self._device(db, public_id, key)
            if found is None:
                return Visit(False)
            client, node = found
            now = self._clock()
            noted: dict[str, object] = {"updater_seen_at": now, "updater_visits_alone": visits_alone(node)}
            offer = self._package(client, node, platform, installed)
            if offer is not None and (offer.asked or self._has_a_place(db, client, node, now)):
                noted |= {"update_sent_version": offer.version, "update_sent_at": now}
            else:
                offer = None
            self._note(db, client, node, noted)
            db.commit()
        return Visit(True, offer)

    def package(self, public_id: str, key: str | None, platform: str | None, installed: str | None,
                version: str | None) -> Visit:
        """The program comes for the package it was just offered."""
        with self._session_factory() as db:
            found = self._device(db, public_id, key)
            if found is None:
                return Visit(False)
            client, node = found
            offer = self._package(client, node, platform, installed)
            device = Device.of(node)
            offered = (offer is not None and version == offer.version == device.sent_version and device.sent_at is not None
                       and self._clock() - device.sent_at < _DOWNLOAD_WITHIN)
        return Visit(True, offer if offered else None)

    def removed(self, public_id: str, key: str | None, by: str | None) -> bool:
        """osquery is gone from the device holding this key, whatever its
        status and even if the client turned osquery off since: that is when
        everything gets uninstalled. A blocked device stays blocked, one in
        the trash stays there. False: no such device."""
        with self._session_factory() as db:
            found = self._holder(db, public_id, key)
            if found is None:
                return False
            client, node = found
            if node.uninstalled_at is None:
                now = self._clock()
                followed = node.status in (NodeStatus.ACTIVE.value, NodeStatus.PENDING.value)
                self._note(db, client, node, {
                    "uninstalled_at": now, **({"status": NodeStatus.UNINSTALLED.value, "node_key_hash": None} if followed else {}),
                    "update_requested_version": None, "update_sent_version": None, "update_sent_at": None,
                })
                db.execute(insert(_events).values(
                    workspace_id=client.workspace_id, node_id=node.id, kind=UNINSTALLED, host_identifier=node.host_identifier,
                    detail=by if by in REMOVED_BY else "", at=now,
                ))
                db.commit()
        return True

    @classmethod
    def _device(cls, db: Session, public_id: str, key: str | None) -> tuple[Row, Row] | None:
        """The active device holding this key at this client's address, and
        the client, unless it turned osquery off."""
        found = cls._holder(db, public_id, key)
        if found is None or not found[0].enabled or found[1].status != NodeStatus.ACTIVE.value:
            return None
        return found

    @staticmethod
    def _holder(db: Session, public_id: str, key: str | None) -> tuple[Row, Row] | None:
        """The device holding this key at this client's address, and the
        client; the rest of the transaction is kept to that client."""
        if not key or not _KEY.fullmatch(f"key_{key}"):
            return None
        client = db.execute(select(*_CLIENT_COLUMNS).where(_settings.c.public_id == public_id)).first()
        if client is None:
            return None
        scope_to_client(db, client.workspace_id)
        node = db.execute(
            select(_nodes).where(_nodes.c.settings_id == client.id, _nodes.c.workspace_id == client.workspace_id,
                                 _nodes.c.updater_key_hash == keys.digest(key))
            # A machine that changed its hardware UUID has an older record too.
            .order_by((_nodes.c.status == NodeStatus.ACTIVE.value).desc(), _nodes.c.last_seen_at.desc()).limit(1)
        ).first()
        return None if node is None else (client, node)

    def _package(self, client: Row, node: Row, platform: str | None, installed: str | None) -> Offer | None:
        """The package this device may move to, if it is behind the client's
        version, allowed to update, and the platform has the package ready."""
        target = chosen_version(client.osquery_version)
        if agent_state(installed, target) is not AgentState.OUTDATED:
            return None
        asked = node.update_requested_version == target
        if not asked and not _turn_has_come(client, node, target):
            return None
        try:
            pinned = asset(target, platform or "")
        except UnknownPackage:
            return None
        path = shared_path(self._directory, target, pinned)
        return Offer(target, pinned, path, asked) if _is_whole(path, pinned) else None

    @staticmethod
    def _has_a_place(db: Session, client: Row, node: Row, now: datetime) -> bool:
        """Few devices update at a time: a failure takes a while to be known."""
        target = chosen_version(client.osquery_version)
        if failed_recently(Device.of(node), target, now):
            return False
        lock_client(db, client.id)
        others = db.execute(
            select(_nodes).where(_nodes.c.workspace_id == client.workspace_id, _nodes.c.settings_id == client.id,
                                 _nodes.c.status == NodeStatus.ACTIVE.value, _nodes.c.id != node.id)
        ).all()
        return sum(in_progress(Device.of(other), target, now) for other in others) < at_once(len(others) + 1)

    @staticmethod
    def _note(db: Session, client: Row, node: Row, values: dict[str, object]) -> None:
        db.execute(update(_nodes).where(_nodes.c.id == node.id, _nodes.c.workspace_id == client.workspace_id).values(**values))


def _turn_has_come(client: Row, node: Row, target: str) -> bool:
    """What the rollout says for this device."""
    if client.rollout_version != target:
        return False  # a version just chosen: the platform has not started its rollout yet
    stage = stage_of(client)
    return stage is Stage.EVERYONE or (stage is Stage.PILOTS and bool(node.update_pilot))


def shared_path(directory: Path, version: str, pinned: Asset) -> Path:
    return directory / version / pinned.name


def _is_whole(path: Path, pinned: Asset) -> bool:
    try:
        return path.stat().st_size == pinned.size
    except OSError:
        return False


# ── Packages put within the gateway's reach ──────────────────────────────────

class PackageShare:
    """Run by the platform's scheduler: gives the gateway the packages its
    devices will ask for. The gateway has neither internet access nor sight
    of the folder where installers (which hold secrets) are built."""

    _AFTER_FAILURE = timedelta(minutes=15)

    def __init__(self, session_factory: Callable[[], Session], store: PackageStore, directory: str | Path,
                 clock: Callable[[], datetime]) -> None:
        self._session_factory = session_factory
        self._store = store
        self._directory = Path(directory)
        self._clock = clock
        self._not_before: dict[tuple[str, str], datetime] = {}

    def run(self) -> int:
        """How many packages were added."""
        added = 0
        for version, platform in sorted(self._wanted()):
            pinned = asset(version, platform)
            target = shared_path(self._directory, version, pinned)
            now = self._clock()
            if _is_whole(target, pinned) or now < self._not_before.get((version, platform), now):
                continue
            try:
                _share(self._store.path(version, platform), target)
                added += 1
                logger.info("osquery package %s ready for automatic updates", pinned.name)
            except (PackageUnavailable, OSError) as exc:
                self._not_before[(version, platform)] = now + self._AFTER_FAILURE
                logger.warning("osquery package %s not available for automatic updates: %s", pinned.name, exc)
        return added

    def _wanted(self) -> set[tuple[str, str]]:
        S, N = models.OsquerySettings, models.OsqueryNode
        with self._session_factory() as db:
            rows = (
                db.query(S.osquery_version, S.auto_update, N.osquery_version, N.updater_platform, N.update_requested_version)
                .join(N, N.settings_id == S.id)
                .filter(S.enabled.is_(True), or_(S.auto_update.is_(True), N.update_requested_version.isnot(None)),
                        N.status == NodeStatus.ACTIVE.value, N.updater_platform.isnot(None))
                .distinct().all()
            )
        return {
            (chosen_version(chosen), platform) for chosen, auto_update, installed, platform, requested in rows
            if platform in PLATFORM_BY_ID and agent_state(installed, chosen_version(chosen)) is AgentState.OUTDATED
            and (auto_update or requested == chosen_version(chosen))
        }


def _share(source: Path, target: Path) -> None:
    """A copy the gateway's own user can read, complete or absent."""
    target.parent.mkdir(parents=True, exist_ok=True)
    for folder in (target.parent.parent, target.parent):
        os.chmod(folder, 0o755)
    temporary = target.with_name(f".{target.name}.{os.getpid()}")
    try:
        shutil.copyfile(source, temporary)
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
