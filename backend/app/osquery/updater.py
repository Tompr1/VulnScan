"""
Automatic updates of osquery on the devices.

osquery cannot update itself. The installer adds a small program next to it
(installers/update-unix.sh, update-windows.ps1), run every hour with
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

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import models
from app.osquery import keys
from app.osquery.database import scope_to_client
from app.osquery.enrollment import NodeStatus
from app.osquery.packages import PLATFORM_BY_ID, Asset, PackageStore, PackageUnavailable, UnknownPackage, asset, chosen_version
from app.osquery.updates import AgentState, agent_state

logger = logging.getLogger("v0cday.osquery.updater")

UPDATED = "updated"
# What an attempt or a visit can end with: anything else is ignored.
CHECK_RESULTS = ("ok", "no-contact", "no-downloader", "bad-answer")
UPDATE_RESULTS = (UPDATED, "download", "digest", "signature", "install", "start")

_KEY = re.compile(r"key_([0-9a-f]{64})")
_CHECK = re.compile(rf"check_({'|'.join(CHECK_RESULTS)})_(\d+\.\d+\.\d+|unknown)_([a-z0-9-]+)")
_UPDATE = re.compile(rf"update_({'|'.join(UPDATE_RESULTS)})_(\d+\.\d+\.\d+)_([a-z0-9-]+)")

_settings = models.OsquerySettings.__table__
_nodes = models.OsqueryNode.__table__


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

    def text(self) -> str:
        """One "name=value" per line: read by a shell script."""
        return f"action=update\nversion={self.version}\nsha256={self.asset.sha256}\nsize={self.asset.size}\n"


NOTHING = "action=none\n"


class UpdateDelivery:
    """Whether a device should update, with the gateway's own rights: it
    only reads, and only serves the packages the platform put in
    ``directory`` (PackageShare)."""

    def __init__(self, session_factory: Callable[[], Session], directory: str | Path) -> None:
        self._session_factory = session_factory
        self._directory = Path(directory)

    def recognize(self, public_id: str, key: str | None) -> str | None:
        """The version the client of this active device chose, "" when the
        client updates by hand; None: no such device."""
        if not key or not _KEY.fullmatch(f"key_{key}"):
            return None
        with self._session_factory() as db:
            client = db.execute(
                select(_settings.c.id, _settings.c.workspace_id, _settings.c.enabled, _settings.c.auto_update,
                       _settings.c.osquery_version)
                .where(_settings.c.public_id == public_id)
            ).first()
            if client is None or not client.enabled:
                return None
            scope_to_client(db, client.workspace_id)
            known = db.execute(
                select(_nodes.c.id).where(
                    _nodes.c.settings_id == client.id, _nodes.c.workspace_id == client.workspace_id,
                    _nodes.c.updater_key_hash == keys.digest(key), _nodes.c.status == NodeStatus.ACTIVE.value,
                ).limit(1)
            ).first()
        if known is None:
            return None
        return chosen_version(client.osquery_version) if client.auto_update else ""

    def offer(self, target: str, platform: str | None, installed: str | None) -> Offer | None:
        """The package to move to ``target``, if this agent is behind it and
        the platform has the package ready."""
        if not target or agent_state(installed, target) is not AgentState.OUTDATED:
            return None
        try:
            pinned = asset(target, platform or "")
        except UnknownPackage:
            return None
        path = shared_path(self._directory, target, pinned)
        if not _is_whole(path, pinned):
            return None
        return Offer(target, pinned, path)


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
                db.query(S.osquery_version, N.osquery_version, N.updater_platform)
                .join(N, N.settings_id == S.id)
                .filter(S.enabled.is_(True), S.auto_update.is_(True), N.status == NodeStatus.ACTIVE.value,
                        N.updater_platform.isnot(None))
                .distinct().all()
            )
        return {
            (chosen_version(chosen), platform) for chosen, installed, platform in rows
            if platform in PLATFORM_BY_ID and agent_state(installed, chosen_version(chosen)) is AgentState.OUTDATED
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
