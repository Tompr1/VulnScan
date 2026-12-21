"""
osquery inventory source: the client's enrolled devices, as last described by
the snapshots the agent gateway stored (app.osquery). Nothing is asked to the
devices here, so one that is switched off keeps its last known state.

A device leaves the inventory when it is blocked, uninstalled, put in the trash
or forgotten, or when it has been silent for longer than the client's delay
(30 days by default).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from sqlalchemy.orm import Session

from app.db import models
from app.inventory.domain import Device, InstalledApp, InventorySnapshot, Platform
from app.inventory.source import OSQUERY
from app.osquery import collection
from app.osquery.enrollment import NodeStatus

logger = logging.getLogger(__name__)

DEFAULT_SILENT_DAYS = 30
_SOFTWARE_QUERIES = tuple(q.name for q in collection.QUERIES if q.kind == collection.SOFTWARE)
_READ_QUERIES = ("v0_system_info", "v0_windows_build", *_SOFTWARE_QUERIES)
# A device first appears once all this was received: without its software, all
# of it would read as newly installed at the next sync; without its serial
# number, it would not be recognised as the one Intune knows. A query that fails
# on a device is not waited for beyond collection.FIRST_INVENTORY_WINDOW, nor
# its software beyond this delay.
_NEEDED_KINDS = (collection.SYSTEM, collection.ENCRYPTION, collection.SOFTWARE)
_SOFTWARE_DELAY = timedelta(days=1)
_WINDOWS_BUILD = re.compile(r"\d+(\.\d+)?")
# Columns of inventory_devices.
_MAX_ID, _MAX_OS_NAME = 128, 64

# Registry EditionID -> marketing name, in English whatever the device's language.
_WINDOWS_EDITIONS = {
    "Core": "Home", "CoreN": "Home", "CoreSingleLanguage": "Home", "CoreCountrySpecific": "Home",
    "Professional": "Pro", "ProfessionalN": "Pro", "ProfessionalWorkstation": "Pro for Workstations",
    "ProfessionalEducation": "Pro Education",
    "Enterprise": "Enterprise", "EnterpriseN": "Enterprise", "Education": "Education", "EducationN": "Education",
    "EnterpriseS": "Enterprise LTSC", "EnterpriseSN": "Enterprise LTSC",
    "IoTEnterprise": "IoT Enterprise", "IoTEnterpriseS": "IoT Enterprise LTSC",
}

Rows = dict[str, list[dict[str, str]]]


class OsquerySource:
    name = OSQUERY

    def __init__(
        self,
        session_factory: Callable[[], Session],
        workspace_id: int,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._session_factory = session_factory
        self._workspace_id = workspace_id
        self._clock = clock

    def check_access(self) -> None:
        """Nothing to check: the data is already here."""

    def collect(self) -> InventorySnapshot:
        now = self._clock()
        devices, skipped_devices, skipped_apps = [], 0, 0
        with self._session_factory() as db:
            for node in ready_nodes(db, self._workspace_id, now):
                # One device at a time: its software alone may be a few megabytes.
                try:
                    device, skipped = _device(node, _rows(db, node.id))
                except ValueError as exc:
                    logger.warning("Skipping osquery device #%d: %s", node.id, exc)
                    skipped_devices += 1
                    continue
                devices.append(device)
                skipped_apps += skipped
        logger.info("osquery: %d devices for client #%d", len(devices), self._workspace_id)
        return InventorySnapshot(OSQUERY, tuple(devices), now, skipped_devices, skipped_apps)


def ready_nodes(db: Session, workspace_id: int, now: datetime, among: Collection[int] | None = None) -> list[models.OsqueryNode]:
    """The client's devices that belong in its inventory (among these ones)."""
    nodes = [n for n in _heard_nodes(db, workspace_id, now, (NodeStatus.ACTIVE,)) if among is None or n.id in among]
    received = _received(db, workspace_id, [n.id for n in nodes] if among is not None else None)
    return [n for n in nodes if _is_ready(n, received.get(n.id, set()), now)]


def _heard_nodes(db: Session, workspace_id: int, now: datetime, statuses: Collection[NodeStatus]) -> list[models.OsqueryNode]:
    """The devices heard from within the client's delay."""
    N = models.OsqueryNode
    silent_days = (
        db.query(models.OsquerySettings.inventory_silent_days)
        .filter(models.OsquerySettings.workspace_id == workspace_id).scalar()
    )
    since = now - timedelta(days=silent_days or DEFAULT_SILENT_DAYS)
    return (
        db.query(N)
        .filter(N.workspace_id == workspace_id, N.status.in_([s.value for s in statuses]), N.last_seen_at >= since)
        .order_by(N.id)
        .all()
    )


def _received(db: Session, workspace_id: int, node_ids: Collection[int] | None) -> dict[int, set[str]]:
    """The queries each device answered."""
    R = models.OsqueryResult
    rows = db.query(R.node_id, R.query_name).filter(R.workspace_id == workspace_id)
    if node_ids is not None:
        rows = rows.filter(R.node_id.in_(node_ids))
    found: dict[int, set[str]] = {}
    for node_id, query_name in rows:
        found.setdefault(node_id, set()).add(query_name)
    return found


def _is_ready(node: models.OsqueryNode, received: set[str], now: datetime) -> bool:
    if node.last_result_at is None or node.platform is None:
        return False
    if not collection.missing_queries(node.platform, received, _NEEDED_KINDS):
        return True
    waited = now - _collecting_since(node)
    has_software = any(name in _SOFTWARE_QUERIES for name in received)
    return waited >= (collection.FIRST_INVENTORY_WINDOW if has_software else _SOFTWARE_DELAY)


def _collecting_since(node: models.OsqueryNode) -> datetime:
    """Nothing is collected before a device is approved."""
    return max(_utc(m) for m in (node.first_enrolled_at, node.decided_at) if m is not None)


def external_id(node: models.OsqueryNode) -> str:
    """The device's own identifier (its hardware UUID): the same when it is
    forgotten and enrolls again."""
    identifier = node.host_identifier
    return identifier if len(identifier) <= _MAX_ID else hashlib.sha256(identifier.encode()).hexdigest()


def waiting_devices(db: Session, connection: models.InventoryConnection, now: datetime) -> bool:
    """Whether a device of the client is ready but not in its inventory yet."""
    listed = _listed(db, connection)
    absent = {n.id for n in _heard_nodes(db, connection.workspace_id, now, (NodeStatus.ACTIVE,)) if external_id(n) not in listed}
    # Usually none: what the devices sent is only looked at for a new one.
    return bool(absent) and bool(ready_nodes(db, connection.workspace_id, now, absent))


def departed_devices(db: Session, connection: models.InventoryConnection) -> bool:
    """Whether the client's inventory still shows a device it no longer follows
    (uninstalled, blocked, in the trash or deleted)."""
    listed = _listed(db, connection)
    if not listed:
        return False
    N = models.OsqueryNode
    followed = db.query(N).filter(N.workspace_id == connection.workspace_id, N.status == NodeStatus.ACTIVE.value)
    return bool(listed - {external_id(node) for node in followed})


def _listed(db: Session, connection: models.InventoryConnection) -> set[str]:
    D = models.InventoryDevice
    return {found for (found,) in db.query(D.external_id).filter(D.connection_id == connection.id, D.removed_at.is_(None))}


class Unlisted(StrEnum):
    """Why an enrolled device is not in the inventory yet."""

    APPROVAL = "approval"  # an administrator must approve it
    SILENT = "silent"  # it went off before sending everything
    COLLECTING = "collecting"  # its first inventory is on its way
    SYNCING = "syncing"  # all is there: it joins at the next sync
    MANUAL = "manual"  # all is there, and the client's syncs are launched by hand


@dataclass(frozen=True)
class UnlistedDevice:
    node: models.OsqueryNode
    reason: Unlisted
    missing: tuple[str, ...]  # kinds of data not received: system, encryption, software
    late: bool  # longer than a first inventory should take


def unlisted_devices(db: Session, workspace_id: int, now: datetime) -> list[UnlistedDevice]:
    """The client's enrolled devices its inventory does not show yet, and
    why: a device enrolls at once but joins once its software is known."""
    C = models.InventoryConnection
    connection = db.query(C).filter(C.workspace_id == workspace_id, C.provider == OSQUERY).first()
    if connection is None:
        return []
    listed = _listed(db, connection)
    absent = [n for n in _heard_nodes(db, workspace_id, now, (NodeStatus.PENDING, NodeStatus.ACTIVE)) if external_id(n) not in listed]
    received = _received(db, workspace_id, [n.id for n in absent]) if absent else {}
    by_hand = connection.sync_frequency == "manual" or not connection.enabled
    found = []
    for node in absent:
        has = received.get(node.id, set())
        missing = tuple(dict.fromkeys(q.kind for q in collection.missing_queries(node.platform, has, _NEEDED_KINDS)))
        if node.status == NodeStatus.PENDING.value:
            reason, missing = Unlisted.APPROVAL, ()
        elif _is_ready(node, has, now):
            reason = Unlisted.MANUAL if by_hand else Unlisted.SYNCING
        elif collection.connectivity(node.last_seen_at, now) != "online":
            reason = Unlisted.SILENT
        else:
            reason = Unlisted.COLLECTING
        late = reason is Unlisted.COLLECTING and now - _collecting_since(node) >= collection.FIRST_INVENTORY_WINDOW
        found.append(UnlistedDevice(node, reason, missing, late))
    return found


# ── One device ───────────────────────────────────────────────────────────────

def _rows(db: Session, node_id: int) -> Rows:
    found = db.query(models.OsqueryResult.query_name, models.OsqueryResult.rows_json).filter(
        models.OsqueryResult.node_id == node_id, models.OsqueryResult.query_name.in_(_READ_QUERIES)
    )
    return {name: json.loads(rows or "[]") for name, rows in found}


def _device(node: models.OsqueryNode, rows: Rows) -> tuple[Device, int]:
    platform = {"windows": Platform.WINDOWS, "darwin": Platform.MACOS}.get(node.platform or "", Platform.LINUX)
    system = (rows.get("v0_system_info") or [{}])[0]
    os_name, os_version = node.os_name or "", node.os_version
    if platform is Platform.WINDOWS:
        os_name, os_version = _windows(node, {r.get("name", ""): r.get("data", "") for r in rows.get("v0_windows_build") or []})
    apps, skipped = _apps(rows)
    return Device(
        external_id=external_id(node),
        name=node.hostname or node.host_identifier,
        platform=platform,
        os_name=os_name[:_MAX_OS_NAME],
        os_version=os_version,
        model=(system.get("hardware_model") or node.hardware_model or "")[:255] or None,
        manufacturer=(system.get("hardware_vendor") or "")[:255] or None,
        serial_number=node.hardware_serial or None,
        is_encrypted={collection.ENCRYPTED: True, collection.NOT_ENCRYPTED: False}.get(node.disk_encryption or ""),
        kernel_version=node.kernel_version if platform is Platform.LINUX else None,
        last_check_in_at=_utc(node.last_seen_at),
        apps=apps,
    ), skipped


def _windows(node: models.OsqueryNode, registry: dict[str, str]) -> tuple[str, str | None]:
    """("Windows 11 Pro", "10.0.26100.2605"): the version as fleet managers
    and NVD write it, down to the monthly update."""
    caption = (node.os_name or "Windows").removeprefix("Microsoft ").strip()
    build = node.os_build if _WINDOWS_BUILD.fullmatch(node.os_build or "") else None
    major, _, rest = (node.os_version or "").partition(".")
    kernel = f"{major}.{rest.split('.')[0]}" if major.isdigit() and rest[:1].isdigit() else "10.0"
    version = f"{kernel}.{build}" if build else node.os_version
    edition = registry.get("EditionID", "")
    if not edition or edition.startswith("Server") or "server" in caption.lower() or kernel != "10.0" or not build:
        return caption, version
    generation = "11" if int(build.split(".")[0]) >= 22000 else "10"
    return f"Windows {generation} {_WINDOWS_EDITIONS.get(edition, edition)}", version


def _apps(rows: Rows) -> tuple[tuple[InstalledApp, ...], int]:
    found, skipped = {}, 0
    macos = {**rows, "v0_apps": [_macos_app(r) for r in rows.get("v0_apps") or [] if _is_installed_app(r)]}
    for item in collection.software(macos):
        publisher = None if item["kind"] == "macOS app" else item["vendor"]  # a bundle id is no publisher
        try:
            app = InstalledApp(item["name"][:512], item["version"][:255], (publisher or "")[:512], item["source"][:512])
        except ValueError:
            skipped += 1
            continue
        found.setdefault((app.key, app.version), app)  # the same copy in two places
    return tuple(found.values()), skipped


def _is_installed_app(row: dict[str, str]) -> bool:
    """Neither a part of macOS (updated with it, and judged with it) nor a
    helper inside another application's bundle."""
    path = row.get("path", "")
    return not path.startswith("/System/") and ".app/" not in path


def _macos_app(row: dict[str, str]) -> dict[str, str]:
    return {**row, "name": row.get("name", "").removesuffix(".app")}


def _utc(moment: datetime | None) -> datetime | None:
    if moment is None:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
