"""
One machine, one device: the same computer reported by osquery and by Intune
is recognized by its serial number.

Each source keeps its own row (its history, its last state); one of them is
shown and audited, the others point to it (``merged_into_id``) and are left
out of the lists, the audits and the exports. On computers osquery wins, it
sees more (exact build, every program); on phones Intune does, osquery does
not exist there. When the shown row leaves the inventory, the other one takes
its place at the next sync.

What people attached to the machine follows the shown row: its business
context, and the identity its findings are fingerprinted with, so that an
accepted risk stays accepted and a known issue is not alerted again.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.db import models
from app.inventory.domain import Platform
from app.inventory.source import INTUNE, OSQUERY

_COMPUTERS = (OSQUERY, INTUNE)
_PHONES = (INTUNE, OSQUERY)
_PRIORITY = {
    Platform.WINDOWS.value: _COMPUTERS, Platform.MACOS.value: _COMPUTERS, Platform.LINUX.value: _COMPUTERS,
}
# What manufacturers and hypervisors write when they write no serial number.
_NOT_A_SERIAL = frozenset({
    "none", "null", "n/a", "na", "unknown", "invalid", "default string", "system serial number", "serial number",
    "chassis serial number", "to be filled by o.e.m.", "to be filled by oem", "not specified", "not applicable",
    "not available", "123456789", "1234567890", "0123456789",
})
_EPOCH = datetime.min.replace(tzinfo=timezone.utc)

# Only a fleet manager knows these: the shown row takes them from its twin.
_MANAGED_FIELDS = ("user_principal_name", "ownership", "compliance_state", "security_patch_level")
_COMPLETED_FIELDS = ("manufacturer", "model", "is_encrypted")


def serial_key(serial: str | None) -> str | None:
    """The serial number to compare, None when it identifies nothing."""
    text = " ".join((serial or "").split()).lower()
    if len(text) < 4 or text in _NOT_A_SERIAL or len(set(text) - set(" -.")) < 2:  # "0000000", "xxxx"
        return None
    return text


@dataclass(frozen=True)
class SourceRecord:
    id: int
    provider: str
    platform: str
    serial_number: str | None
    last_check_in_at: datetime | None = None


def merged_into(records: Iterable[SourceRecord]) -> dict[int, int]:
    """{record hidden: record shown in its place}. Two records of the same
    source are two devices, whatever their serial number."""
    machines: dict[tuple[str, str], list[SourceRecord]] = defaultdict(list)
    for record in records:
        key = serial_key(record.serial_number)
        if key is not None:
            # A dual boot is two systems to update: compared per platform.
            machines[(key, record.platform)].append(record)
    hidden = {}
    for (_, platform), group in machines.items():
        best = min(_rank(platform, r.provider) for r in group)
        shown = max((r for r in group if _rank(platform, r.provider) == best), key=_freshness)
        hidden.update({r.id: shown.id for r in group if _rank(platform, r.provider) != best})
    return hidden


def _rank(platform: str, provider: str) -> int:
    order = _PRIORITY.get(platform, _PHONES)
    return order.index(provider) if provider in order else len(order)


def _freshness(record) -> tuple:
    moment = record.last_check_in_at
    if moment is not None and moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment or _EPOCH, record.id


class SqlDeviceMerger:
    """Applies the merge to a client's stored devices; run after every sync."""

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def merge(self, workspace_id: int) -> int:
        """Returns how many records are hidden behind another one."""
        with self._session_factory() as db:
            count = merge_devices(db, workspace_id)
            db.commit()
            return count


def merge_devices(db: Session, workspace_id: int) -> int:
    D, C = models.InventoryDevice, models.InventoryConnection
    found = (
        db.query(D, C.provider).join(C, C.id == D.connection_id)
        .filter(D.workspace_id == workspace_id, (D.removed_at.is_(None)) | (D.merged_into_id.isnot(None)))
        .all()
    )
    rows = {row.id: row for row, _ in found}
    provider_of = {row.id: provider for row, provider in found}
    active = [row for row in rows.values() if row.removed_at is None]
    hidden = merged_into(
        SourceRecord(r.id, provider_of[r.id], r.platform, r.serial_number, r.last_check_in_at) for r in active
    )
    twins: dict[int, list[models.InventoryDevice]] = defaultdict(list)
    for row in rows.values():
        before, after = row.merged_into_id, hidden.get(row.id)
        if row.removed_at is None and before is not None and before != after:
            # The record shown until now left the inventory: this one is back,
            # or another one replaces both.
            _hand_over(db, before, after if after is not None else row.id, only_if_removed=True)
        row.merged_into_id = after
        if after is not None:
            twins[after].append(row)
    for shown_id, others in twins.items():
        shown, ordered = rows[shown_id], sorted(others, key=_freshness, reverse=True)
        _share_identity(shown, ordered[0])
        _complete(shown, ordered[0], managed=provider_of[shown_id] == OSQUERY)
        for other in ordered:
            _hand_over(db, other.id, shown_id)
    db.flush()
    return len(hidden)


def _share_identity(shown: models.InventoryDevice, twin: models.InventoryDevice) -> None:
    """Both rows take the identity of the one known first."""
    first, second = sorted((shown, twin), key=lambda r: (_aware(r.first_seen_at), r.id))
    identity = first.identity or second.identity or first.external_id
    shown.identity = shown.identity or identity
    twin.identity = twin.identity or identity


def _complete(shown: models.InventoryDevice, twin: models.InventoryDevice, managed: bool) -> None:
    for name in _MANAGED_FIELDS:
        if managed or getattr(shown, name) is None:
            setattr(shown, name, getattr(twin, name))
    for name in _COMPLETED_FIELDS:
        if getattr(shown, name) is None:
            setattr(shown, name, getattr(twin, name))


def _hand_over(db: Session, from_id: int, to_id: int, only_if_removed: bool = False) -> None:
    """The business context set on one row moves to the other, unless that
    one already has its own from the same source (a person, the CMDB)."""
    if only_if_removed:
        previous = db.get(models.InventoryDevice, from_id)
        if previous is None or previous.removed_at is None:
            return
    B = models.BusinessContext
    already = {source for (source,) in db.query(B.source).filter(B.device_id == to_id)}
    for context in db.query(B).filter(B.device_id == from_id).all():
        if context.source not in already:
            context.device_id = to_id
    db.flush()


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
