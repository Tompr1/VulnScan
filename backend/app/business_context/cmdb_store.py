"""
The client's CMDB in v0cday: the items of its last import, the "cmdb"
business context they give to the scan targets and devices they match, and
the reconciliation of both sides (items never scanned, what is scanned but
missing from the CMDB).

An import replaces the previous one: the latest export is the truth. The
matches are made again after every finished job, so an item scanned later
gets its context then. A person's own entry still wins over the CMDB.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.business_context.cmdb import (
    Candidate,
    CmdbRecord,
    ParsedTable,
    Table,
    device_keys,
    match,
    parse_addresses,
    target_keys,
)
from app.business_context.domain import ContextSource, ContextStatus, Environment, Exposure, Subject, SubjectKind
from app.business_context.inference import is_single_host
from app.business_context.repository import BusinessContextRepository, _entry
from app.core.workspace_settings import get_workspace_setting, set_workspace_setting
from app.db import models

logger = logging.getLogger(__name__)

CMDB_SETTING_KEY = "cmdb_import"
HOST_SCAN_TYPES = ("internal", "external")
MAX_LISTED_SKIPPED = 50


@dataclass(frozen=True)
class SyncResult:
    items: int = 0
    matched_items: int = 0
    written: int = 0
    removed: int = 0
    unchanged: int = 0
    findings_updated: int = 0

    def to_json(self) -> dict[str, int]:
        return asdict(self)


# ── Import ───────────────────────────────────────────────────────────────────

def save_import(
    db: Session, workspace_id: int, file_name: str, table: Table, mapping: dict, scale: str, parsed: ParsedTable,
    user_id: int | None, source: str = "file",
) -> None:
    """Replace the client's items with this import (the caller syncs), and
    note that the client has a CMDB."""
    db.execute(delete(models.CmdbItem).where(models.CmdbItem.workspace_id == workspace_id))
    now = datetime.now(timezone.utc)
    for record in parsed.records:
        raw = dict(zip(table.headers, table.rows[record.row - 1]))
        db.add(models.CmdbItem(
            workspace_id=workspace_id, row_number=record.row, name=record.name, addresses=" ".join(record.addresses),
            serial=record.serial, criticality=record.criticality,
            environment=record.environment.value if record.environment else None,
            exposure=record.exposure.value if record.exposure else None,
            business_service=record.business_service, owner=record.owner, problems="\n".join(record.problems),
            raw_json=json.dumps(raw, ensure_ascii=False), imported_at=now,
        ))
    db.flush()
    repository = BusinessContextRepository(db)
    profile = repository.profile(workspace_id)
    if profile.has_cmdb is not True:
        repository.save_profile(workspace_id, profile.with_changes(has_cmdb=True, updated_at=now))
    set_workspace_setting(db, workspace_id, CMDB_SETTING_KEY, {
        "source": source,
        "file_name": (file_name or "")[:255],
        "imported_at": now.isoformat(),
        "imported_by_user_id": user_id,
        "rows": len(table.rows),
        "items": len(parsed.records),
        "skipped": list(parsed.skipped[:MAX_LISTED_SKIPPED]),
        "skipped_count": len(parsed.skipped),
        "with_problems": sum(1 for r in parsed.records if r.problems),
        "columns": {name: (table.headers[i] if i is not None else None) for name, i in mapping.items()},
        "scale": scale,
    })


def forget_import(db: Session, workspace_id: int) -> SyncResult:
    db.execute(delete(models.CmdbItem).where(models.CmdbItem.workspace_id == workspace_id))
    set_workspace_setting(db, workspace_id, CMDB_SETTING_KEY, {})
    return sync_cmdb(db, workspace_id)


def import_summary(db: Session, workspace_id: int) -> dict | None:
    summary = get_workspace_setting(db, workspace_id, CMDB_SETTING_KEY, {})
    return summary if isinstance(summary, dict) and summary.get("imported_at") else None


# ── Matching and the "cmdb" entries ──────────────────────────────────────────

def sync_cmdb(db: Session, workspace_id: int) -> SyncResult:
    """Give each matched subject the context of its item, take it back from
    the others, recompute the priorities if anything moved. Commits."""
    items = _items(db, workspace_id)
    records = [_record(item) for item in items]
    candidates, pending_targets, _ = _candidates(db, workspace_id)
    matches = match(records, candidates)

    wanted: dict[Subject, tuple[models.CmdbItem, CmdbRecord]] = {}
    for subject, i in matches.by_subject.items():
        if subject.kind is SubjectKind.TARGET and subject.id < 0:
            if records[i].values.is_empty:
                continue  # nothing to say about it: no row needed
            asset_id, target = pending_targets[subject.id]
            row = models.AssetTarget(workspace_id=workspace_id, asset_id=asset_id, target=target)
            db.add(row)  # a scanned target gets its row (as when it is renamed)
            db.flush()
            subject = Subject(SubjectKind.TARGET, row.id)
        wanted[subject] = (items[i], records[i])

    repository = BusinessContextRepository(db)
    stored = _cmdb_rows(db, workspace_id)
    written = removed = unchanged = 0
    for subject, (item, record) in wanted.items():
        values = record.values
        row = stored.pop(subject, None)
        entry = _entry(row) if row is not None else None
        if entry is not None and entry.values == values:
            unchanged += 1
            continue
        if values.is_empty and row is None:
            continue
        repository.save(workspace_id, subject, ContextSource.CMDB, values, status=ContextStatus.VALIDATED,
                        reason=f"From the CMDB: {record.label} (row {record.row}).")
        if values.is_empty:
            removed += 1
        else:
            written += 1
    for row in stored.values():
        db.delete(row)
        removed += 1
    db.flush()
    findings_updated = repository.recompute_priorities(workspace_id) if written or removed else 0
    db.commit()
    return SyncResult(
        items=len(items), matched_items=len(matches.by_record), written=written, removed=removed,
        unchanged=unchanged, findings_updated=findings_updated,
    )


def add_targets(db: Session, workspace_id: int, item_ids: Iterable[int], asset_id: int) -> int:
    """Register items of the CMDB as scan targets of a folder (by their
    first IP address, else their name). Returns how many were added."""
    existing = {
        target for (target,) in db.execute(select(models.AssetTarget.target).where(
            models.AssetTarget.workspace_id == workspace_id, models.AssetTarget.asset_id == asset_id,
        ))
    }
    added = 0
    for item in db.scalars(select(models.CmdbItem).where(
        models.CmdbItem.workspace_id == workspace_id, models.CmdbItem.id.in_(list(set(item_ids))),
    ).order_by(models.CmdbItem.row_number)):
        addresses = item.addresses.split()
        target = addresses[0] if addresses else (item.name or "").strip()
        if not target or target in existing:
            continue
        db.add(models.AssetTarget(workspace_id=workspace_id, asset_id=asset_id, target=target[:255]))
        existing.add(target)
        added += 1
    db.flush()
    return added


# ── Reconciliation ───────────────────────────────────────────────────────────

def reconciliation(db: Session, workspace_id: int) -> dict:
    """Both sides of the CMDB: each item and what it matches, and what is
    scanned or managed but missing from the CMDB."""
    items = _items(db, workspace_id)
    records = [_record(item) for item in items]
    candidates, pending_targets, asset_of = _candidates(db, workspace_id)
    matches = match(records, candidates)
    repository = BusinessContextRepository(db)
    known = [c.subject for c in candidates if c.subject.id > 0]
    names = repository.names(workspace_id, known)
    folders = _folder_names(db, workspace_id)

    def described(subject: Subject) -> dict:
        if subject.id < 0:
            asset_id, target = pending_targets[subject.id]
            return {"kind": "target", "id": None, "name": target, "asset_id": asset_id,
                    "folder": folders.get(asset_id)}
        asset_id = asset_of.get(subject)
        return {"kind": subject.kind.value, "id": subject.id, "name": names.get(subject, f"#{subject.id}"),
                "asset_id": asset_id, "folder": folders.get(asset_id)}

    listed = []
    for i, item in enumerate(items):
        listed.append({
            "id": item.id,
            "row": item.row_number,
            "name": item.name,
            "addresses": item.addresses.split(),
            "serial": item.serial,
            "criticality": item.criticality,
            "environment": item.environment,
            "exposure": item.exposure,
            "business_service": item.business_service,
            "owner": item.owner,
            "problems": [p for p in item.problems.splitlines() if p],
            "matches": [described(s) for s in matches.by_record.get(i, ())],
        })
    # Without an import, nothing is "missing from the CMDB" yet.
    not_in_cmdb = [described(c.subject) for c in candidates if c.subject not in matches.by_subject] if items else []
    return {
        "import": import_summary(db, workspace_id),
        "items": listed,
        "counts": {
            "items": len(items),
            "matched": sum(1 for entry in listed if entry["matches"]),
            "never_scanned": sum(1 for entry in listed if not entry["matches"]),
            "not_in_cmdb": len(not_in_cmdb),
        },
        "not_in_cmdb": not_in_cmdb,
    }


# ── Helpers ──────────────────────────────────────────────────────────────────

def _items(db: Session, workspace_id: int) -> list[models.CmdbItem]:
    return list(db.scalars(select(models.CmdbItem).where(models.CmdbItem.workspace_id == workspace_id)
                          .order_by(models.CmdbItem.row_number, models.CmdbItem.id)))


def _record(item: models.CmdbItem) -> CmdbRecord:
    return CmdbRecord(
        row=item.row_number, name=item.name, addresses=parse_addresses(item.addresses), serial=item.serial,
        criticality=item.criticality if item.criticality in (1, 2, 3, 4, 5) else None,
        environment=_enum(Environment, item.environment), exposure=_enum(Exposure, item.exposure),
        business_service=item.business_service, owner=item.owner,
    )


def _enum(kind, value):
    try:
        return kind(value) if value else None
    except ValueError:
        return None


def _candidates(db: Session, workspace_id: int):
    """Scan targets of the client's folders (one host each) and its managed
    devices; a scanned target with no row yet gets a negative id. Also the
    folder of each registered target."""
    registered = {
        (row.asset_id, row.target): row.id
        for row in db.scalars(select(models.AssetTarget).where(models.AssetTarget.workspace_id == workspace_id))
    }
    scanned = {
        (asset_id, target)
        for asset_id, target in db.execute(
            select(models.ScanJob.asset_id, models.ScanJob.target).where(
                models.ScanJob.workspace_id == workspace_id,
                models.ScanJob.asset_id.is_not(None),
                models.ScanJob.scan_type.in_(HOST_SCAN_TYPES),
            ).distinct()
        )
    }
    candidates: list[Candidate] = []
    pending: dict[int, tuple[int, str]] = {}
    asset_of: dict[Subject, int] = {}
    for key in sorted(set(registered) | scanned, key=lambda k: (k[0], k[1])):
        if not is_single_host(key[1]):
            continue
        keys = frozenset(target_keys(key[1]))
        if not keys:
            continue
        if key in registered:
            subject = Subject(SubjectKind.TARGET, registered[key])
            asset_of[subject] = key[0]
        else:
            pending[-(len(pending) + 1)] = key
            subject = Subject(SubjectKind.TARGET, -len(pending))
        candidates.append(Candidate(subject, keys))
    for device_id, name, serial in db.execute(
        select(models.InventoryDevice.id, models.InventoryDevice.name, models.InventoryDevice.serial_number).where(
            models.InventoryDevice.workspace_id == workspace_id, models.InventoryDevice.removed_at.is_(None),
        ).order_by(models.InventoryDevice.id)
    ):
        keys = frozenset(device_keys(name, serial))
        if keys:
            candidates.append(Candidate(Subject(SubjectKind.DEVICE, device_id), keys))
    return candidates, pending, asset_of


def _cmdb_rows(db: Session, workspace_id: int) -> dict[Subject, models.BusinessContext]:
    return BusinessContextRepository(db).rows_of(workspace_id, ContextSource.CMDB)


def _folder_names(db: Session, workspace_id: int) -> dict[int, str]:
    rows = db.execute(select(models.Asset.id, models.Asset.name).where(models.Asset.workspace_id == workspace_id))
    return {asset_id: name for asset_id, name in rows}
