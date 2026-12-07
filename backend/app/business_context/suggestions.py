"""
Suggestions of business context: gathers what v0cday knows of a client
(open ports from its scans, its scan targets and their aliases, its managed
devices, its directory accounts), asks app.business_context.inference what
it says, and keeps the "inferred" entries in step.

Refreshing is idempotent and keeps a person's decision: an accepted or
rejected suggestion stays so while what it suggests is the same; when the
facts change, the new suggestion is proposed again. A suggestion whose
facts are gone is removed. Refreshed after every finished job of the client
(scans, inventory and directory syncs) and on demand.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.business_context.domain import ContextSource, ContextStatus, Subject, SubjectKind
from app.business_context.inference import (
    AccountFacts,
    DeviceFacts,
    Suggestion,
    TargetFacts,
    account_roles,
    is_single_host,
    open_ports_in,
    suggest_for_account,
    suggest_for_device,
    suggest_for_target,
)
from app.business_context.repository import _SUBJECT_COLUMN, BusinessContextRepository, _entry
from app.db import models

logger = logging.getLogger(__name__)

PORT_PLUGINS = ("net.port.discovery.v2", "ext.nmap")
HOST_SCAN_TYPES = ("internal", "external")


@dataclass(frozen=True)
class RefreshResult:
    suggested: int = 0      # new suggestions waiting for a person
    applied: int = 0        # new or changed suggestions applied at once
    removed: int = 0        # suggestions whose facts are gone
    unchanged: int = 0
    findings_updated: int = 0

    def to_json(self) -> dict[str, int]:
        return asdict(self)


def refresh_suggestions(db: Session, workspace_id: int) -> RefreshResult:
    """Bring the client's inferred entries in step with its facts, then
    recompute its priorities if anything changed. Commits."""
    repository = BusinessContextRepository(db)
    wanted = {
        **_target_suggestions(db, workspace_id),
        **_device_suggestions(db, workspace_id),
        **_account_suggestions(db, workspace_id),
    }
    stored = _inferred_rows(db, workspace_id)
    counts = {"suggested": 0, "applied": 0, "removed": 0, "unchanged": 0}
    for subject, suggestion in wanted.items():
        row = stored.pop(subject, None)
        entry = _entry(row) if row is not None else None
        if entry is not None and entry.values == suggestion.values:
            row.reason = suggestion.reason_text  # same decision, reasons may read better
            counts["unchanged"] += 1
            continue
        repository.save(workspace_id, subject, ContextSource.INFERRED, suggestion.values,
                        status=suggestion.status, reason=suggestion.reason_text)
        counts["suggested" if suggestion.status is ContextStatus.SUGGESTED else "applied"] += 1
    for row in stored.values():
        db.delete(row)
        counts["removed"] += 1
    db.flush()
    changed = counts["suggested"] + counts["applied"] + counts["removed"]
    findings_updated = repository.recompute_priorities(workspace_id) if changed else 0
    db.commit()
    if changed:
        logger.info("Workspace #%d: suggestions %s", workspace_id, counts)
    return RefreshResult(**counts, findings_updated=findings_updated)


def refresh_in_new_session(session_factory: Callable[[], Session], workspace_id: int) -> RefreshResult:
    with session_factory() as db:
        return refresh_suggestions(db, workspace_id)


def list_suggestions(db: Session, workspace_id: int) -> list[dict]:
    """Every inferred entry of the client with its reasons, and whether a
    person's own criticality already overrides it."""
    repository = BusinessContextRepository(db)
    rows = list(_inferred_rows(db, workspace_id).items())
    names = repository.names(workspace_id, [subject for subject, _ in rows])
    manual = {
        entry.subject for entry in repository.described(workspace_id) if entry.values.criticality is not None
    }
    items = []
    for subject, row in rows:
        entry = _entry(row)
        if entry is None or subject not in names:
            continue
        items.append({
            "kind": subject.kind.value,
            "id": subject.id,
            "name": names[subject],
            "status": entry.status.value,
            "criticality": entry.values.criticality,
            "exposure": entry.values.exposure.value if entry.values.exposure else None,
            "environment": entry.values.environment.value if entry.values.environment else None,
            "reasons": [line for line in (row.reason or "").splitlines() if line.strip()],
            "overridden": subject in manual,
            "decided_by_user_id": row.updated_by_user_id,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        })
    items.sort(key=lambda i: (-(i["criticality"] or 0), i["kind"], i["name"].lower()))
    return items


def pending_count(db: Session, workspace_id: int) -> int:
    return sum(1 for item in list_suggestions(db, workspace_id) if item["status"] == "suggested" and not item["overridden"])


def decide(db: Session, workspace_id: int, subjects: Iterable[Subject], accept: bool, user_id: int | None) -> int:
    """Accept or reject the client's suggestions for ``subjects`` (others
    are ignored). Returns how many changed; the caller recomputes."""
    status = ContextStatus.VALIDATED if accept else ContextStatus.REJECTED
    rows = _inferred_rows(db, workspace_id)
    changed = 0
    for subject in set(subjects):
        row = rows.get(subject)
        if row is None:
            continue
        if row.status != status.value:
            changed += 1
        row.status = status.value
        row.updated_by_user_id = user_id
        row.updated_at = datetime.now(timezone.utc)
    return changed


# ── Facts ────────────────────────────────────────────────────────────────────

def _target_suggestions(db: Session, workspace_id: int) -> dict[Subject, Suggestion]:
    """Scan targets of the client's folders: one host each (a scanned range
    is not one server), the ports of their latest scan that found some."""
    registered = {
        (row.asset_id, row.target): row
        for row in db.scalars(select(models.AssetTarget).where(models.AssetTarget.workspace_id == workspace_id))
    }
    keys: set[tuple[int, str]] = set(registered)
    external: set[tuple[int, str]] = set()
    for asset_id, target, scan_type in db.execute(
        select(models.ScanJob.asset_id, models.ScanJob.target, models.ScanJob.scan_type).where(
            models.ScanJob.workspace_id == workspace_id,
            models.ScanJob.asset_id.is_not(None),
            models.ScanJob.scan_type.in_(HOST_SCAN_TYPES),
        )
    ):
        keys.add((asset_id, target))
        if scan_type == "external":
            external.add((asset_id, target))

    ports: dict[tuple[int, str], frozenset[int]] = {}
    latest_job: dict[tuple[int, str], int] = {}
    for job_id, asset_id, target, plugin_id, evidence in db.execute(
        select(models.ScanJob.id, models.ScanJob.asset_id, models.ScanJob.target, models.Finding.plugin_id,
               models.Finding.evidence)
        .join(models.Finding, models.Finding.job_id == models.ScanJob.id)
        .where(
            models.ScanJob.workspace_id == workspace_id,
            models.ScanJob.asset_id.is_not(None),
            models.Finding.plugin_id.in_(PORT_PLUGINS),
        )
        .order_by(models.ScanJob.created_at.desc(), models.ScanJob.id.desc())
    ):
        key = (asset_id, target)
        if latest_job.setdefault(key, job_id) != job_id:
            continue  # an older scan of the same target
        ports[key] = ports.get(key, frozenset()) | open_ports_in(plugin_id, evidence)

    suggestions: dict[Subject, Suggestion] = {}
    for key in sorted(keys, key=lambda k: (k[0], k[1])):
        asset_id, target = key
        if not is_single_host(target):
            continue
        row = registered.get(key)
        suggestion = suggest_for_target(TargetFacts(
            target=target,
            alias=row.name if row else None,
            open_ports=ports.get(key, frozenset()),
            scanned_external=key in external,
        ))
        if suggestion is None:
            continue
        if row is None:  # a scanned target gets its row (as when it is renamed)
            row = models.AssetTarget(workspace_id=workspace_id, asset_id=asset_id, target=target)
            db.add(row)
            db.flush()
            registered[key] = row
        suggestions[Subject(SubjectKind.TARGET, row.id)] = suggestion
    return suggestions


def _roles_by_user(db: Session, workspace_id: int) -> dict[str, tuple]:
    users = {}
    for upn, roles_json in db.execute(
        select(models.DirectoryAccount.user_principal_name, models.DirectoryAccount.roles_json).where(
            models.DirectoryAccount.workspace_id == workspace_id,
            models.DirectoryAccount.removed_at.is_(None),
            models.DirectoryAccount.roles_json.is_not(None),
        )
    ):
        roles = account_roles(_json_list(roles_json))
        if roles and upn:
            users[upn.lower()] = roles
    return users


def _device_suggestions(db: Session, workspace_id: int) -> dict[Subject, Suggestion]:
    admins = _roles_by_user(db, workspace_id)
    suggestions = {}
    for device in db.scalars(select(models.InventoryDevice).where(
        models.InventoryDevice.workspace_id == workspace_id, models.InventoryDevice.removed_at.is_(None),
    )):
        user = (device.user_principal_name or "").strip()
        suggestion = suggest_for_device(DeviceFacts(
            name=device.name, os_name=device.os_name or "", user=user or None,
            user_roles=admins.get(user.lower(), ()),
        ))
        if suggestion is not None:
            suggestions[Subject(SubjectKind.DEVICE, device.id)] = suggestion
    return suggestions


def _account_suggestions(db: Session, workspace_id: int) -> dict[Subject, Suggestion]:
    suggestions = {}
    for account_id, roles_json in db.execute(
        select(models.DirectoryAccount.id, models.DirectoryAccount.roles_json).where(
            models.DirectoryAccount.workspace_id == workspace_id,
            models.DirectoryAccount.removed_at.is_(None),
            models.DirectoryAccount.roles_json.is_not(None),
        )
    ):
        suggestion = suggest_for_account(AccountFacts(account_roles(_json_list(roles_json))))
        if suggestion is not None:
            suggestions[Subject(SubjectKind.ACCOUNT, account_id)] = suggestion
    return suggestions


def _inferred_rows(db: Session, workspace_id: int) -> dict[Subject, models.BusinessContext]:
    rows = {}
    for row in db.scalars(select(models.BusinessContext).where(
        models.BusinessContext.workspace_id == workspace_id,
        models.BusinessContext.source == ContextSource.INFERRED.value,
    ).order_by(models.BusinessContext.id)):
        subject = next(
            (Subject(kind, getattr(row, column)) for kind, column in _SUBJECT_COLUMN.items()
             if getattr(row, column) is not None),
            None,
        )
        if subject is not None:
            rows[subject] = row
    return rows


def _json_list(raw: str | None) -> list:
    try:
        value = json.loads(raw or "[]")
    except ValueError:
        return []
    return value if isinstance(value, list) else []
