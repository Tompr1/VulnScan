"""
What the client has to handle first: its open findings as they stand
today, in the order of their business priority (P1 first), then of their
deadline, with what they touch (business service, owner, criticality).

Findings are stored once per scan, so "as they stand today" means:
- only the findings of the latest finished scan of each target (same
  folder, target and scan type): a finding a later scan no longer reports
  is not current;
- one finding per fingerprint, the latest;
- not the suppressed ones;
- the deadline counted from the first time the fingerprint was seen, not
  from the latest scan (a rescan does not give more time).
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.business_context.domain import EffectiveContext, Subject, SubjectKind
from app.business_context.index import normalize_target
from app.business_context.priority import Priority
from app.business_context.repository import BusinessContextRepository, subject_of
from app.db import models

NO_PRIORITY = "none"
PRIORITY_KEYS = (*(p.value for p in Priority), NO_PRIORITY)
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class OpenFinding:
    finding: models.Finding
    asset_id: int | None
    context: EffectiveContext
    first_seen: datetime
    subject: str

    @property
    def priority(self) -> str:
        return self.finding.priority if self.finding.priority in PRIORITY_KEYS else NO_PRIORITY

    @property
    def due_at(self) -> datetime | None:
        days = self.finding.sla_days
        return self.first_seen + timedelta(days=days) if days is not None else None

    def days_left(self, now: datetime) -> int | None:
        due = self.due_at
        return None if due is None else (due.date() - now.date()).days

    def overdue(self, now: datetime) -> bool:
        left = self.days_left(now)
        return left is not None and left < 0

    @property
    def business_service(self) -> str | None:
        return self.context.values.business_service

    @property
    def owner(self) -> str | None:
        return self.context.values.owner

    def sort_key(self, now: datetime) -> tuple:
        left = self.days_left(now)
        return (
            PRIORITY_KEYS.index(self.priority),
            left if left is not None else 10**6,
            not self.finding.is_kev,
            -(self.finding.risk_score or 0),
            _SEVERITY_ORDER.get(self.finding.severity, 5),
            -self.finding.id,
        )


def open_findings(db: Session, workspace_id: int, now: datetime | None = None) -> list[OpenFinding]:
    """The client's current open findings, the first to handle first."""
    now = now or datetime.now(timezone.utc)
    rows = db.execute(
        select(models.Finding, models.ScanJob.asset_id, models.ScanJob.target, models.ScanJob.scan_type)
        .join(models.ScanJob, models.ScanJob.id == models.Finding.job_id)
        .outerjoin(models.InventoryDevice, models.InventoryDevice.id == models.Finding.device_id)
        .where(
            models.Finding.workspace_id == workspace_id,
            # A machine now shown through another source: that one's audit counts.
            models.InventoryDevice.merged_into_id.is_(None),
            models.Finding.closed_at.is_(None),
            or_(models.Finding.status.is_(None), models.Finding.status != "closed"),
        )
    ).all()
    latest = _latest_jobs(db, workspace_id)
    suppressed = set(db.scalars(select(models.SuppressedFinding.fingerprint)
                                .where(models.SuppressedFinding.workspace_id == workspace_id)))
    current: dict[str, tuple[models.Finding, int | None]] = {}
    for finding, asset_id, job_target, scan_type in rows:
        if finding.fingerprint in suppressed:
            continue
        if finding.job_id < latest.get(_job_key(asset_id, job_target, scan_type), 0):
            continue  # a later scan of the same target no longer reports it
        key = finding.fingerprint or f"#{finding.id}"
        kept = current.get(key)
        if kept is None or (finding.job_id, finding.id) > (kept[0].job_id, kept[0].id):
            current[key] = (finding, asset_id)
    first_seen = _first_seen(db, workspace_id, [k for k in current if not k.startswith("#")])
    repository = BusinessContextRepository(db)
    index = repository.load_index(workspace_id)
    names = repository.names(workspace_id, _people_and_devices(f for f, _ in current.values()))
    aliases = {
        (asset_id, normalize_target(target)): name
        for asset_id, target, name in db.execute(
            select(models.AssetTarget.asset_id, models.AssetTarget.target, models.AssetTarget.name)
            .where(models.AssetTarget.workspace_id == workspace_id, models.AssetTarget.name.is_not(None))
        )
        if name
    }
    items = [
        OpenFinding(
            finding=finding, asset_id=asset_id, context=index.context_for(subject_of(finding, asset_id)),
            first_seen=_aware(first_seen.get(finding.fingerprint) or finding.opened_at or finding.created_at or now),
            subject=_subject_name(finding, names, aliases.get((asset_id, normalize_target(finding.target or "")))),
        )
        for finding, asset_id in current.values()
    ]
    return sorted(items, key=lambda item: item.sort_key(now))


def summary(items: Sequence[OpenFinding], now: datetime) -> dict:
    """Open and overdue findings by priority, and by business service."""
    counts = {key: {"open": 0, "overdue": 0} for key in PRIORITY_KEYS}
    services: dict[str | None, dict] = {}
    for item in items:
        counts[item.priority]["open"] += 1
        late = item.overdue(now)
        counts[item.priority]["overdue"] += late
        service = services.setdefault(item.business_service, {
            "name": item.business_service, "owners": set(), "open": 0, "overdue": 0,
            "by_priority": dict.fromkeys(PRIORITY_KEYS, 0), "criticality": 0,
        })
        service["open"] += 1
        service["overdue"] += late
        service["by_priority"][item.priority] += 1
        service["criticality"] = max(service["criticality"], item.context.criticality)
        if item.owner:
            service["owners"].add(item.owner)
    listed = []
    for service in services.values():
        worst = next((key for key in PRIORITY_KEYS if service["by_priority"][key]), NO_PRIORITY)
        listed.append({**service, "owners": sorted(service["owners"]), "worst": worst})
    listed.sort(key=lambda s: (s["name"] is None, PRIORITY_KEYS.index(s["worst"]), -s["overdue"], -s["open"],
                               s["name"] or ""))
    return {"counts": counts, "services": listed}


def to_json(item: OpenFinding, now: datetime, details: bool = True) -> dict:
    finding, values = item.finding, item.context.values
    due = item.due_at
    data = {
        "id": finding.id,
        "job_id": finding.job_id,
        "title": finding.title,
        "severity": finding.severity,
        "priority": finding.priority,
        "sla_days": finding.sla_days,
        "first_seen": item.first_seen.isoformat(),
        "due_at": due.isoformat() if due else None,
        "days_left": item.days_left(now),
        "overdue": item.overdue(now),
        "is_kev": bool(finding.is_kev),
        "risk_score": finding.risk_score,
        "cvss_base": finding.cvss_base,
        "confidence": finding.confidence,
        "plugin_id": finding.plugin_id,
        "target": finding.target,
        "subject": item.subject,
        "device_id": finding.device_id,
        "directory_account_id": finding.directory_account_id,
        "business_service": values.business_service,
        "owner": values.owner,
        "criticality": item.context.criticality,
        "criticality_known": values.criticality is not None,
        "exposure": values.exposure.value if values.exposure else None,
        "environment": values.environment.value if values.environment else None,
    }
    if details:
        data.update(description=finding.description, remediation=finding.remediation, evidence=finding.evidence)
    return data


def of_service(items: Iterable[OpenFinding], service: str | None) -> list[OpenFinding]:
    """The items of a business service (None: those without one)."""
    wanted = (service or "").strip().lower() or None
    return [i for i in items if ((i.business_service or "").strip().lower() or None) == wanted]


# ── Helpers ──────────────────────────────────────────────────────────────────

def _job_key(asset_id: int | None, target: str | None, scan_type: str | None) -> tuple:
    return (asset_id, normalize_target(target or ""), scan_type or "")


def _latest_jobs(db: Session, workspace_id: int) -> dict[tuple, int]:
    latest: dict[tuple, int] = {}
    for job_id, asset_id, target, scan_type in db.execute(
        select(models.ScanJob.id, models.ScanJob.asset_id, models.ScanJob.target, models.ScanJob.scan_type)
        .where(models.ScanJob.workspace_id == workspace_id, models.ScanJob.status == "done")
    ):
        key = _job_key(asset_id, target, scan_type)
        latest[key] = max(latest.get(key, 0), job_id)
    return latest


def _first_seen(db: Session, workspace_id: int, fingerprints: list[str]) -> dict[str, datetime]:
    seen: dict[str, datetime] = {}
    for start in range(0, len(fingerprints), 500):
        chunk = fingerprints[start:start + 500]
        for fingerprint, first in db.execute(
            select(models.Finding.fingerprint, func.min(models.Finding.opened_at))
            .where(models.Finding.workspace_id == workspace_id, models.Finding.fingerprint.in_(chunk))
            .group_by(models.Finding.fingerprint)
        ):
            if first is not None:
                seen[fingerprint] = first
    return seen


def _people_and_devices(findings: Iterable[models.Finding]) -> list[Subject]:
    subjects = []
    for finding in findings:
        if finding.device_id is not None:
            subjects.append(Subject(SubjectKind.DEVICE, finding.device_id))
        if finding.directory_account_id is not None:
            subjects.append(Subject(SubjectKind.ACCOUNT, finding.directory_account_id))
    return subjects


def _subject_name(finding: models.Finding, names: dict[Subject, str], alias: str | None) -> str:
    if finding.directory_account_id is not None:
        name = names.get(Subject(SubjectKind.ACCOUNT, finding.directory_account_id))
        if name:
            return name
    if finding.device_id is not None:
        name = names.get(Subject(SubjectKind.DEVICE, finding.device_id))
        if name:
            return name
    return f"{alias} ({finding.target})" if alias else finding.target or ""


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)

