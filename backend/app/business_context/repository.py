"""
Business contexts in the database, and the priority of findings recomputed
when a context changes.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from datetime import datetime, timezone

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from app.business_context.domain import (
    ContextEntry,
    ContextSource,
    ContextStatus,
    ContextValues,
    Environment,
    Exposure,
    Subject,
    SubjectKind,
)
from app.business_context.index import AssetNode, ContextIndex, FindingSubject, TargetNode, ZoneNode
from app.business_context.priority import client_sla_days, decide, parse_sla_overrides
from app.business_context.profile import PROFILE_SETTING_KEY, ClientProfile
from app.core.workspace_settings import get_workspace_setting, set_workspace_setting
from app.db import models
from app.risk.severity import Severity

logger = logging.getLogger(__name__)

# The client's SLA policy (Settings → SLA), written by app.api.routes_settings.
SLA_SETTING_KEY = "sla"

# The column of business_contexts naming each kind of subject, and its table.
_SUBJECT_COLUMN = {
    SubjectKind.ASSET: "asset_id",
    SubjectKind.TARGET: "asset_target_id",
    SubjectKind.DEVICE: "device_id",
    SubjectKind.ACCOUNT: "directory_account_id",
    SubjectKind.ZONE: "network_zone_id",
}
_SUBJECT_MODEL = {
    SubjectKind.ASSET: models.Asset,
    SubjectKind.TARGET: models.AssetTarget,
    SubjectKind.DEVICE: models.InventoryDevice,
    SubjectKind.ACCOUNT: models.DirectoryAccount,
    SubjectKind.ZONE: models.NetworkZone,
}


class BusinessContextRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def subject_exists(self, workspace_id: int, subject: Subject) -> bool:
        model = _SUBJECT_MODEL[subject.kind]
        return self._db.scalar(
            select(model.id).where(model.id == subject.id, model.workspace_id == workspace_id)
        ) is not None

    def load_index(self, workspace_id: int) -> ContextIndex:
        rows = self._db.scalars(
            select(models.BusinessContext).where(models.BusinessContext.workspace_id == workspace_id)
        ).all()
        assets = self._db.execute(
            select(models.Asset.id, models.Asset.parent_id, models.Asset.sla_overrides_json)
            .where(models.Asset.workspace_id == workspace_id)
        ).all()
        targets = self._db.execute(
            select(models.AssetTarget.id, models.AssetTarget.asset_id, models.AssetTarget.target)
            .where(models.AssetTarget.workspace_id == workspace_id)
        ).all()
        return ContextIndex(
            entries=[entry for entry in map(_entry, rows) if entry is not None],
            assets=[AssetNode(id, parent_id, parse_sla_overrides(_json(sla))) for id, parent_id, sla in assets],
            targets=[TargetNode(id, asset_id, target) for id, asset_id, target in targets],
            client_sla_days=client_sla_days(get_workspace_setting(self._db, workspace_id, SLA_SETTING_KEY, {})),
            zones=[ZoneNode(id, cidr) for id, cidr in self._db.execute(
                select(models.NetworkZone.id, models.NetworkZone.cidr)
                .where(models.NetworkZone.workspace_id == workspace_id)
            )],
        )

    def names(self, workspace_id: int, subjects: Iterable[Subject]) -> dict[Subject, str]:
        """What people call each subject: a folder's name, a target's alias
        (or address), a device's name, an account's display name, a zone's
        name and range."""
        wanted: dict[SubjectKind, set[int]] = {}
        for subject in subjects:
            wanted.setdefault(subject.kind, set()).add(subject.id)
        names: dict[Subject, str] = {}
        for kind, ids in wanted.items():
            model = _SUBJECT_MODEL[kind]
            rows = self._db.scalars(select(model).where(model.workspace_id == workspace_id, model.id.in_(ids)))
            for row in rows:
                names[Subject(kind, row.id)] = _name(kind, row)
        return names

    def described(self, workspace_id: int, source: ContextSource = ContextSource.MANUAL) -> list[ContextEntry]:
        """Every entry ``source`` wrote for the client."""
        rows = self._db.scalars(
            select(models.BusinessContext)
            .where(models.BusinessContext.workspace_id == workspace_id, models.BusinessContext.source == source.value)
            .order_by(models.BusinessContext.id)
        ).all()
        return [entry for entry in map(_entry, rows) if entry is not None]

    def zones(self, workspace_id: int) -> list[models.NetworkZone]:
        """The client's zones in address order (IPv4 first, wider first)."""
        rows = self._db.scalars(select(models.NetworkZone).where(models.NetworkZone.workspace_id == workspace_id))
        return sorted(rows, key=_zone_order)

    def zone(self, workspace_id: int, zone_id: int) -> models.NetworkZone | None:
        return self._db.scalars(select(models.NetworkZone).where(
            models.NetworkZone.id == zone_id, models.NetworkZone.workspace_id == workspace_id
        )).first()

    def zone_with_cidr(self, workspace_id: int, cidr: str) -> models.NetworkZone | None:
        return self._db.scalars(select(models.NetworkZone).where(
            models.NetworkZone.workspace_id == workspace_id, models.NetworkZone.cidr == cidr
        )).first()

    def delete_zone(self, zone: models.NetworkZone) -> None:
        """The zone and what was said about it (the foreign key cascades
        too; SQLite does not enforce it)."""
        self._db.execute(delete(models.BusinessContext).where(models.BusinessContext.network_zone_id == zone.id))
        self._db.delete(zone)

    def profile(self, workspace_id: int) -> ClientProfile:
        return ClientProfile.from_json(get_workspace_setting(self._db, workspace_id, PROFILE_SETTING_KEY, {}))

    def save_profile(self, workspace_id: int, profile: ClientProfile) -> None:
        """Stores (and commits) the client's profile."""
        set_workspace_setting(self._db, workspace_id, PROFILE_SETTING_KEY, profile.to_json())

    def save(
        self,
        workspace_id: int,
        subject: Subject,
        source: ContextSource,
        values: ContextValues,
        user_id: int | None = None,
        status: ContextStatus = ContextStatus.VALIDATED,
        reason: str | None = None,
    ) -> None:
        """What ``source`` says about ``subject``, replacing what it said
        before. Saying nothing removes it."""
        row = self._row(workspace_id, subject, source)
        if values.is_empty:
            if row is not None:
                self._db.delete(row)
            return
        if row is None:
            row = models.BusinessContext(workspace_id=workspace_id, source=source.value)
            setattr(row, _SUBJECT_COLUMN[subject.kind], subject.id)
            self._db.add(row)
        row.status = status.value
        row.criticality = values.criticality
        row.exposure = values.exposure.value if values.exposure else None
        row.environment = values.environment.value if values.environment else None
        row.business_service = values.business_service
        row.owner = values.owner
        row.reason = reason
        row.updated_by_user_id = user_id
        row.updated_at = datetime.now(timezone.utc)

    def rows_of(self, workspace_id: int, source: ContextSource) -> dict[Subject, models.BusinessContext]:
        """The rows ``source`` wrote for the client, by subject."""
        rows = {}
        for row in self._db.scalars(select(models.BusinessContext).where(
            models.BusinessContext.workspace_id == workspace_id,
            models.BusinessContext.source == source.value,
        ).order_by(models.BusinessContext.id)):
            subject = next(
                (Subject(kind, getattr(row, column)) for kind, column in _SUBJECT_COLUMN.items()
                 if getattr(row, column) is not None),
                None,
            )
            if subject is not None:
                rows[subject] = row
        return rows

    def updated_at(self, workspace_id: int, subject: Subject) -> dict[str, datetime]:
        rows = self._db.scalars(self._query(workspace_id, subject)).all()
        return {row.source: row.updated_at for row in rows}

    def recompute_priorities(self, workspace_id: int) -> int:
        """Priority and deadline of the client's open findings, after its
        business context changed. Returns how many findings changed."""
        index = self.load_index(workspace_id)
        rows = self._db.execute(
            select(models.Finding, models.ScanJob.asset_id)
            .join(models.ScanJob, models.ScanJob.id == models.Finding.job_id)
            .where(
                models.Finding.workspace_id == workspace_id,
                models.Finding.closed_at.is_(None),
                or_(models.Finding.status.is_(None), models.Finding.status != "closed"),
            )
        ).all()
        changed = 0
        for finding, asset_id in rows:
            decision = decide(
                Severity.parse(finding.severity) or Severity.INFO,
                index.context_for(subject_of(finding, asset_id)),
            )
            priority = decision.priority.value if decision.priority else None
            if finding.priority != priority or finding.sla_days != decision.sla_days:
                finding.priority = priority
                finding.sla_days = decision.sla_days
                changed += 1
        logger.info("Workspace #%d: %d finding(s) changed priority", workspace_id, changed)
        return changed

    def _row(self, workspace_id: int, subject: Subject, source: ContextSource) -> models.BusinessContext | None:
        return self._db.scalars(
            self._query(workspace_id, subject).where(models.BusinessContext.source == source.value)
        ).first()

    @staticmethod
    def _query(workspace_id: int, subject: Subject):
        column = getattr(models.BusinessContext, _SUBJECT_COLUMN[subject.kind])
        return select(models.BusinessContext).where(
            models.BusinessContext.workspace_id == workspace_id, column == subject.id
        )


def subject_of(finding: models.Finding, asset_id: int | None) -> FindingSubject:
    return FindingSubject(
        target=finding.target or "",
        asset_id=asset_id,
        device_id=finding.device_id,
        account_id=finding.directory_account_id,
    )


def _name(kind: SubjectKind, row) -> str:
    if kind is SubjectKind.TARGET:
        return f"{row.name} ({row.target})" if row.name else row.target
    if kind is SubjectKind.ACCOUNT:
        return row.display_name or row.user_principal_name or f"account #{row.id}"
    if kind is SubjectKind.ZONE:
        return f"{row.name} ({row.cidr})"
    return row.name


def _zone_order(zone: models.NetworkZone) -> tuple:
    network = ZoneNode(zone.id, zone.cidr).network
    if network is None:
        return (1, 0, 0, 0, zone.id)
    return (0, network.version, int(network.network_address), network.prefixlen, zone.id)


def _entry(row: models.BusinessContext) -> ContextEntry | None:
    """The domain entry of a row; None (and a warning) for a row the domain
    rejects, so one bad row never breaks the client's priorities."""
    subject = next(
        (Subject(kind, getattr(row, column)) for kind, column in _SUBJECT_COLUMN.items()
         if getattr(row, column) is not None),
        None,
    )
    try:
        if subject is None:
            raise ValueError("no subject")
        return ContextEntry(
            subject=subject,
            source=ContextSource(row.source),
            status=ContextStatus(row.status or ContextStatus.VALIDATED.value),
            values=ContextValues(
                criticality=row.criticality,
                exposure=Exposure(row.exposure) if row.exposure else None,
                environment=Environment(row.environment) if row.environment else None,
                business_service=row.business_service,
                owner=row.owner,
            ),
        )
    except ValueError as exc:
        logger.warning("Business context #%s ignored: %s", row.id, exc)
        return None


def _json(text: str | None) -> object:
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def entries_by_source(entries: Iterable[ContextEntry]) -> dict[str, ContextEntry]:
    return {entry.source.value: entry for entry in entries}
