"""
Persistence port of the scan job use case and its SQLAlchemy adapter.

Every adapter method opens its own short session. The scan itself runs
between two calls, so no transaction is ever left "idle in transaction"
during a scan: such a transaction holds locks on ``scan_jobs`` and makes the
startup migrations (ALTER TABLE) — and then every reader — wait behind it.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from sqlalchemy.orm import Session

from app.business_context.index import ContextIndex
from app.business_context.repository import BusinessContextRepository
from app.core.workspace_settings import notification_preferences
from app.cve.dataset_loader import load_json
from app.cve.reference_datasets import enabled_dataset_paths
from app.db import models
from app.scan_jobs.notifications import Integration
from app.scan_jobs.outcome import JobCompletion, JobFailure, JobStatus
from app.scan_jobs.processing import ProcessedFinding
from app.scanner.profile import ScanProfile

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]

@dataclass(frozen=True)
class ScanJobSnapshot:
    """Plain copy of a ``scan_jobs`` row, safe to use outside a session."""

    id: int
    workspace_id: int
    target: str
    scan_type: str
    profile_id: int | None
    meta: dict[str, Any]
    created_at: datetime | None = None
    asset_id: int | None = None

    @property
    def web_auth(self) -> dict[str, Any] | None:
        web_auth = self.meta.get("web_auth")
        return web_auth if isinstance(web_auth, dict) else None

    @property
    def ephemeral_credential_id(self) -> int | None:
        """Credential to delete once the scan is over ("auto-delete after scan")."""
        if not self.meta.get("web_auth_credential_ephemeral") or not self.web_auth:
            return None
        try:
            return int(self.web_auth["credential_id"])
        except (KeyError, TypeError, ValueError):
            return None

    def scanner_config(self, key: str) -> dict[str, Any]:
        config = self.meta.get(key)
        return config if isinstance(config, dict) else {}


class ScanJobRepository(Protocol):
    def load_job(self, job_id: int) -> ScanJobSnapshot | None: ...

    def load_profile(self, workspace_id: int, profile_id: int | None) -> ScanProfile | None: ...

    def mark_running(self, job_id: int, at: datetime) -> None: ...

    def start_processing(self, job_id: int) -> bool:
        """Move a running job to processing; False when it is not running
        (results already received, or the job was failed meanwhile)."""

    def mark_failed(self, job_id: int, failure: JobFailure, at: datetime) -> None: ...

    def mark_done(self, job_id: int, completion: JobCompletion, at: datetime) -> None: ...

    def mark_analyzing(self, job_id: int) -> None: ...

    def write_progress(self, job_id: int, progress_json: str) -> None: ...

    def suppressed_fingerprints(self, workspace_id: int) -> set[str]: ...

    def compliance_rows(self) -> list[dict[str, Any]]: ...

    def save_findings(self, job: ScanJobSnapshot, findings: list[ProcessedFinding]) -> None: ...

    def delete_ephemeral_credential(self, job: ScanJobSnapshot) -> None: ...


class SqlScanJobRepository:
    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def load_job(self, job_id: int) -> ScanJobSnapshot | None:
        with self._session_factory() as db:
            row = db.get(models.ScanJob, job_id)
            if row is None:
                return None
            return ScanJobSnapshot(
                id=row.id,
                workspace_id=row.workspace_id,
                target=row.target,
                scan_type=row.scan_type or "internal",
                profile_id=row.profile_id,
                meta=_json_object(row.meta_json),
                created_at=_utc(row.created_at),
                asset_id=row.asset_id,
            )

    def load_profile(self, workspace_id: int, profile_id: int | None) -> ScanProfile | None:
        if profile_id is None:
            return None
        with self._session_factory() as db:
            row = (
                db.query(models.Profile)
                .filter(models.Profile.id == profile_id, models.Profile.workspace_id == workspace_id)
                .first()
            )
            return ScanProfile.from_json(row.plugin_selection_json, row.options_json) if row else None

    def mark_running(self, job_id: int, at: datetime) -> None:
        # Stamped here, not at creation: the stale-job watchdog must measure how
        # long the job has been running, not how long it waited in the queue.
        self._update_job(job_id, status=JobStatus.RUNNING.value, started_at=at)

    def start_processing(self, job_id: int) -> bool:
        # One conditional UPDATE: of two deliveries of the same results, only
        # one sees the job still running.
        with self._session_factory() as db:
            changed = (
                db.query(models.ScanJob)
                .filter(models.ScanJob.id == job_id, models.ScanJob.status == JobStatus.RUNNING.value)
                .update({"status": JobStatus.PROCESSING.value})
            )
            db.commit()
        return changed == 1

    def mark_failed(self, job_id: int, failure: JobFailure, at: datetime) -> None:
        self._update_job(job_id, status=JobStatus.FAILED.value, finished_at=at, meta_json=json.dumps(failure.to_meta()))

    def mark_done(self, job_id: int, completion: JobCompletion, at: datetime) -> None:
        self._update_job(job_id, status=JobStatus.DONE.value, finished_at=at, meta_json=json.dumps(completion.to_meta()))

    def mark_analyzing(self, job_id: int) -> None:
        self._update_job(job_id, status=JobStatus.ANALYZING.value)

    def write_progress(self, job_id: int, progress_json: str) -> None:
        self._update_job(job_id, meta_json=progress_json)

    def suppressed_fingerprints(self, workspace_id: int) -> set[str]:
        with self._session_factory() as db:
            rows = (
                db.query(models.SuppressedFinding.fingerprint)
                .filter(models.SuppressedFinding.workspace_id == workspace_id)
                .all()
            )
            return {row.fingerprint for row in rows}

    def compliance_rows(self) -> list[dict[str, Any]]:
        """Compliance mappings of the shared reference datasets."""
        with self._session_factory() as db:
            paths = enabled_dataset_paths(db, "compliance_map")
        # load_json logs unreadable files and returns an empty list for them.
        return [row for path in paths for row in load_json(path)]

    def business_contexts(self, workspace_id: int) -> ContextIndex:
        """The client's business context, to prioritise a job's findings."""
        with self._session_factory() as db:
            return BusinessContextRepository(db).load_index(workspace_id)

    def save_findings(self, job: ScanJobSnapshot, findings: list[ProcessedFinding]) -> None:
        with self._session_factory() as db:
            rows = [(_finding_row(job, finding), finding.cve_ids) for finding in findings]
            db.add_all(row for row, _ in rows)
            db.flush()  # ids for the CVE links
            db.add_all(
                models.FindingCve(finding_id=row.id, workspace_id=job.workspace_id, cve=cve)
                for row, cve_ids in rows for cve in cve_ids
            )
            db.commit()

    def delete_ephemeral_credential(self, job: ScanJobSnapshot) -> None:
        credential_id = job.ephemeral_credential_id
        if credential_id is None:
            return
        with self._session_factory() as db:
            deleted = (
                db.query(models.Credential)
                .filter(models.Credential.id == credential_id, models.Credential.workspace_id == job.workspace_id)
                .delete()
            )
            db.commit()
        logger.info("Ephemeral cleanup: %d credential(s) #%d removed after job #%d", deleted, credential_id, job.id)

    def _update_job(self, job_id: int, **values: Any) -> None:
        with self._session_factory() as db:
            db.query(models.ScanJob).filter(models.ScanJob.id == job_id).update(values)
            db.commit()


class SqlIntegrationSource:
    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def enabled_integrations(self, workspace_id: int) -> list[Integration]:
        with self._session_factory() as db:
            rows = (
                db.query(models.Integration)
                .filter(models.Integration.workspace_id == workspace_id, models.Integration.enabled.is_(True))
                .all()
            )
            integrations = []
            for row in rows:
                config = _json_object(row.config_json)
                if not config:
                    logger.warning("Integration #%d (%s) has no valid config — skipped", row.id, row.provider)
                    continue
                integrations.append(Integration(provider=row.provider, config=config))
            return integrations

    def notification_preferences(self, workspace_id: int) -> dict[str, Any]:
        with self._session_factory() as db:
            return notification_preferences(db, workspace_id)


def _finding_row(job: ScanJobSnapshot, finding: ProcessedFinding) -> models.Finding:
    return models.Finding(
        workspace_id=job.workspace_id,
        job_id=job.id,
        target=job.target,
        plugin_id=finding.plugin_id,
        title=_without_nul(finding.title),
        severity=finding.severity.value,
        description=_without_nul(finding.description),
        remediation=_without_nul(finding.remediation),
        references_json=json.dumps(finding.references),
        evidence=_without_nul(finding.evidence),
        fingerprint=finding.fingerprint,
        cvss_base=finding.cvss,
        risk_score=finding.risk_score,
        confidence=finding.confidence,
        sla_days=finding.sla_days,
        compliance_json=json.dumps(finding.compliance) if finding.compliance else None,
        is_kev=finding.is_kev,
        priority=finding.priority.value if finding.priority else None,
        device_id=finding.device_id,
        directory_account_id=finding.directory_account_id,
    )


def _utc(moment: datetime | None) -> datetime | None:
    """Columns are UTC; SQLite returns them without timezone, Postgres with."""
    if moment is None or moment.tzinfo is not None:
        return moment
    return moment.replace(tzinfo=timezone.utc)


def _without_nul(text: str) -> str:
    """PostgreSQL text columns reject NUL bytes."""
    return text.replace("\x00", "")


def _json_object(text: str | None) -> dict[str, Any]:
    if not text:
        return {}
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}
