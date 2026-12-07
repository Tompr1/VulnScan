"""
Business context of a client's assets, targets, devices and accounts, and
why a finding has its priority.

A person's entry ("manual") is the only one written here; CMDB imports and
inferences write their own sources. Every change recomputes the priority of
the client's open findings.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_role
from app.business_context.domain import (
    MAX_TEXT_LENGTH,
    ContextEntry,
    ContextSource,
    ContextValues,
    EffectiveContext,
    Environment,
    Exposure,
    Subject,
    SubjectKind,
)
from app.business_context.priority import decide, policy_summary
from app.business_context.repository import BusinessContextRepository, subject_of
from app.db import models
from app.risk.severity import Severity

router = APIRouter(prefix="/business-context", tags=["business-context"])

_READERS = require_role("admin", "analyst", "viewer")
_WRITERS = require_role("admin", "analyst")


class ContextBody(BaseModel):
    criticality: int | None = Field(default=None, ge=1, le=5)
    exposure: Exposure | None = None
    environment: Environment | None = None
    business_service: str | None = Field(default=None, max_length=MAX_TEXT_LENGTH)
    owner: str | None = Field(default=None, max_length=MAX_TEXT_LENGTH)

    @field_validator("business_service", "owner")
    @classmethod
    def _blank_is_none(cls, value: str | None) -> str | None:
        value = (value or "").strip()
        return value or None

    def values(self) -> ContextValues:
        return ContextValues(
            criticality=self.criticality,
            exposure=self.exposure,
            environment=self.environment,
            business_service=self.business_service,
            owner=self.owner,
        )


@router.get("/policy")
def priority_policy(user=Depends(_READERS)):
    """How priorities are decided: the matrix, the steps, the deadlines."""
    return policy_summary()


@router.get("/findings/{finding_id}")
def finding_priority(finding_id: int, user=Depends(_READERS), db: Session = Depends(get_db)):
    """Why a finding has its priority, from the client's context today."""
    row = db.execute(
        select(models.Finding, models.ScanJob.asset_id)
        .join(models.ScanJob, models.ScanJob.id == models.Finding.job_id)
        .where(models.Finding.id == finding_id, models.Finding.workspace_id == user["ws"])
    ).first()
    if row is None:
        raise HTTPException(404, "Finding not found")
    finding, asset_id = row
    context = BusinessContextRepository(db).load_index(user["ws"]).context_for(subject_of(finding, asset_id))
    decision = decide(Severity.parse(finding.severity) or Severity.INFO, context)
    return {
        "finding_id": finding.id,
        "severity": finding.severity,
        "priority": finding.priority,
        "sla_days": finding.sla_days,
        "current": {
            "priority": decision.priority.value if decision.priority else None,
            "sla_days": decision.sla_days,
            "reasons": list(decision.reasons),
        },
        "context": _effective(context),
    }


@router.get("/{subject_kind}/{subject_id}")
def get_context(subject_kind: SubjectKind, subject_id: int, user=Depends(_READERS), db: Session = Depends(get_db)):
    subject = _existing(db, user["ws"], subject_kind, subject_id)
    return _describe(BusinessContextRepository(db), user["ws"], subject)


@router.put("/{subject_kind}/{subject_id}")
def set_context(
    subject_kind: SubjectKind, subject_id: int, body: ContextBody, user=Depends(_WRITERS), db: Session = Depends(get_db)
):
    """Set what a person says about the subject (empty: forget it)."""
    subject = _existing(db, user["ws"], subject_kind, subject_id)
    repository = BusinessContextRepository(db)
    repository.save(user["ws"], subject, ContextSource.MANUAL, body.values(), user_id=user.get("uid"))
    db.flush()
    changed = repository.recompute_priorities(user["ws"])
    db.commit()
    return {**_describe(repository, user["ws"], subject), "findings_updated": changed}


@router.delete("/{subject_kind}/{subject_id}")
def clear_context(subject_kind: SubjectKind, subject_id: int, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Forget what a person said about the subject."""
    subject = _existing(db, user["ws"], subject_kind, subject_id)
    repository = BusinessContextRepository(db)
    repository.save(user["ws"], subject, ContextSource.MANUAL, ContextValues(), user_id=user.get("uid"))
    db.flush()
    changed = repository.recompute_priorities(user["ws"])
    db.commit()
    return {**_describe(repository, user["ws"], subject), "findings_updated": changed}


def _existing(db: Session, workspace_id: int, kind: SubjectKind, subject_id: int) -> Subject:
    subject = Subject(kind, subject_id)
    if not BusinessContextRepository(db).subject_exists(workspace_id, subject):
        raise HTTPException(404, f"{kind.value.capitalize()} not found")
    return subject


def _describe(repository: BusinessContextRepository, workspace_id: int, subject: Subject) -> dict[str, Any]:
    index = repository.load_index(workspace_id)
    updated = repository.updated_at(workspace_id, subject)
    return {
        "subject": {"kind": subject.kind.value, "id": subject.id},
        "entries": {
            entry.source.value: _entry(entry, updated.get(entry.source.value)) for entry in index.entries_of(subject)
        },
        "effective": _effective(index.context_of(subject)),
    }


def _entry(entry: ContextEntry, updated_at) -> dict[str, Any]:
    return {
        **_values(entry.values),
        "status": entry.status.value,
        "updated_at": updated_at.isoformat() if updated_at else None,
    }


def _effective(context: EffectiveContext) -> dict[str, Any]:
    return {
        **_values(context.values),
        "criticality": context.criticality,
        "criticality_known": context.values.criticality is not None,
        "origins": {
            name: {"kind": origin.subject.kind.value, "id": origin.subject.id, "source": origin.source.value}
            for name, origin in context.origins.items()
        },
        "sla_overrides": dict(context.sla_overrides),
    }


def _values(values: ContextValues) -> dict[str, Any]:
    return {
        "criticality": values.criticality,
        "exposure": values.exposure.value if values.exposure else None,
        "environment": values.environment.value if values.environment else None,
        "business_service": values.business_service,
        "owner": values.owner,
    }

