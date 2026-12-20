"""What the activity log says of a scan: its target and number, its type,
its profile and its folder, by name."""
from __future__ import annotations

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.activity.record import describe
from app.db import models


def describe_scan(request: Request, db: Session, job: models.ScanJob, **details: Any) -> None:
    """Name the scan in the row of this request."""
    describe(request, resource=job.target, resource_id=job.id, **scan_details(db, job), **details)


def scan_details(db: Session, job: models.ScanJob) -> dict[str, Any]:
    details: dict[str, Any] = {"scan_type": job.scan_type or "internal"}
    profile = db.get(models.Profile, job.profile_id) if job.profile_id else None
    folder = db.get(models.Asset, job.asset_id) if job.asset_id else None
    if profile is not None:
        details["profile"] = profile.name
    if folder is not None:
        details["folder"] = folder.name
    return details
