"""
Runs the scan schedules that are due. Called every minute by the scheduler
thread of the API (app.main).
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.activity.catalog import SCHEDULED_SCAN
from app.activity.record import record_background
from app.activity.scans import scan_details
from app.core.job_queue import ScanJobQueue
from app.db import models

logger = logging.getLogger("v0cday")


def run_due_schedules(db: Session, queue: ScanJobQueue, now: datetime) -> None:
    due = (
        db.query(models.ScanSchedule)
        .filter(models.ScanSchedule.enabled.is_(True), models.ScanSchedule.next_run_at <= now)
        .all()
    )
    for sched in due:
        try:
            _run(db, queue, sched, now)
        except Exception as exc:
            logger.warning("Schedule #%s failed: %s", sched.id, exc)
            db.rollback()


def _run(db: Session, queue: ScanJobQueue, sched: models.ScanSchedule, now: datetime) -> None:
    job = models.ScanJob(
        workspace_id=sched.workspace_id,
        target=sched.target,
        profile_id=sched.profile_id,
        status="queued",
        scan_type=sched.scan_type or "internal",
    )
    db.add(job)
    db.commit()
    queue.enqueue_scan(job.id)

    sched.last_run_at = now
    if sched.schedule_type == "custom" and not sched.repeat:
        # One-time: disable after running.
        sched.enabled = False
        sched.next_run_at = None
    else:
        sched.next_run_at = now + timedelta(hours=sched.interval_hours)
    db.commit()
    logger.info("Scheduled scan #%d for %s (schedule #%d)", job.id, sched.target, sched.id)

    # No one launched this scan: the log names the schedule, and who made it.
    creator = db.get(models.User, sched.created_by_user_id) if sched.created_by_user_id else None
    record_background(
        db, SCHEDULED_SCAN, sched.workspace_id, resource=job.target, resource_id=job.id,
        **scan_details(db, job), schedule_id=sched.id, schedule=sched.name,
        scheduled_by=creator.email if creator else None,
    )
