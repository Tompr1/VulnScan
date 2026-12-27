"""
Readings nobody waits for at the screen: several devices at once, and those
of a schedule. The client's probe takes them one after the other, after the
tests people wait for (app.network_devices.checks).

A schedule counts from the last successful reading. One that fails is tried
again the next day; while the probe is offline, every hour. One sign-in
attempt each time, so that a wrong password never locks the account.
"""
from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.activity.catalog import SCHEDULED_DEVICE_READING
from app.activity.record import record_background
from app.db import models
from app.network_devices import checks
from app.network_devices.domain import Outcome, device_host
from app.scan_jobs import network_scope
from app.scanner.target import ScanType

logger = logging.getLogger("v0cday")

RETRY_AFTER = timedelta(days=1)
RETRY_WITHOUT_PROBE = timedelta(hours=1)
DUE_AT_ONCE = 200  # per minute, over every client


@dataclass(frozen=True)
class Skipped:
    device_id: int
    target: str
    reason: str


def read_many(db: Session, devices: Sequence[models.NetworkDevice], now: datetime,
              user_id: int | None) -> tuple[int, list[Skipped]]:
    """Queues a reading of each device that can sign in; the others, with why."""
    started, skipped = 0, []
    for device in devices:
        target = db.get(models.AssetTarget, device.target_id)
        reason = _not_ready(device, target)
        if reason is None:
            try:
                network_scope.check_scan(db, device.workspace_id, ScanType.INTERNAL.value, device_host(target.target), now)
            except network_scope.NetworkScanRefused as exc:
                reason = exc.message
        if reason is not None:
            skipped.append(Skipped(device.id, target.target, reason))
            continue
        checks.start_check(db, device, now, user_id, unattended=True)
        started += 1
    return started, skipped


def _not_ready(device: models.NetworkDevice, target: models.AssetTarget) -> str | None:
    if target.credential_id is None:
        return "No credential chosen"
    if checks.approved_key(device) is None:
        return f"Its {'certificate' if checks.over_api(device) else 'SSH key'} is not approved yet: test the connection from its page"
    return None


def run_due(db: Session, now: datetime) -> None:
    """Called every minute by the scheduler thread of the API (app.main).
    A device that cannot sign in yet stays due: it is read once it can."""
    due = [device_id for (device_id,) in (
        db.query(models.NetworkDevice.id)
        .join(models.AssetTarget, models.AssetTarget.id == models.NetworkDevice.target_id)
        .filter(models.NetworkDevice.read_every_days.isnot(None), models.NetworkDevice.next_read_at <= now,
                models.NetworkDevice.host_key_fingerprint.isnot(None), models.AssetTarget.credential_id.isnot(None))
        .order_by(models.NetworkDevice.next_read_at).limit(DUE_AT_ONCE)
    )]
    for device_id in due:
        try:
            _run(db, db.get(models.NetworkDevice, device_id), now)
        except Exception as exc:  # noqa: BLE001 — one device never stops the others
            logger.warning("Scheduled reading of network device #%s failed: %s", device_id, exc)
            db.rollback()


def _run(db: Session, device: models.NetworkDevice, now: datetime) -> None:
    last = checks.latest_check(db, device, now)
    if last is not None and last.status in checks.ACTIVE:
        return  # being read
    target = db.get(models.AssetTarget, device.target_id)
    try:
        network_scope.check_scan(db, device.workspace_id, ScanType.INTERNAL.value, device_host(target.target), now)
    except network_scope.NetworkScanRefused as refused:
        device.next_read_at = now + RETRY_WITHOUT_PROBE
        # A key waiting for approval is more useful on the page than this.
        if last is None or not last.outcome or not Outcome(last.outcome).awaits_approval:
            checks.record_not_read(db, device, f"Scheduled reading not started. {refused.message}", now)
        db.commit()
        return
    device.next_read_at = now + RETRY_AFTER  # a successful reading sets the real date
    checks.start_check(db, device, now, unattended=True)
    record_background(db, SCHEDULED_DEVICE_READING, device.workspace_id, resource=target.target, resource_id=device.id,
                      every_days=device.read_every_days)
