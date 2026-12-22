"""
Network devices, platform side.

    declare        user     vendor, kind, port, credential of a target
    start_check    user     -> queued, for the client's probe
    claim          probe    -> running (bound to that probe), its assignment
    finish         probe    -> done, with an outcome; keeps what the device said it is
    approve_key    user     the host key the last test saw becomes the approved one

A test answers someone waiting at the screen: one that no probe takes or
reports in time ends as "no answer", and its credential is no longer sent.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db import models
from app.network_devices.assignment import DeviceCheckAssignment, DeviceCheckReport
from app.network_devices.commands import Platform
from app.network_devices.domain import DeviceKind, HostKey, Outcome, Vendor, device_host
from app.network_devices.identity import DeviceIdentity
from app.scanner.resources import CredentialError, ScanCredential

logger = logging.getLogger(__name__)

QUEUED, RUNNING, DONE = "queued", "running", "done"
ACTIVE = (QUEUED, RUNNING)
UNCLAIMED_AFTER = timedelta(seconds=90)
UNREPORTED_AFTER = timedelta(seconds=150)

NOT_TAKEN = (
    "No probe of this client took the test. Check in Root > Scan probes that the probe is online and "
    "up to date (older probes do not test network devices)."
)
NOT_REPORTED = "The probe took the test but never sent its result."


class NoCredentialError(ValueError):
    def __init__(self) -> None:
        super().__init__("Choose the credential to sign in to this device first")


class KeyNotSeenError(ValueError):
    def __init__(self) -> None:
        super().__init__("This is not the host key the last connection test saw: run the test again")


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


# ── User side ───────────────────────────────────────────────────────────────

def device_of(db: Session, target_id: int) -> models.NetworkDevice | None:
    return db.query(models.NetworkDevice).filter(models.NetworkDevice.target_id == target_id).first()


def declare(db: Session, target: models.AssetTarget, vendor: Vendor, kind: DeviceKind, ssh_port: int,
            credential_id: int | None) -> models.NetworkDevice:
    """Creates or updates the device of a target (committed by the caller).
    The approved host key belongs to an address and a port: another port
    forgets it. Past tests spoke of the former settings: they go."""
    device = device_of(db, target.id)
    if device is None:
        device = models.NetworkDevice(workspace_id=target.workspace_id, target_id=target.id,
                                      vendor=vendor.value, kind=kind.value, ssh_port=ssh_port)
        db.add(device)
        db.flush()
    elif device.ssh_port != ssh_port:
        _forget_key(device)
        _forget_identity(db, device)
    device.vendor, device.kind, device.ssh_port = vendor.value, kind.value, ssh_port
    target.credential_id = credential_id
    _drop_checks(db, device)
    return device


def remove(db: Session, device: models.NetworkDevice) -> None:
    _drop_checks(db, device)
    _forget_identity(db, device)
    db.delete(device)


def _drop_checks(db: Session, device: models.NetworkDevice) -> None:
    db.query(models.DeviceCheck).filter(models.DeviceCheck.device_id == device.id).delete(synchronize_session=False)


def _forget_key(device: models.NetworkDevice) -> None:
    device.host_key_type = device.host_key_fingerprint = device.host_key_approved_at = None


def _identity_of(db: Session, device: models.NetworkDevice) -> models.NetworkDeviceIdentity | None:
    return db.query(models.NetworkDeviceIdentity).filter(models.NetworkDeviceIdentity.device_id == device.id).first()


def _forget_identity(db: Session, device: models.NetworkDevice) -> None:
    db.query(models.NetworkDeviceIdentity).filter(
        models.NetworkDeviceIdentity.device_id == device.id).delete(synchronize_session=False)


def _keep_identity(db: Session, device: models.NetworkDevice, identity: DeviceIdentity, now: datetime) -> None:
    row = _identity_of(db, device)
    if row is None:
        row = models.NetworkDeviceIdentity(device_id=device.id, workspace_id=device.workspace_id)
        db.add(row)
    for field, value in identity.to_dict().items():
        setattr(row, field, value)
    row.read_at = now


def approved_key(device: models.NetworkDevice) -> HostKey | None:
    if not device.host_key_type or not device.host_key_fingerprint:
        return None
    return HostKey(device.host_key_type, device.host_key_fingerprint)


def latest_check(db: Session, device: models.NetworkDevice, now: datetime) -> models.DeviceCheck | None:
    """The device's last test, ended as "no answer" when it is overdue."""
    check = (
        db.query(models.DeviceCheck).filter(models.DeviceCheck.device_id == device.id)
        .order_by(models.DeviceCheck.id.desc()).first()
    )
    if check is None or check.status == DONE:
        return check
    overdue = None
    if check.status == QUEUED and _utc(check.created_at) < now - UNCLAIMED_AFTER:
        overdue = NOT_TAKEN
    elif check.status == RUNNING and _utc(check.started_at) < now - UNREPORTED_AFTER:
        overdue = NOT_REPORTED
    if overdue:
        # Conditional: its report may be arriving.
        db.query(models.DeviceCheck).filter(
            models.DeviceCheck.id == check.id, models.DeviceCheck.status == check.status,
        ).update({"status": DONE, "outcome": Outcome.NO_ANSWER.value, "detail": overdue, "finished_at": now},
                 synchronize_session=False)
        db.commit()
        db.refresh(check)
    return check


def start_check(db: Session, device: models.NetworkDevice, now: datetime) -> models.DeviceCheck:
    """Queues a test, or returns the one in progress."""
    check = latest_check(db, device, now)
    if check is not None and check.status in ACTIVE:
        return check
    target = db.get(models.AssetTarget, device.target_id)
    if target.credential_id is None:
        raise NoCredentialError()
    _drop_checks(db, device)  # only the last one is ever read
    check = models.DeviceCheck(workspace_id=device.workspace_id, device_id=device.id, status=QUEUED, created_at=now)
    db.add(check)
    db.commit()
    db.refresh(check)
    return check


def approve_key(db: Session, device: models.NetworkDevice, fingerprint: str, now: datetime) -> HostKey:
    """Approves the key the last test saw (committed by the caller).
    ``fingerprint`` is the one shown to the person: the key approved is the
    one they read, not one seen since."""
    check = latest_check(db, device, now)
    if (check is None or check.status != DONE or not Outcome(check.outcome).awaits_approval
            or not check.host_key_fingerprint or check.host_key_fingerprint != fingerprint):
        raise KeyNotSeenError()
    key = HostKey(check.host_key_type, check.host_key_fingerprint)
    if key != approved_key(device):
        _forget_identity(db, device)  # maybe another machine
    device.host_key_type, device.host_key_fingerprint, device.host_key_approved_at = key.type, key.fingerprint, now
    return key


def serialize(db: Session, device: models.NetworkDevice, now: datetime) -> dict[str, Any]:
    def iso(moment: datetime | None) -> str | None:
        return _utc(moment).isoformat() if moment else None

    check = latest_check(db, device, now)
    target = db.get(models.AssetTarget, device.target_id)
    credential = db.get(models.Credential, target.credential_id) if target.credential_id else None
    key = approved_key(device)
    identity = _identity_of(db, device)
    return {
        "id": device.id,
        "asset_id": target.asset_id,
        "target": target.target,
        "vendor": device.vendor,
        "vendor_label": Vendor(device.vendor).label,
        "kind": device.kind,
        "kind_label": DeviceKind(device.kind).label,
        "ssh_port": device.ssh_port,
        "credential": {"id": credential.id, "name": credential.name, "username": credential.username} if credential else None,
        "host_key": {**key.to_dict(), "approved_at": iso(device.host_key_approved_at)} if key else None,
        "last_connected_at": iso(device.last_connected_at),
        "identity": {
            "platform": identity.platform,
            "platform_label": Platform(identity.platform).label,
            # Not the vendor people chose: the settings are to be corrected.
            "other_vendor": (Platform(identity.platform).vendor.label
                             if Platform(identity.platform).vendor.value != device.vendor else None),
            "version": identity.version,
            "build": identity.build,
            "model": identity.model,
            "serial_number": identity.serial_number,
            "hostname": identity.hostname,
            "uptime_seconds": identity.uptime_seconds,
            "read_at": iso(identity.read_at),
        } if identity else None,
        "check": {
            "id": check.id,
            "status": check.status,
            "outcome": check.outcome,
            "detail": check.detail,
            "host_key": ({"type": check.host_key_type, "fingerprint": check.host_key_fingerprint}
                         if check.host_key_fingerprint else None),
            "server_banner": check.server_banner,
            "created_at": iso(check.created_at),
            "finished_at": iso(check.finished_at),
        } if check else None,
    }


# ── Probe side (through app.probes.gateway) ─────────────────────────────────

CredentialSource = Callable[[int, int], ScanCredential | None]  # (workspace, credential id)


def claim(db: Session, workspace_id: int, probe_id: int, now: datetime, credentials: CredentialSource,
          allowlist: str | None) -> DeviceCheckAssignment | None:
    """The client's oldest waiting test, now running on this probe. One whose
    credential cannot be used ends at once, and the next is tried."""
    waiting = [check_id for (check_id,) in db.query(models.DeviceCheck.id).filter(
        models.DeviceCheck.workspace_id == workspace_id, models.DeviceCheck.status == QUEUED,
        models.DeviceCheck.created_at >= now - UNCLAIMED_AFTER,
    ).order_by(models.DeviceCheck.id).limit(5)]
    for check_id in waiting:
        # Conditional: of two probes asking at once, one gets it.
        claimed = db.query(models.DeviceCheck).filter(
            models.DeviceCheck.id == check_id, models.DeviceCheck.status == QUEUED,
        ).update({"status": RUNNING, "started_at": now, "probe_id": probe_id}, synchronize_session=False)
        db.commit()
        if claimed != 1:
            continue
        check = db.get(models.DeviceCheck, check_id)
        device = db.get(models.NetworkDevice, check.device_id) if check else None
        if device is None:
            continue
        target = db.get(models.AssetTarget, device.target_id)
        key = approved_key(device)
        credential = None
        if key is not None:  # no approved key: nobody will sign in, the secret stays here
            try:
                credential = credentials(workspace_id, target.credential_id) if target.credential_id else None
                problem = None if credential else "This device's credential no longer exists: choose another one"
            except CredentialError as exc:
                problem = str(exc)
            if problem:
                check.status, check.outcome, check.detail = DONE, Outcome.CREDENTIAL_UNUSABLE.value, problem[:500]
                check.finished_at = now
                db.commit()
                continue
        return DeviceCheckAssignment(check.id, workspace_id, device_host(target.target), device.ssh_port,
                                     allowlist, key, credential, Vendor(device.vendor))
    return None


def own_running(db: Session, workspace_id: int, probe_id: int, check_id: int) -> models.DeviceCheck | None:
    return db.query(models.DeviceCheck).filter(
        models.DeviceCheck.id == check_id, models.DeviceCheck.workspace_id == workspace_id,
        models.DeviceCheck.probe_id == probe_id, models.DeviceCheck.status == RUNNING,
    ).first()


def finish(db: Session, check: models.DeviceCheck, data: Any, now: datetime) -> DeviceCheckReport:
    """Stores the probe's result. Raises ValueError for an unreadable one."""
    if not isinstance(data, dict):
        raise ValueError("Expected a connection test report")
    try:
        report = DeviceCheckReport.from_dict(data)
    except (KeyError, TypeError) as exc:
        raise ValueError(f"Unreadable report: {exc}") from exc
    if report.check_id != check.id:
        raise ValueError("The report names another test")
    device = db.get(models.NetworkDevice, check.device_id)
    if report.outcome is Outcome.CONNECTED and (report.host_key is None or report.host_key != approved_key(device)):
        raise ValueError("Signed in to a device whose host key is not the approved one")
    if report.outcome.awaits_approval and report.host_key is None:
        raise ValueError("The report does not give the host key")
    check.status, check.outcome, check.detail, check.finished_at = DONE, report.outcome.value, report.detail, now
    check.server_banner = report.server_banner
    if report.host_key is not None:
        check.host_key_type, check.host_key_fingerprint = report.host_key.type, report.host_key.fingerprint
    if report.outcome is Outcome.CONNECTED:
        device.last_connected_at = now
        if report.identity is not None:
            _keep_identity(db, device, report.identity, now)
    db.commit()
    return report
