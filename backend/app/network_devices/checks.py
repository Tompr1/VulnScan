"""
Network devices, platform side.

    declare        user     vendor, kind, port, credential of a target
    start_check    user     -> queued, for the client's probe
    claim          probe    -> running (bound to that probe), its assignment
    finish         probe    -> done, with an outcome; keeps what the device said it is, and its
                               configuration when asked for (app.network_devices.configurations),
                               and leads to the scan of that version (app.network_devices.audit)
    approve_key    user     the host key the last test saw becomes the approved one

A test answers someone waiting at the screen: one that no probe takes or
reports in time ends as "no answer", and its credential is no longer sent.
Those nobody waits for (app.network_devices.unattended) come after, and
wait longer for their turn.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from app.db import models
from app.network_devices import configurations
from app.network_devices.assignment import DeviceCheckAssignment, DeviceCheckReport
from app.network_devices.commands import Platform
from app.network_devices.domain import DeviceKind, HostKey, Outcome, Vendor, device_host, uses_api
from app.network_devices.hardening.model import grade
from app.network_devices.identity import DeviceIdentity
from app.scan_jobs.assignment import NETWORK_DEVICE_KEY
from app.scanner.resources import CredentialError, ScanCredential
from app.scanner.target import ScanType

logger = logging.getLogger(__name__)

QUEUED, RUNNING, DONE = "queued", "running", "done"
ACTIVE = (QUEUED, RUNNING)
UNCLAIMED_AFTER = timedelta(seconds=90)
UNCLAIMED_UNATTENDED_AFTER = timedelta(hours=2)  # many at once, one after the other
UNREPORTED_AFTER = timedelta(seconds=150)
CONFIGURATION_TAKES = timedelta(seconds=300)  # more, when it is read too

NOT_TAKEN = (
    "No probe of this client took the test. Check in Root > Scan probes that the probe is online and "
    "up to date (older probes do not test network devices)."
)
VERSIONS_SHOWN = 20
OLD_PROBE = "Configuration not read: update the client's probe, this one does not read configurations."
NOT_REPORTED = "The probe took the test but never sent its result."


class NoCredentialError(ValueError):
    def __init__(self) -> None:
        super().__init__("Choose the credential to sign in to this device first")


class KeyNotSeenError(ValueError):
    def __init__(self) -> None:
        super().__init__("This is not the host key the last connection test saw: run the test again")


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def iso(moment: datetime | None) -> str | None:
    return _utc(moment).isoformat() if moment else None


# ── User side ───────────────────────────────────────────────────────────────

def over_api(device: models.NetworkDevice) -> bool:
    return uses_api(Vendor(device.vendor), DeviceKind(device.kind), device.ssh_port)


def device_of(db: Session, target_id: int) -> models.NetworkDevice | None:
    return db.query(models.NetworkDevice).filter(models.NetworkDevice.target_id == target_id).first()


def declare(db: Session, target: models.AssetTarget, vendor: Vendor, kind: DeviceKind, ssh_port: int,
            credential_id: int | None, read_configuration: bool | None = None) -> models.NetworkDevice:
    """Creates or updates the device of a target (committed by the caller).
    The approved host key belongs to an address and a port: another port
    forgets it, as does going from SSH to HTTPS. Past tests spoke of the former settings: they go.
    ``read_configuration``: None leaves it as it is."""
    device = device_of(db, target.id)
    if device is None:
        device = models.NetworkDevice(workspace_id=target.workspace_id, target_id=target.id,
                                      vendor=vendor.value, kind=kind.value, ssh_port=ssh_port)
        db.add(device)
        db.flush()
    elif device.ssh_port != ssh_port or over_api(device) != uses_api(vendor, kind, ssh_port):
        _forget_key(device)
        _forget_identity(db, device)
    device.vendor, device.kind, device.ssh_port = vendor.value, kind.value, ssh_port
    if read_configuration is not None:
        device.read_configuration = read_configuration
    target.credential_id = credential_id
    _drop_checks(db, device)
    return device


def remove(db: Session, device: models.NetworkDevice) -> None:
    _drop_checks(db, device)
    _forget_identity(db, device)
    db.query(models.NetworkDeviceVersion).filter(
        models.NetworkDeviceVersion.device_id == device.id).delete(synchronize_session=False)
    configurations.drop(db, device)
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
    _keep_version(db, device, identity, now)


def _versions_of(db: Session, device: models.NetworkDevice, limit: int) -> list[models.NetworkDeviceVersion]:
    """The versions the device ran, the last one first."""
    return (
        db.query(models.NetworkDeviceVersion).filter(models.NetworkDeviceVersion.device_id == device.id)
        .order_by(models.NetworkDeviceVersion.id.desc()).limit(limit).all()
    )


def _keep_version(db: Session, device: models.NetworkDevice, identity: DeviceIdentity, now: datetime) -> None:
    last = next(iter(_versions_of(db, device, 1)), None)
    # An account may not be shown the build or the serial number: one not
    # read is no change, and one read at last completes the line.
    if last is not None and (last.platform, last.version) == (identity.platform.value, identity.version) and all(
        None in (known, read) or known == read
        for known, read in ((last.build, identity.build), (last.serial_number, identity.serial_number))
    ):
        last.build, last.serial_number = last.build or identity.build, last.serial_number or identity.serial_number
        last.last_read_at = now
        return
    db.add(models.NetworkDeviceVersion(
        device_id=device.id, workspace_id=device.workspace_id, platform=identity.platform.value, version=identity.version,
        build=identity.build, serial_number=identity.serial_number, first_read_at=now, last_read_at=now,
    ))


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
    reported_within = UNREPORTED_AFTER + (CONFIGURATION_TAKES if device.read_configuration else timedelta())
    claimed_within = UNCLAIMED_UNATTENDED_AFTER if check.unattended else UNCLAIMED_AFTER
    if check.status == QUEUED and _utc(check.created_at) < now - claimed_within:
        overdue = NOT_TAKEN
    elif check.status == RUNNING and _utc(check.started_at) < now - reported_within:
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


def start_check(db: Session, device: models.NetworkDevice, now: datetime, user_id: int | None = None,
                unattended: bool = False) -> models.DeviceCheck:
    """Queues a test, or returns the one in progress. One waiting its turn
    goes first as soon as someone waits for it."""
    check = latest_check(db, device, now)
    if check is not None and check.status in ACTIVE:
        if check.unattended and not unattended:
            # Conditional: a probe may be taking it.
            db.query(models.DeviceCheck).filter(
                models.DeviceCheck.id == check.id, models.DeviceCheck.status == QUEUED,
            ).update({"unattended": False, "created_at": now, "created_by_user_id": user_id}, synchronize_session=False)
            db.commit()
            db.refresh(check)
        return check
    target = db.get(models.AssetTarget, device.target_id)
    if target.credential_id is None:
        raise NoCredentialError()
    _drop_checks(db, device)  # only the last one is ever read
    check = models.DeviceCheck(workspace_id=device.workspace_id, device_id=device.id, status=QUEUED, created_at=now,
                               created_by_user_id=user_id, unattended=unattended)
    db.add(check)
    db.commit()
    db.refresh(check)
    return check


def record_not_read(db: Session, device: models.NetworkDevice, detail: str, now: datetime) -> None:
    """A reading that could not even be asked for (committed by the caller)."""
    _drop_checks(db, device)
    db.add(models.DeviceCheck(workspace_id=device.workspace_id, device_id=device.id, status=DONE, unattended=True,
                              outcome=Outcome.NO_ANSWER.value, detail=detail, created_at=now, finished_at=now))


def schedule(db: Session, device: models.NetworkDevice, every_days: int, now: datetime) -> None:
    """Reads the device every so many days from its last reading; 0: never
    (committed by the caller). The same choice again changes nothing."""
    if (device.read_every_days or 0) == every_days:
        return
    device.read_every_days = every_days or None
    identity = _identity_of(db, device)
    device.next_read_at = (
        None if not every_days else max(now, _utc(identity.read_at) + timedelta(days=every_days)) if identity else now)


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


def scores(db: Session, workspace_id: int, device_id: int | None = None) -> dict[int, dict[str, Any]]:
    """By device, the score of the last configuration: for everyone, unlike
    the configuration. To show only while the device's is read."""
    return {
        device: {"score": score, "grade": grade(score), "gaps": gaps, "read_at": iso(read_at)}
        for device, score, gaps, read_at in configurations.last_scores(db, workspace_id, device_id)
    }


def serialize(db: Session, device: models.NetworkDevice, now: datetime) -> dict[str, Any]:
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
        "api": over_api(device),
        "credential": {"id": credential.id, "name": credential.name, "username": credential.username} if credential else None,
        "host_key": {**key.to_dict(), "approved_at": iso(device.host_key_approved_at)} if key else None,
        "last_connected_at": iso(device.last_connected_at),
        "read_configuration": device.read_configuration,
        "configuration_score": (scores(db, device.workspace_id, device.id).get(device.id)
                                if device.read_configuration else None),
        "read_every_days": device.read_every_days,
        "next_read_at": iso(device.next_read_at) if device.read_every_days else None,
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
        # Kept when the identity is forgotten: it is the history of the place.
        "versions": [{
            "platform_label": Platform(v.platform).label,
            "version": v.version,
            "build": v.build,
            "serial_number": v.serial_number,
            "first_read_at": iso(v.first_read_at),
            "last_read_at": iso(v.last_read_at),
        } for v in _versions_of(db, device, VERSIONS_SHOWN)],
        "check": {
            "id": check.id,
            "status": check.status,
            "outcome": check.outcome,
            "detail": check.detail,
            "host_key": ({"type": check.host_key_type, "fingerprint": check.host_key_fingerprint}
                         if check.host_key_fingerprint else None),
            "server_banner": check.server_banner,
            "unattended": check.unattended,
            "configuration_problem": check.configuration_problem,
            "created_at": iso(check.created_at),
            "finished_at": iso(check.finished_at),
        } if check else None,
    }


# ── Probe side (through app.probes.gateway) ─────────────────────────────────

CredentialSource = Callable[[int, int], ScanCredential | None]  # (workspace, credential id)


def claim(db: Session, workspace_id: int, probe_id: int, now: datetime, credentials: CredentialSource,
          allowlist: str | None) -> DeviceCheckAssignment | None:
    """The client's oldest waiting test, now running on this probe; those
    someone waits for first. One whose credential cannot be used ends at
    once, and the next is tried."""
    waiting = [check_id for (check_id,) in db.query(models.DeviceCheck.id).filter(
        models.DeviceCheck.workspace_id == workspace_id, models.DeviceCheck.status == QUEUED,
        or_(models.DeviceCheck.created_at >= now - UNCLAIMED_AFTER,
            and_(models.DeviceCheck.unattended.is_(True), models.DeviceCheck.created_at >= now - UNCLAIMED_UNATTENDED_AFTER)),
    ).order_by(models.DeviceCheck.unattended, models.DeviceCheck.id).limit(5)]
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
                                     allowlist, key, credential, Vendor(device.vendor),
                                     read_configuration=device.read_configuration, api=over_api(device))
    return None


def own_running(db: Session, workspace_id: int, probe_id: int, check_id: int) -> models.DeviceCheck | None:
    return db.query(models.DeviceCheck).filter(
        models.DeviceCheck.id == check_id, models.DeviceCheck.workspace_id == workspace_id,
        models.DeviceCheck.probe_id == probe_id, models.DeviceCheck.status == RUNNING,
    ).first()


@dataclass(frozen=True)
class FinishedCheck:
    report: DeviceCheckReport
    # The scan of the version just read, saved and still to be queued.
    scan: models.ScanJob | None = None


def _version_scan(db: Session, check: models.DeviceCheck, device: models.NetworkDevice, now: datetime) -> models.ScanJob:
    target = db.get(models.AssetTarget, device.target_id)
    return models.ScanJob(
        workspace_id=device.workspace_id, target=target.target, asset_id=target.asset_id, profile_id=None,
        scan_type=ScanType.NETWORK_DEVICE.value, status="queued", created_at=now,
        created_by_user_id=check.created_by_user_id, meta_json=json.dumps({NETWORK_DEVICE_KEY: device.id}),
    )


def finish(db: Session, check: models.DeviceCheck, data: Any, now: datetime) -> FinishedCheck:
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
    scan = None
    if report.host_key is not None:
        check.host_key_type, check.host_key_fingerprint = report.host_key.type, report.host_key.fingerprint
    if report.outcome is Outcome.CONNECTED:
        device.last_connected_at = now
        if report.identity is not None:
            _keep_identity(db, device, report.identity, now)
            if device.read_every_days:
                device.next_read_at = now + timedelta(days=device.read_every_days)
            if device.read_configuration:  # may have been turned off since
                if report.configuration is not None:
                    configurations.keep(db, device, report.identity.platform, report.identity.version,
                                        report.configuration, now)
                else:
                    check.configuration_problem = report.configuration_problem or OLD_PROBE
            # Saved together: a page that sees the test done sees its scan.
            scan = _version_scan(db, check, device, now)
            db.add(scan)
    db.commit()
    return FinishedCheck(report, scan)
