"""
Network devices of the Assets: declare a target as one, test the connection
from the client's probe, approve its SSH host key, and, for administrators,
read its configurations (app.network_devices).
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.activity.record import changed, describe
from app.api.deps import get_db, require_role
from app.db import models
from app.network_devices import checks, configurations
from app.network_devices.commands import Platform
from app.network_devices.comparison import compare
from app.network_devices.domain import DEFAULT_SSH_PORT, DeviceKind, Vendor, device_host
from app.network_devices.hardening.model import by_severity, grade
from app.scan_jobs import network_scope
from app.scanner.target import InvalidTargetError, ScanType

# Under /assets, like the targets they are.
router = APIRouter(prefix="/assets", tags=["network-devices"])

_READERS = ("admin", "analyst", "viewer")
_EDITORS = ("admin", "analyst")
_ADMINS = ("admin",)


class DeviceBody(BaseModel):
    target: str = Field(min_length=1, max_length=512)
    vendor: Vendor
    kind: DeviceKind
    ssh_port: int = Field(default=DEFAULT_SSH_PORT, ge=1, le=65535)
    credential_id: int | None = None
    # Administrators only. Left out: unchanged.
    read_configuration: bool | None = None


class HostKeyBody(BaseModel):
    # The fingerprint the person read on screen.
    fingerprint: str = Field(min_length=1, max_length=64)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _asset(db: Session, workspace_id: int, asset_id: int) -> models.Asset:
    asset = db.query(models.Asset).filter(models.Asset.workspace_id == workspace_id, models.Asset.id == asset_id).first()
    if asset is None:
        raise HTTPException(404, "Asset not found")
    return asset


def _registered(db: Session, workspace_id: int, asset_id: int, target: str) -> models.AssetTarget | None:
    return db.query(models.AssetTarget).filter(
        models.AssetTarget.workspace_id == workspace_id, models.AssetTarget.asset_id == asset_id,
        models.AssetTarget.target == target,
    ).first()


def _device(db: Session, workspace_id: int, device_id: int) -> models.NetworkDevice:
    device = db.query(models.NetworkDevice).filter(
        models.NetworkDevice.workspace_id == workspace_id, models.NetworkDevice.id == device_id,
    ).first()
    if device is None:
        raise HTTPException(404, "Network device not found")
    return device


def _said(device: models.NetworkDevice | None, target: models.AssetTarget) -> dict:
    """What the activity log keeps of the settings."""
    if device is None:
        return {}
    return {"vendor": device.vendor, "kind": device.kind, "ssh_port": device.ssh_port, "credential_id": target.credential_id,
            "read_configuration": device.read_configuration}


@router.get("/{asset_id}/device")
def read_device(asset_id: int, target: str, user=Depends(require_role(*_READERS)), db: Session = Depends(get_db)):
    """The network device a target of the folder was declared as, or null,
    with the choices to declare one."""
    _asset(db, user["ws"], asset_id)
    registered = _registered(db, user["ws"], asset_id, target.strip())
    device = checks.device_of(db, registered.id) if registered else None
    return {
        "device": checks.serialize(db, device, _now()) if device else None,
        "vendors": [{"id": v.value, "label": v.label} for v in Vendor],
        "kinds": [{"id": k.value, "label": k.label} for k in DeviceKind],
    }


@router.put("/{asset_id}/device")
def declare_device(request: Request, asset_id: int, body: DeviceBody, user=Depends(require_role(*_EDITORS)),
                   db: Session = Depends(get_db)):
    ws, target = user["ws"], body.target.strip()
    describe(request, resource=target)
    asset = _asset(db, ws, asset_id)
    try:
        device_host(target)
    except InvalidTargetError:
        raise HTTPException(400, "A network device is a single machine: an IP address or a host name") from None
    if body.credential_id is not None and not db.query(models.Credential.id).filter(
        models.Credential.workspace_id == ws, models.Credential.id == body.credential_id,
    ).first():
        raise HTTPException(404, "Credential not found")
    registered = _registered(db, ws, asset_id, target)
    if registered is None:
        # A target only known from its scans gets registered with its settings.
        if not db.query(models.ScanJob.id).filter(
            models.ScanJob.workspace_id == ws, models.ScanJob.asset_id == asset_id, models.ScanJob.target == target,
        ).first():
            raise HTTPException(404, "Target not found in this asset")
        registered = models.AssetTarget(workspace_id=ws, asset_id=asset_id, target=target)
        db.add(registered)
        db.flush()
    known = checks.device_of(db, registered.id)
    reads = known.read_configuration if known else False
    if body.read_configuration not in (None, reads) and user["role"] not in _ADMINS:
        raise HTTPException(403, "Only an administrator of this client chooses whether configurations are read")
    before = _said(known, registered)
    device = checks.declare(db, registered, body.vendor, body.kind, body.ssh_port, body.credential_id, body.read_configuration)
    describe(request, resource_id=device.id, folder=asset.name, changes=changed(before, _said(device, registered)))
    db.commit()
    return checks.serialize(db, device, _now())


@router.get("/devices/{network_device_id}")
def get_device(network_device_id: int, user=Depends(require_role(*_READERS)), db: Session = Depends(get_db)):
    return checks.serialize(db, _device(db, user["ws"], network_device_id), _now())


@router.delete("/devices/{network_device_id}")
def remove_device(request: Request, network_device_id: int, user=Depends(require_role(*_EDITORS)),
                  db: Session = Depends(get_db)):
    """The target stays, with its scans and its credential."""
    device = _device(db, user["ws"], network_device_id)
    target = db.get(models.AssetTarget, device.target_id)
    describe(request, resource=target.target, **_said(device, target))
    checks.remove(db, device)
    db.commit()
    return {"ok": True}


@router.post("/devices/{network_device_id}/check", status_code=202)
def test_connection(request: Request, network_device_id: int, user=Depends(require_role(*_EDITORS)),
                    db: Session = Depends(get_db)):
    """Asks the client's probe to test the connection; read the result on
    ``GET /assets/devices/{id}``. A test in progress is returned as it is."""
    device = _device(db, user["ws"], network_device_id)
    target = db.get(models.AssetTarget, device.target_id)
    describe(request, resource=target.target)
    try:
        network_scope.check_scan(db, user["ws"], ScanType.INTERNAL.value, device_host(target.target), _now())
        checks.start_check(db, device, _now(), user.get("uid"))
    except network_scope.NetworkScanRefused as exc:
        raise HTTPException(409, exc.message) from None
    except checks.NoCredentialError as exc:
        raise HTTPException(400, str(exc)) from None
    return checks.serialize(db, device, _now())


@router.post("/devices/{network_device_id}/host-key")
def approve_host_key(request: Request, network_device_id: int, body: HostKeyBody, user=Depends(require_role(*_EDITORS)),
                     db: Session = Depends(get_db)):
    """Approves the host key the last test saw: from now on the probe signs
    in to this device, and stops if the key changes."""
    device = _device(db, user["ws"], network_device_id)
    target = db.get(models.AssetTarget, device.target_id)
    describe(request, resource=target.target)
    before = {"host_key": device.host_key_fingerprint}
    try:
        key = checks.approve_key(db, device, body.fingerprint, _now())
    except checks.KeyNotSeenError as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, changes=changed(before, {"host_key": key.fingerprint}))
    db.commit()
    return checks.serialize(db, device, _now())


# ── Configurations: administrators only ─────────────────────────────────────

def _configuration(db: Session, device: models.NetworkDevice, configuration_id: int) -> models.NetworkDeviceConfiguration:
    row = db.query(models.NetworkDeviceConfiguration).filter(
        models.NetworkDeviceConfiguration.device_id == device.id, models.NetworkDeviceConfiguration.id == configuration_id,
    ).first()
    if row is None:
        raise HTTPException(404, "Configuration not found")
    return row


def _summary(row: models.NetworkDeviceConfiguration) -> dict:
    return {
        "id": row.id, "platform_label": Platform(row.platform).label, "lines": row.line_count, "masked": row.masked_count,
        "score": row.score, "grade": grade(row.score) if row.score is not None else None,
        "first_read_at": checks.iso(row.first_read_at), "last_read_at": checks.iso(row.last_read_at),
    }


def _text(row: models.NetworkDeviceConfiguration) -> str:
    try:
        return configurations.text_of(row)
    except configurations.UnreadableConfiguration as exc:
        raise HTTPException(409, str(exc)) from None


@router.get("/devices/{network_device_id}/configurations")
def list_configurations(network_device_id: int, user=Depends(require_role(*_ADMINS)), db: Session = Depends(get_db)):
    """Those kept, the last one first, without their content."""
    return [_summary(row) for row in configurations.kept(db, _device(db, user["ws"], network_device_id))]


@router.get("/devices/{network_device_id}/configurations/{configuration_id}")
def read_configuration(request: Request, network_device_id: int, configuration_id: int,
                       user=Depends(require_role(*_ADMINS)), db: Session = Depends(get_db)):
    device = _device(db, user["ws"], network_device_id)
    row = _configuration(db, device, configuration_id)
    describe(request, resource=db.get(models.AssetTarget, device.target_id).target, read_at=checks.iso(row.last_read_at))
    return {**_summary(row), "text": _text(row)}


@router.get("/devices/{network_device_id}/configurations/{configuration_id}/assessment")
def assess_configuration(request: Request, network_device_id: int, configuration_id: int,
                         user=Depends(require_role(*_ADMINS)), db: Session = Depends(get_db)):
    """Each rule with its answer and where it fails, against today's rules."""
    device = _device(db, user["ws"], network_device_id)
    row = _configuration(db, device, configuration_id)
    describe(request, resource=db.get(models.AssetTarget, device.target_id).target, read_at=checks.iso(row.last_read_at))
    try:
        assessment = configurations.assess_kept(row)
    except configurations.UnreadableConfiguration as exc:
        raise HTTPException(409, str(exc)) from None
    return {
        "score": assessment.score, "grade": grade(assessment.score) if assessment.score is not None else None,
        "checks": [{
            "id": c.rule.id, "name": c.rule.name, "gap": c.rule.gap, "severity": c.rule.severity, "why": c.rule.why,
            "fix": c.rule.fix, "status": c.answer.status.value, "places": c.answer.places, "reason": c.answer.reason,
        } for c in by_severity(assessment.checks)],
    }


@router.get("/devices/{network_device_id}/configurations/{configuration_id}/changes")
def configuration_changes(request: Request, network_device_id: int, configuration_id: int, since: int,
                          user=Depends(require_role(*_ADMINS)), db: Session = Depends(get_db)):
    """What changed in this configuration since another one of the device."""
    device = _device(db, user["ws"], network_device_id)
    row, former = _configuration(db, device, configuration_id), _configuration(db, device, since)
    describe(request, resource=db.get(models.AssetTarget, device.target_id).target,
             read_at=checks.iso(row.last_read_at), since=checks.iso(former.last_read_at))
    return compare(_text(former), _text(row)).to_dict()
