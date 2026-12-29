"""
/inventory — where devices come from (Intune connections, the client's
osquery agents) and the device inventory.

Secrets are write-only: stored encrypted, never returned. The osquery
connection comes with the osquery settings (/osquery): only its sync
frequency is changed here.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.activity.record import FAILED, changed, describe
from app.api.deps import get_db, require_role
from app.api.schemas.inventory import AlertSettingsRequest, CreateIntuneConnectionRequest, UpdateIntuneConnectionRequest
from app.core.crypto import encrypt_str
from app.core.job_queue import QueueUnavailableError, ScanJobQueue, get_job_queue
from app.core.workspace_settings import INVENTORY_ALERTS_KEY, get_workspace_setting, set_workspace_setting
from app.db import models
from app.db.session import SessionLocal
from app.identity.collector import DirectorySourceFactory, entra_directory_source
from app.inventory.alerts import AlertSettings
from app.inventory.collector import SourceFactory, credentials_of, interactive_intune_source
from app.inventory.domain import Platform
from app.inventory.intune.graph_client import GraphError
from app.inventory.repository import SqlInventoryReadModel
from app.inventory.source import INTUNE, OSQUERY
from app.scan_jobs.submission import ScanJobSubmission

logger = logging.getLogger("v0cday.inventory")

router = APIRouter(prefix="/inventory", tags=["inventory"])

OSQUERY_MANAGED = "The osquery agents are managed in Settings > osquery agents"


def get_inventory_source_factory() -> SourceFactory:
    return interactive_intune_source


def get_directory_source_factory() -> DirectorySourceFactory:
    return entra_directory_source


def get_inventory_read_model() -> SqlInventoryReadModel:
    return SqlInventoryReadModel(SessionLocal)


# ─── Connections ───────────────────────────────────────────────────────────────

@router.get("/connections")
def list_connections(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    rows = (
        db.query(models.InventoryConnection)
        .filter(models.InventoryConnection.workspace_id == user["ws"])
        .order_by(models.InventoryConnection.name)
    )
    return [_public(row) for row in rows]


@router.post("/connections", status_code=201)
def create_connection(
    request: Request,
    body: CreateIntuneConnectionRequest,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    describe(request, resource=body.name)
    row = models.InventoryConnection(
        workspace_id=user["ws"],
        provider=INTUNE,
        name=body.name,
        tenant_id=str(body.tenant_id),
        client_id=str(body.client_id),
        client_secret_enc=encrypt_str(body.client_secret.get_secret_value()),
        sync_frequency=body.sync_frequency,
        collect_identities=body.collect_identities,
        check_leaks=body.check_leaks,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    describe(request, resource_id=row.id, **_said(row))
    logger.info("Inventory connection #%d created (%s)", row.id, row.name)
    return _public(row)


@router.put("/connections/{connection_id}")
def update_connection(
    request: Request,
    connection_id: int,
    body: UpdateIntuneConnectionRequest,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    row = _connection_or_404(db, user["ws"], connection_id)
    before = _said(row)
    describe(request, resource=row.name)
    if row.provider == OSQUERY and body.model_fields_set - {"sync_frequency"}:
        raise HTTPException(409, OSQUERY_MANAGED)
    changes = body.model_dump(exclude_unset=True, exclude={"client_secret"})
    for field_name, value in changes.items():
        setattr(row, field_name, str(value) if field_name in ("tenant_id", "client_id") else value)
    if body.client_secret is not None:
        row.client_secret_enc = encrypt_str(body.client_secret.get_secret_value())
    describe(request, changes=changed(before, _said(row)), replaced=["client_secret"] if body.client_secret is not None else [])
    db.commit()
    db.refresh(row)
    return _public(row)


@router.delete("/connections/{connection_id}")
def delete_connection(request: Request, connection_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    row = _connection_or_404(db, user["ws"], connection_id)
    if row.provider == OSQUERY:
        raise HTTPException(409, OSQUERY_MANAGED)
    devices = db.query(models.InventoryDevice.id).filter(models.InventoryDevice.connection_id == row.id)
    # Findings stay (job history) but lose their device link.
    db.query(models.Finding).filter(models.Finding.device_id.in_(devices)).update(
        {models.Finding.device_id: None}, synchronize_session=False
    )
    db.query(models.InventoryAuditRun).filter(models.InventoryAuditRun.connection_id == row.id).delete(synchronize_session=False)
    db.query(models.InventoryDeviceChange).filter(models.InventoryDeviceChange.device_id.in_(devices)).delete(synchronize_session=False)
    db.query(models.InventoryDeviceApp).filter(models.InventoryDeviceApp.device_id.in_(devices)).delete(synchronize_session=False)
    # (SQLite does not apply ON DELETE SET NULL.)
    db.query(models.InventoryDevice).filter(models.InventoryDevice.merged_into_id.in_(devices)).update(
        {models.InventoryDevice.merged_into_id: None}, synchronize_session=False
    )
    removed = db.query(models.InventoryDevice).filter(models.InventoryDevice.connection_id == row.id).delete(synchronize_session=False)
    accounts = db.query(models.DirectoryAccount.id).filter(models.DirectoryAccount.connection_id == row.id)
    db.query(models.Finding).filter(models.Finding.directory_account_id.in_(accounts)).update(
        {models.Finding.directory_account_id: None}, synchronize_session=False
    )
    db.query(models.DirectoryAccountChange).filter(models.DirectoryAccountChange.account_id.in_(accounts)).delete(
        synchronize_session=False
    )
    db.query(models.LeakExposure).filter(models.LeakExposure.connection_id == row.id).delete(synchronize_session=False)
    db.query(models.CredentialRiskDetection).filter(models.CredentialRiskDetection.connection_id == row.id).delete(
        synchronize_session=False
    )
    removed_accounts = db.query(models.DirectoryAccount).filter(models.DirectoryAccount.connection_id == row.id).delete(
        synchronize_session=False
    )
    describe(request, resource=row.name, **_said(row), deleted_devices=removed, deleted_accounts=removed_accounts)
    db.delete(row)
    db.commit()
    return {"ok": True, "deleted_devices": removed, "deleted_accounts": removed_accounts}


@router.post("/connections/{connection_id}/test")
def test_connection(
    request: Request,
    connection_id: int,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
    source_factory: SourceFactory = Depends(get_inventory_source_factory),
    directory_factory: DirectorySourceFactory = Depends(get_directory_source_factory),
):
    """Checks the credentials and the Graph permission with one cheap call;
    when directory accounts are collected, also lists which of their data
    the application can read (each optional one names what to grant)."""
    row = _connection_or_404(db, user["ws"], connection_id)
    describe(request, resource=row.name)
    if row.provider == OSQUERY:
        raise HTTPException(409, OSQUERY_MANAGED)
    credentials = credentials_of(row)
    try:
        source_factory(credentials).check_access()
    except GraphError as exc:
        raise HTTPException(400, str(exc))
    if not row.collect_identities:
        return {"ok": True, "message": "Connected to Microsoft Intune"}
    checks = directory_factory(credentials).check_access()
    missing = [c for c in checks if not c.ok]
    if missing:
        describe(request, unreadable=[c.name for c in missing])
    if any(c.required for c in missing):
        describe(request, outcome=FAILED)
        message = "Connected to Microsoft Intune, but the directory accounts cannot be read"
    elif missing:
        message = f"Connected to Microsoft Intune and Entra ID; {len(missing)} optional data cannot be read"
    else:
        message = "Connected to Microsoft Intune and Entra ID"
    return {
        "ok": not any(c.required for c in missing),
        "message": message,
        "directory_checks": [{"name": c.name, "ok": c.ok, "required": c.required, "detail": c.detail} for c in checks],
    }


@router.post("/connections/{connection_id}/sync", status_code=202)
def sync_connection(
    request: Request,
    connection_id: int,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
    queue: ScanJobQueue = Depends(get_job_queue),
):
    row = _connection_or_404(db, user["ws"], connection_id)
    describe(request, resource=row.name)
    try:
        job = ScanJobSubmission(db, queue).submit_inventory(row, user.get("uid"), datetime.now(timezone.utc))
    except QueueUnavailableError as exc:
        raise HTTPException(503, f"Could not enqueue inventory sync: {exc}")
    describe(request, scan=job.id)
    return {"job_id": job.id, "status": job.status}


# ─── Alerts ────────────────────────────────────────────────────────────────────

@router.get("/alert-settings")
def get_alert_settings(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    """Threshold of the alerts on new device issues (channels are chosen in
    the notification preferences: device_vulnerability, device_os_issue,
    device_software_issue, cisa_kev_match)."""
    return AlertSettings.from_stored(get_workspace_setting(db, user["ws"], INVENTORY_ALERTS_KEY, {})).to_stored()


@router.put("/alert-settings")
def put_alert_settings(request: Request, body: AlertSettingsRequest, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    settings = AlertSettings.from_stored(body.model_dump())
    before = AlertSettings.from_stored(get_workspace_setting(db, user["ws"], INVENTORY_ALERTS_KEY, {}))
    describe(request, changes=changed(before.to_stored(), settings.to_stored()))
    set_workspace_setting(db, user["ws"], INVENTORY_ALERTS_KEY, settings.to_stored())
    return settings.to_stored()


# ─── Devices ───────────────────────────────────────────────────────────────────

@router.get("/devices")
def list_devices(
    platform: Platform | None = Query(default=None),
    q: str | None = Query(default=None, max_length=100),
    user=Depends(require_role("admin", "analyst", "viewer")),
    read_model: SqlInventoryReadModel = Depends(get_inventory_read_model),
):
    return read_model.list_devices(user["ws"], platform.value if platform else None, (q or "").strip() or None)


@router.get("/devices/{device_id}")
def device_detail(
    request: Request,
    device_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    read_model: SqlInventoryReadModel = Depends(get_inventory_read_model),
):
    """Everything known about one device: the target of alert deep links."""
    device = read_model.device_detail(user["ws"], device_id)
    if device is None:
        raise HTTPException(404, "device not found")
    describe(request, resource=device["name"], user=device["user_principal_name"])
    return device


def _said(row: models.InventoryConnection) -> dict[str, Any]:
    """What the activity log says of a connection: never its secret."""
    return {
        "name": row.name, "tenant_id": row.tenant_id, "application_id": row.client_id, "sync_frequency": row.sync_frequency,
        "collect_identities": row.collect_identities, "check_leaks": row.check_leaks,
    }


def _connection_or_404(db: Session, workspace_id: int, connection_id: int) -> models.InventoryConnection:
    row = (
        db.query(models.InventoryConnection)
        .filter(models.InventoryConnection.workspace_id == workspace_id, models.InventoryConnection.id == connection_id)
        .first()
    )
    if row is None:
        raise HTTPException(404, "inventory connection not found")
    return row


def _public(row: models.InventoryConnection) -> dict[str, Any]:
    return {
        "id": row.id,
        "provider": row.provider,
        "name": row.name,
        "tenant_id": row.tenant_id,
        "client_id": row.client_id,
        "has_client_secret": bool(row.client_secret_enc),
        "sync_frequency": row.sync_frequency,
        "enabled": row.enabled,
        "last_sync_at": row.last_sync_at.isoformat() if row.last_sync_at else None,
        "last_sync_status": row.last_sync_status,
        "last_sync_message": row.last_sync_message,
        "collect_identities": bool(row.collect_identities),
        "identity_sync_at": row.identity_sync_at.isoformat() if row.identity_sync_at else None,
        "identity_sync_status": row.identity_sync_status,
        "identity_sync_message": row.identity_sync_message,
        "check_leaks": bool(row.check_leaks),
        "leak_check_at": row.leak_check_at.isoformat() if row.leak_check_at else None,
        "leak_check_status": row.leak_check_status,
        "leak_check_message": row.leak_check_message,
        "entra_p2": row.entra_p2,
        "protection_check_at": row.protection_check_at.isoformat() if row.protection_check_at else None,
        "protection_check_status": row.protection_check_status,
        "protection_check_message": row.protection_check_message,
    }
