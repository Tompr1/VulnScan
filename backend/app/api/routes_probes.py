"""
Administration of the scan probes by a global admin (Root): create a probe
for a client and hand its enrollment token to whoever installs the VM,
renew or revoke it, choose which of a client's scans run on its probe, and
set the networks the client's internal scans may reach.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.activity.record import changed, describe, some
from app.api.deps import get_db, require_global_admin
from app.core.config import settings
from app.core.workspace_settings import client_allowlist, set_client_allowlist
from app.db import models
from app.probes import events, updates
from app.probes.placement import (
    DELEGABLE_SCAN_TYPES, PROBE, PROBE_ONLY_SCAN_TYPES, NotDelegableError, probe_execution_is_default, probe_scan_types,
    set_probe_scan_types,
)
from app.probes.registry import Enrollment, ProbeRegistry, ProbeStateError, display_status
from app.scan_jobs.outcome import JobStatus
from app.scanner.allowlist import parse_entries

router = APIRouter(prefix="/probes", tags=["probes"], dependencies=[Depends(require_global_admin)])


class ProbeCreateBody(BaseModel):
    workspace_id: int
    name: str = Field(min_length=1, max_length=255)


class ExecutionBody(BaseModel):
    scan_types: list[str]


class AllowlistBody(BaseModel):
    # Comma-separated; empty goes back to the platform default.
    allowlist: str = Field(default="", max_length=4000)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _registry(db: Session) -> ProbeRegistry:
    return ProbeRegistry(db, timedelta(hours=settings.PROBE_ENROLLMENT_TTL_HOURS))


@router.get("")
def list_probes(db: Session = Depends(get_db)):
    now = _now()
    clients = db.query(models.Workspace).order_by(models.Workspace.name).all()
    names = {client.id: client.name for client in clients}
    running = dict(
        db.query(models.ScanJob.probe_id, func.count(models.ScanJob.id))
        .filter(models.ScanJob.status == JobStatus.RUNNING.value, models.ScanJob.probe_id.isnot(None))
        .group_by(models.ScanJob.probe_id)
    )
    waiting = dict(
        db.query(models.ScanJob.workspace_id, func.count(models.ScanJob.id))
        .filter(models.ScanJob.status == JobStatus.QUEUED.value, models.ScanJob.runs_on == PROBE)
        .group_by(models.ScanJob.workspace_id)
    )
    probes = db.query(models.Probe).order_by(models.Probe.workspace_id, models.Probe.name).all()
    return {
        "probes": [_probe(p, names, now, running.get(p.id, 0)) for p in probes],
        "clients": [
            {
                "id": client.id,
                "name": client.name,
                "probe_scan_types": probe_scan_types(db, client.id),
                # Not chosen by Root yet: the default list (internal + API
                # with an active probe, nothing without).
                "probe_scan_types_default": probe_execution_is_default(db, client.id),
                "waiting_jobs": waiting.get(client.id, 0),
                # The networks its internal scans may reach; None: the
                # platform default below.
                "allowlist": client_allowlist(db, client.id),
            }
            for client in clients
        ],
        "delegable_scan_types": [t.value for t in DELEGABLE_SCAN_TYPES],
        "probe_only_scan_types": [t.value for t in PROBE_ONLY_SCAN_TYPES],
        "default_allowlist": parse_entries(settings.ALLOWLIST) if _parses(settings.ALLOWLIST) else [],
        "desired_image": settings.PROBE_IMAGE.strip() or None,
        "platform_build": _platform_build(),
    }


@router.get("/updates")
def check_for_updates(db: Session = Depends(get_db)):
    """"Check for updates": the platform's commit, and for each enrolled
    probe whether its code is the same. Nothing leaves the platform: probes
    report their build each time they call."""
    platform = _platform_build()
    probes = (
        db.query(models.Probe)
        .filter(models.Probe.status == "active")
        .order_by(models.Probe.workspace_id, models.Probe.name)
        .all()
    )
    rows = [
        {"id": p.id, "name": p.name, "build": p.build, "code_status": updates.code_status(p, platform),
         "update_status": p.update_status, "update_detail": p.update_detail}
        for p in probes
    ]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["code_status"]] = counts.get(row["code_status"], 0) + 1
    return {"platform_build": platform, "checked_at": _iso(_now()), "probes": rows, "counts": counts}


@router.post("/update-all")
def update_all(request: Request, db: Session = Depends(get_db)):
    """Asks every enrolled probe whose code differs from the platform's to
    update. Appliances and probes that cannot be asked are left out."""
    platform = _platform_build()
    requested, names = [], []
    for probe in db.query(models.Probe).filter(models.Probe.status == "active").all():
        if updates.code_status(probe, platform) == updates.OUTDATED:
            updates.request_update(db, probe, platform, _now())
            requested.append(probe.id)
            names.append(probe.name)
    describe(request, probes=some(names), version=platform)
    return {"requested": requested, "platform_build": platform}


@router.post("/{probe_id}/update")
def update_probe(request: Request, probe_id: int, db: Session = Depends(get_db)):
    """Asks this probe's updater to move it to the platform's commit."""
    probe = _get(db, probe_id)
    _name(request, db, probe)
    try:
        updates.request_update(db, probe, _platform_build(), _now())
    except updates.UpdateNotPossible as exc:
        raise HTTPException(409, str(exc)) from None
    client = db.get(models.Workspace, probe.workspace_id)
    return _probe(probe, {probe.workspace_id: client.name if client else ""}, _now(), 0)


@router.post("", status_code=201)
def create_probe(request: Request, body: ProbeCreateBody, db: Session = Depends(get_db)):
    client = db.get(models.Workspace, body.workspace_id)
    if client is None:
        raise HTTPException(404, "Client not found")
    describe(request, resource=body.name.strip(), client=client.name)
    enrollment = _registry(db).create(client.id, body.name.strip(), _now())
    probe = db.get(models.Probe, enrollment.probe_id)
    describe(request, resource_id=probe.id)
    return {**_probe(probe, {client.id: client.name}, _now(), 0), "enrollment": _enrollment(enrollment)}


@router.post("/{probe_id}/enrollment")
def renew_enrollment(request: Request, probe_id: int, db: Session = Depends(get_db)):
    """A new one-time token, e.g. for a reinstalled VM: once used, the
    probe's previous secret no longer works."""
    probe = _get(db, probe_id)
    _name(request, db, probe)
    try:
        return _enrollment(_registry(db).new_enrollment(probe, _now()))
    except ProbeStateError as exc:
        raise HTTPException(409, str(exc)) from None


@router.post("/{probe_id}/revoke")
def revoke_probe(request: Request, probe_id: int, db: Session = Depends(get_db)):
    probe = _get(db, probe_id)
    _name(request, db, probe)
    _registry(db).revoke(probe, _now())
    _close_discoveries(db, probe, f"The probe {probe.name} was revoked")
    client = db.get(models.Workspace, probe.workspace_id)
    return _probe(probe, {probe.workspace_id: client.name if client else ""}, _now(), 0)


@router.delete("/{probe_id}")
def delete_probe(request: Request, probe_id: int, db: Session = Depends(get_db)):
    probe = _get(db, probe_id)
    _name(request, db, probe)
    _close_discoveries(db, probe, f"The probe {probe.name} was deleted")
    db.query(models.ScanJob).filter(models.ScanJob.probe_id == probe.id).update({"probe_id": None})
    db.query(models.DiscoveryJob).filter(models.DiscoveryJob.probe_id == probe.id).update({"probe_id": None})
    db.delete(probe)
    db.commit()
    return {"deleted": probe_id}


@router.get("/{probe_id}/events")
def probe_events(probe_id: int, limit: int = Query(default=200, ge=1, le=1000), db: Session = Depends(get_db)):
    """The probe's history, newest first."""
    _get(db, probe_id)
    return [
        {"id": e.id, "kind": e.kind, "job_id": e.job_id, "detail": e.detail, "at": _iso(e.at)}
        for e in events.history(db, probe_id, limit)
    ]


@router.put("/clients/{workspace_id}/execution")
def set_client_execution(request: Request, workspace_id: int, body: ExecutionBody, db: Session = Depends(get_db)):
    """The scan types of this client that run on its probe; the others run
    on the platform. Applies to jobs queued from now on."""
    client = db.get(models.Workspace, workspace_id)
    if client is None:
        raise HTTPException(404, "Client not found")
    before = probe_scan_types(db, workspace_id)
    describe(request, resource=client.name, changes=changed({"on_its_probe": before}, {"on_its_probe": body.scan_types}))
    try:
        chosen = set_probe_scan_types(db, workspace_id, body.scan_types)
    except NotDelegableError as exc:
        raise HTTPException(422, str(exc)) from None
    describe(request, changes=changed({"on_its_probe": before}, {"on_its_probe": chosen}))
    return {"workspace_id": workspace_id, "probe_scan_types": chosen, "probe_scan_types_default": False}


@router.put("/clients/{workspace_id}/allowlist")
def set_client_networks(request: Request, workspace_id: int, body: AllowlistBody, db: Session = Depends(get_db)):
    """The networks this client's internal scans may reach, checked when a
    scan is launched and again by the probe. Applies from the next scan."""
    client = db.get(models.Workspace, workspace_id)
    if client is None:
        raise HTTPException(404, "Client not found")
    describe(request, resource=client.name)
    try:
        entries = parse_entries(body.allowlist)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    # None: the platform default applies.
    describe(request, changes=changed({"networks": client_allowlist(db, workspace_id)}, {"networks": entries or None}))
    set_client_allowlist(db, workspace_id, entries or None)
    return {"workspace_id": workspace_id, "allowlist": entries or None}


def _parses(raw: str) -> bool:
    try:
        parse_entries(raw)
        return True
    except ValueError:
        return False


def _close_discoveries(db: Session, probe: models.Probe, reason: str) -> None:
    """The probe's running discoveries can no longer report: close them,
    keeping the hosts it already sent."""
    db.query(models.DiscoveryJob).filter(
        models.DiscoveryJob.probe_id == probe.id, models.DiscoveryJob.status == "running",
    ).update({"status": "failed", "error": f"{reason} during the discovery. The hosts found so far are kept.",
              "finished_at": _now()})
    db.commit()


def _get(db: Session, probe_id: int) -> models.Probe:
    probe = db.get(models.Probe, probe_id)
    if probe is None:
        raise HTTPException(404, "Probe not found")
    return probe


def _name(request: Request, db: Session, probe: models.Probe) -> None:
    """Name the probe and its client in the activity log."""
    client = db.get(models.Workspace, probe.workspace_id)
    describe(request, resource=probe.name, client=client.name if client else "")


def _probe(probe: models.Probe, client_names: dict[int, str], now: datetime, running_jobs: int) -> dict:
    return {
        "id": probe.id,
        "workspace_id": probe.workspace_id,
        "client_name": client_names.get(probe.workspace_id, ""),
        "name": probe.name,
        "status": display_status(probe, now, settings.PROBE_ONLINE_SECONDS),
        "hostname": probe.hostname,
        "version": probe.version,
        "last_seen_at": _iso(probe.last_seen_at),
        "last_seen_ip": probe.last_seen_ip,
        "enrolled_at": _iso(probe.enrolled_at),
        "enrollment_expires_at": _iso(probe.enrollment_expires_at),
        "created_at": _iso(probe.created_at),
        "running_jobs": running_jobs,
        "image": probe.image,
        "appliance_version": probe.appliance_version,
        "image_status": image_status(probe.image, settings.PROBE_IMAGE.strip() or None),
        "offline_since": _iso(probe.offline_since),
        # Code of a probe installed from the source, next to the platform's.
        "build": probe.build,
        "code_status": updates.code_status(probe, _platform_build()),
        "update_status": probe.update_status,
        "update_target": probe.update_target,
        "update_detail": probe.update_detail,
        "update_requested_at": _iso(probe.update_requested_at),
        "update_finished_at": _iso(probe.update_finished_at),
    }


def _platform_build() -> str | None:
    return updates.platform_build(settings.PLATFORM_BUILD, settings.PLATFORM_BUILD_FILE)


def image_status(running: str | None, desired: str | None) -> str:
    """current: runs the image the platform asks for; update_pending: it
    should move to another one (its updater does within the hour, if it
    trusts it); unknown: it does not say; unmanaged: no image is asked."""
    if not desired:
        return "unmanaged"
    if not running:
        return "unknown"
    return "current" if running == desired else "update_pending"


def _enrollment(enrollment: Enrollment) -> dict:
    return {"token": enrollment.token, "expires_at": _iso(enrollment.expires_at)}


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()
