"""
/osquery — a client's osquery set-up and the devices that enrolled.

The enrollment secret is only returned by its own route, to an
administrator, and that reading is recorded in the activity log. So is every
download of an installer (it holds the secret): by an administrator, or by
whoever holds a temporary download link (/osquery/shared/…, no account; the
token travels in the body, never in a URL the servers log). Devices
talk to the agent gateway (app.osquery.gateway_app), not to these routes;
what they sent is read here (GET /osquery/nodes/{id}).
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.activity.record import acting_link, changed, describe
from app.api.deps import get_db, require_role
from app.core.config import settings
from app.core.crypto import decrypt_str, encrypt_str
from app.core.net import client_ip
from app.db import models
from app.inventory.osquery.source import unlisted_devices
from app.osquery import collection, trash
from app.osquery.administration import (
    DecisionNotAllowed, LinkNotFound, NodeNotFound, OsqueryAdministration, OsqueryNotEnabled,
)
from app.osquery.bundle import AgentAddress
from app.osquery.distribution import Installer, NoPublicAddress, build_installer, build_uninstaller, server_ca
from app.osquery.limits import SlidingWindow
from app.osquery.packages import DEFAULT_VERSION, PLATFORMS, RELEASES, VERSIONS, PackageStore, PackageUnavailable, UnknownPackage
from app.osquery.enrollment import NodeStatus
from app.osquery.rollout import NotAllowed, in_progress, program_silent
from app.osquery.rollout import Device as RolloutDevice
from app.osquery.setup import UNINSTALLERS, SetupUnavailable, available, extension_of
from app.osquery.updates import AgentState, agent_state, new_release

router = APIRouter(prefix="/osquery", tags=["osquery"])

AGENT_PATH = "/agent"


class SettingsBody(BaseModel):
    enabled: bool | None = None
    require_approval: bool | None = None
    osquery_version: str | None = Field(default=None, max_length=16)
    # Days without news after which a device leaves the inventory.
    silent_days: int | None = Field(default=None, ge=1, le=365)
    # Devices behind osquery_version update themselves.
    auto_update: bool | None = None


class LinkBody(BaseModel):
    # Who it is for ("IT provider", a name): shown in the list and the log.
    label: str = Field(default="", max_length=120)
    hours: int = Field(default=72, ge=1, le=168)


class SharedBody(BaseModel):
    token: str = Field(min_length=1, max_length=256)
    platform: str | None = Field(default=None, max_length=32)
    # "setup": a single file opened with a double-click; "archive": the package, the settings and the scripts.
    form: Literal["setup", "archive"] = "archive"


class SharedUninstallerBody(BaseModel):
    token: str = Field(min_length=1, max_length=256)
    platform: str = Field(max_length=32)
    form: Literal["setup", "script"] = "setup"


_stores: dict[tuple[str, str], PackageStore] = {}
# Wrong tokens from one address: 30 per 10 minutes.
shared_failures = SlidingWindow(30, 600, time.monotonic)


def package_store() -> PackageStore:
    key = (settings.OSQUERY_PACKAGE_DIR, settings.OSQUERY_PACKAGE_BASE_URL)
    if key not in _stores:
        _stores[key] = PackageStore(*key)
    return _stores[key]


class PilotBody(BaseModel):
    pilot: bool


class RotateBody(BaseModel):
    # How long the current secret is still accepted (installers not yet redeployed).
    grace_hours: int = Field(default=24, ge=0, le=168)


def _administration(db: Session) -> OsqueryAdministration:
    return OsqueryAdministration(db, lambda: datetime.now(timezone.utc), encrypt_str, decrypt_str)


# ─── Settings ─────────────────────────────────────────────────────────────────

@router.get("/settings")
def get_settings(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    administration = _administration(db)
    return _settings(administration, user["ws"], administration.settings_of(user["ws"]))


@router.put("/settings")
def put_settings(request: Request, body: SettingsBody, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    administration = _administration(db)
    current = administration.settings_of(user["ws"])
    before = _said(current)
    try:
        row = administration.configure(user["ws"], enabled=body.enabled, require_approval=body.require_approval,
                                       osquery_version=body.osquery_version, silent_days=body.silent_days,
                                       auto_update=body.auto_update)
    except OsqueryNotEnabled as exc:
        raise HTTPException(409, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    describe(request, changes=changed(before, _said(row)))
    return _settings(administration, user["ws"], row)


@router.get("/settings/enroll-secret")
def get_enroll_secret(user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """The secret devices enroll with: whoever holds it can add devices to
    this client (it cannot read anything)."""
    try:
        secret = _administration(db).enroll_secret(user["ws"])
    except OsqueryNotEnabled as exc:
        raise HTTPException(404, str(exc)) from None
    return {"enroll_secret": secret}


@router.post("/settings/rotate-secret")
def rotate_secret(request: Request, body: RotateBody, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    administration = _administration(db)
    try:
        row = administration.rotate_secret(user["ws"], timedelta(hours=body.grace_hours))
    except OsqueryNotEnabled as exc:
        raise HTTPException(404, str(exc)) from None
    describe(request, grace_hours=body.grace_hours, replaced=["enroll_secret"])
    return _settings(administration, user["ws"], row)


# ─── Installers ───────────────────────────────────────────────────────────────

@router.get("/installers/{platform}")
def download_installer(platform: str, request: Request, form: Literal["setup", "archive"] = Query(default="archive"),
                       user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """The client's installer for one platform (it holds the enrollment secret)."""
    administration = _administration(db)
    row = administration.settings_of(user["ws"])
    if row is None:
        raise HTTPException(409, "osquery is not turned on for this client")
    return _installer(request, administration, row, platform, form)


@router.get("/uninstallers/{platform}")
def download_uninstaller(platform: str, request: Request, form: Literal["setup", "script"] = Query(default="setup"),
                         user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """What removes osquery from the client's machines; still given once the
    client turned osquery off. It holds no secret."""
    row = _administration(db).settings_of(user["ws"])
    if row is None:
        raise HTTPException(409, "osquery is not turned on for this client")
    return _uninstaller(request, db, row, platform, form)


@router.get("/links")
def list_links(user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    return [_link(link, now) for link in _administration(db).links(user["ws"])]


@router.post("/links")
def create_link(request: Request, body: LinkBody, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """A temporary link to the installers for someone without an account.
    Its address (holding the token) is returned this once."""
    try:
        link, token = _administration(db).create_link(user["ws"], body.label, timedelta(hours=body.hours), user.get("uid"))
    except OsqueryNotEnabled as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, resource=link.label or f"link {link.id}", resource_id=link.id, hours=body.hours)
    base = settings.public_url
    return {**_link(link, datetime.now(timezone.utc)), "url": f"{base}/#/osquery-download/{token}" if base else None,
            "token": token}


@router.delete("/links/{link_id}")
def revoke_link(request: Request, link_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    try:
        link = _administration(db).revoke_link(user["ws"], link_id)
    except LinkNotFound:
        raise HTTPException(404, "download link not found") from None
    describe(request, resource=link.label or f"link {link.id}")
    return _link(link, datetime.now(timezone.utc))


# Whoever holds a download link: no account, the token in the body.

@router.post("/shared/info")
def shared_info(request: Request, body: SharedBody, db: Session = Depends(get_db)):
    administration = _administration(db)
    link, row = _shared(request, administration, body.token)
    client = db.get(models.Workspace, row.workspace_id)
    return {
        "client": client.name if client else "",
        "label": link.label,
        "expires_at": _iso(link.expires_at),
        "osquery_version": administration.version_of(row),
        "platforms": _platforms(administration.version_of(row)),
        "uninstallers": _uninstallers(),
    }


@router.post("/shared/installer")
def shared_installer(request: Request, body: SharedBody, db: Session = Depends(get_db)):
    administration = _administration(db)
    link, row = _shared(request, administration, body.token)
    acting_link(request, link.label or f"#{link.id}", row.workspace_id)
    response = _installer(request, administration, row, body.platform or "", body.form)
    administration.link_used(link)
    return response


@router.post("/shared/uninstaller")
def shared_uninstaller(request: Request, body: SharedUninstallerBody, db: Session = Depends(get_db)):
    link, row = _shared(request, _administration(db), body.token)
    acting_link(request, link.label or f"#{link.id}", row.workspace_id)
    return _uninstaller(request, db, row, body.platform, body.form)


def _shared(request: Request, administration: OsqueryAdministration, token: str):
    ip = client_ip(request)
    if shared_failures.exceeded(ip):
        raise HTTPException(429, "Too many attempts, try again later")
    found = administration.resolve_link(token)
    if found is None:
        shared_failures.allow(ip)
        raise HTTPException(404, "This link does not exist, has expired or was revoked")
    return found


def _installer(request: Request, administration: OsqueryAdministration, row: models.OsquerySettings, platform: str, form: str):
    if not row.enabled:
        raise HTTPException(409, "Enrollment is off for this client")
    version = administration.version_of(row)
    client = administration._db.get(models.Workspace, row.workspace_id)
    try:
        installer = build_installer(
            store=package_store(), platform_id=platform, version=version, client=client.name if client else "client",
            address=_agent_address(row), form=form,
            secret=administration.enroll_secret(row.workspace_id), ca_file=settings.OSQUERY_SERVER_CA_FILE,
            work_dir=_work_dir(),
        )
    except UnknownPackage:
        raise HTTPException(404, f"No installer for {platform}") from None
    except NoPublicAddress as exc:
        raise HTTPException(409, str(exc)) from None
    except PackageUnavailable as exc:
        raise HTTPException(502, str(exc)) from None
    except SetupUnavailable as exc:
        raise HTTPException(503, str(exc)) from None
    describe(request, resource=installer.filename, resource_id=platform, version=version)
    return _sent(installer)


def _uninstaller(request: Request, db: Session, row: models.OsquerySettings, platform: str, form: str):
    client = db.get(models.Workspace, row.workspace_id)
    try:
        uninstaller = build_uninstaller(uninstaller_id=platform, client=client.name if client else "client",
                                        address=_agent_address(row), work_dir=_work_dir(), form=form)
    except UnknownPackage:
        raise HTTPException(404, f"No uninstaller for {platform}") from None
    except NoPublicAddress as exc:
        raise HTTPException(409, str(exc)) from None
    except SetupUnavailable as exc:
        raise HTTPException(503, str(exc)) from None
    describe(request, resource=uninstaller.filename, resource_id=platform)
    return _sent(uninstaller)


def _sent(file: Installer) -> FileResponse:
    return FileResponse(file.path, media_type=file.media_type, filename=file.filename, background=BackgroundTask(os.unlink, file.path))


def _work_dir() -> str:
    return os.path.join(settings.OSQUERY_PACKAGE_DIR, "tmp")


def _agent_address(row: models.OsquerySettings) -> AgentAddress | None:
    address = agent_address(row.public_id)
    return AgentAddress(address["tls_hostname"], address["path_prefix"]) if address["tls_hostname"] else None


# ─── Devices ──────────────────────────────────────────────────────────────────

@router.get("/nodes")
def list_nodes(
    status: NodeStatus | None = Query(default=None),
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    administration = _administration(db)
    target = _target(administration, user["ws"])
    return [_node(n, target) for n in administration.nodes(user["ws"], status)]


@router.get("/trash")
def list_trash(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    """The devices put in the trash, the last one first."""
    administration = _administration(db)
    target = _target(administration, user["ws"])
    return [_node(n, target) for n in administration.trashed(user["ws"])]


@router.get("/unlisted")
def list_unlisted(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    """The enrolled devices the inventory does not show yet, and why."""
    return [
        {"node_id": d.node.id, "name": d.node.hostname or d.node.host_identifier, "reason": d.reason.value,
         "missing": list(d.missing), "late": d.late, "last_seen_at": _iso(d.node.last_seen_at)}
        for d in unlisted_devices(db, user["ws"], datetime.now(timezone.utc))
    ]


@router.get("/nodes/{node_id}")
def get_node(node_id: int, user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    """One device and what it sent: system, disk encryption, software and
    browser extensions, from the latest snapshot of each query."""
    administration = _administration(db)
    try:
        node = administration.node(user["ws"], node_id)
        results = administration.results(user["ws"], node_id)
    except NodeNotFound:
        raise HTTPException(404, "device not found") from None
    rows = {name: json.loads(r.rows_json or "[]") for name, r in results.items()}
    encryption = next((name for name in rows if collection.query_kind(name) == collection.ENCRYPTION), None)
    return {
        **_node(node, _target(administration, user["ws"])),
        "encryption_rows": rows.get(encryption, []) if encryption else [],
        "software": collection.software(rows),
        "extensions": collection.extensions(rows),
        "snapshots": sorted(
            ({"name": name, "kind": collection.query_kind(name), "row_count": r.row_count, "truncated": r.truncated,
              "collected_at": _iso(r.collected_at), "received_at": _iso(r.received_at)} for name, r in results.items()),
            key=lambda item: item["name"],
        ),
    }


@router.get("/events")
def list_events(
    node_id: int | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    return [_event(e) for e in _administration(db).events(user["ws"], node_id, limit)]


@router.post("/nodes/{node_id}/approve")
def approve_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    return _decision(request, lambda a: a.approve(user["ws"], node_id, user.get("uid")), db)


@router.post("/nodes/{node_id}/block")
def block_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    return _decision(request, lambda a: a.block(user["ws"], node_id, user.get("uid")), db)


@router.post("/nodes/{node_id}/trash")
def trash_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """The device leaves the client's devices and inventory; its osquery is refused."""
    return _decision(request, lambda a: a.put_in_trash(user["ws"], node_id, user.get("uid")), db)


@router.post("/nodes/{node_id}/restore")
def restore_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    return _decision(request, lambda a: a.restore(user["ws"], node_id, user.get("uid")), db)


@router.delete("/nodes/{node_id}")
def forget_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """For good: a device of the trash, or a blocked one."""
    try:
        name = _administration(db).forget(user["ws"], node_id, user.get("uid"))
    except NodeNotFound:
        raise HTTPException(404, "device not found") from None
    except DecisionNotAllowed as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, resource=name)
    return {"ok": True}


@router.put("/nodes/{node_id}/pilot")
def set_pilot(request: Request, node_id: int, body: PilotBody, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """A pilot updates before the client's other devices."""
    describe(request, pilot=body.pilot)
    return _decision(request, lambda a: a.set_pilot(user["ws"], node_id, body.pilot), db)


@router.post("/nodes/{node_id}/update")
def update_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """The device moves to the client's version at its next visit."""
    return _decision(request, lambda a: a.ask_update(user["ws"], node_id, user.get("uid")), db)


@router.delete("/nodes/{node_id}/update")
def cancel_node_update(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    return _decision(request, lambda a: a.cancel_update(user["ws"], node_id), db)


@router.post("/rollout/resume")
def resume_rollout(request: Request, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """Automatic updates go on after failures stopped them."""
    return _rollout_decision(request, user, db, lambda a: a.resume_rollout(user["ws"], user.get("uid")))


@router.post("/rollout/everyone")
def open_rollout(request: Request, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    """Every device updates, without waiting for the pilots."""
    return _rollout_decision(request, user, db, lambda a: a.open_rollout(user["ws"], user.get("uid")))


def _rollout_decision(request: Request, user: dict[str, Any], db: Session, decide) -> dict[str, Any]:
    administration = _administration(db)
    try:
        row = decide(administration)
    except OsqueryNotEnabled as exc:
        raise HTTPException(404, str(exc)) from None
    except NotAllowed as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, version=OsqueryAdministration.version_of(row))
    return _settings(administration, user["ws"], row)


def _decision(request: Request, decide, db: Session) -> dict[str, Any]:
    administration = _administration(db)
    try:
        node = decide(administration)
    except NodeNotFound:
        raise HTTPException(404, "device not found") from None
    except DecisionNotAllowed as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, resource=node.hostname or node.host_identifier)
    return _node(node, _target(administration, node.workspace_id))


# ─── Views ────────────────────────────────────────────────────────────────────

def agent_address(public_id: str) -> dict[str, str | None]:
    """Where the client's devices enroll: osquery takes the host (and port)
    in --tls_hostname and the paths apart."""
    base = settings.public_url
    host = urlsplit(base).netloc if base else None
    prefix = f"{AGENT_PATH}/{public_id}/v1"
    return {"url": f"{base}{AGENT_PATH}/{public_id}" if base else None, "tls_hostname": host, "path_prefix": prefix}


def _platforms(version: str) -> list[dict[str, Any]]:
    return [{"id": p.id, "label": p.label, "system": p.system, "package": RELEASES[version][p.id].name,
             "size": RELEASES[version][p.id].size, "sha256": RELEASES[version][p.id].sha256,
             # The single-file installer; None: this platform cannot make it, only the archive.
             "setup": extension_of(p) if available(extension_of(p)) else None} for p in PLATFORMS]


def _uninstallers() -> list[dict[str, Any]]:
    return [{"id": u.id, "label": u.label, "system": u.system, "setup": u.extension if available(u.extension) else None}
            for u in UNINSTALLERS]


def _link(link: models.OsqueryDownloadLink, now: datetime) -> dict[str, Any]:
    expires = link.expires_at if link.expires_at.tzinfo else link.expires_at.replace(tzinfo=timezone.utc)
    state = "revoked" if link.revoked_at else "expired" if expires <= now else "active"
    return {"id": link.id, "label": link.label, "state": state, "created_at": _iso(link.created_at),
            "expires_at": _iso(link.expires_at), "revoked_at": _iso(link.revoked_at),
            "download_count": link.download_count or 0, "last_used_at": _iso(link.last_used_at)}


def _target(administration: OsqueryAdministration, workspace_id: int) -> str:
    """The version the client chose for its agents."""
    row = administration.settings_of(workspace_id)
    return OsqueryAdministration.version_of(row) if row else DEFAULT_VERSION


def _counts(administration: OsqueryAdministration, workspace_id: int) -> dict[str, int]:
    return {**administration.counts(workspace_id), **administration.connectivity_counts(workspace_id)}


def _settings(administration: OsqueryAdministration, workspace_id: int, row: models.OsquerySettings | None) -> dict[str, Any]:
    counts = _counts(administration, workspace_id)
    if row is None:
        return {"configured": False, "enabled": False, "devices": counts}
    previous_valid = _iso(row.previous_secret_expires_at) if row.previous_secret_hash else None
    return {
        "configured": True,
        "enabled": row.enabled,
        "require_approval": row.require_approval,
        "max_devices": row.max_devices if row.max_devices is not None else settings.OSQUERY_MAX_DEVICES_PER_CLIENT,
        "public_id": row.public_id,
        "address": agent_address(row.public_id),
        "secret_rotated_at": _iso(row.secret_rotated_at),
        "previous_secret_valid_until": previous_valid,
        "created_at": _iso(row.created_at),
        "devices": counts,
        "silent_days": row.inventory_silent_days,
        "osquery_version": OsqueryAdministration.version_of(row),
        "versions": list(VERSIONS),
        # Active devices by the state of their osquery, and a release the platform does not offer yet.
        "agents": administration.agent_counts(workspace_id, OsqueryAdministration.version_of(row)),
        "new_release": new_release(administration._db),
        "auto_update": bool(row.auto_update),
        "updaters": administration.updater_counts(workspace_id),
        # Where automatic updates stand; None: devices are updated by hand.
        "rollout": administration.rollout(workspace_id),
        "platforms": _platforms(OsqueryAdministration.version_of(row)),
        "uninstallers": _uninstallers(),
        "server_ca": server_ca(settings.OSQUERY_SERVER_CA_FILE) is not None,
    }


def _said(row: models.OsquerySettings | None) -> dict[str, Any]:
    """What the activity log says of the settings: never the secret."""
    if row is None:
        return {"enabled": False}
    return {"enabled": row.enabled, "require_approval": row.require_approval,
            "osquery_version": OsqueryAdministration.version_of(row), "silent_days": row.inventory_silent_days,
            "auto_update": bool(row.auto_update)}


def _node(row: models.OsqueryNode, target: str) -> dict[str, Any]:
    state = agent_state(row.osquery_version, target)
    return {
        "id": row.id,
        "host_identifier": row.host_identifier,
        "status": row.status,
        "hostname": row.hostname,
        "hardware_serial": row.hardware_serial,
        "platform": row.platform,
        "os_name": row.os_name,
        "os_version": row.os_version,
        "osquery_version": row.osquery_version,
        "osquery_target": target,  # the version the client chose
        "agent_state": state.value,
        # Updates before the others; asked to update now; given the update and not heard about it yet.
        "pilot": bool(row.update_pilot),
        "update_asked": state is AgentState.OUTDATED and row.update_requested_version == target,
        "updating": in_progress(RolloutDevice.of(row), target, datetime.now(timezone.utc)),
        # Its update program; None: not installed, the installer must be run again.
        "updater": {"check": row.updater_check, "checked_at": _iso(row.updater_checked_at), "result": row.update_result,
                    "version": row.update_version, "at": _iso(row.update_at),
                    "silent": program_silent(row), "seen_at": _iso(row.updater_seen_at)} if row.updater_key_hash else None,
        "first_enrolled_at": _iso(row.first_enrolled_at),
        "last_enrolled_at": _iso(row.last_enrolled_at),
        "enroll_count": row.enroll_count,
        "decided_at": _iso(row.decided_at),
        "last_seen_at": _iso(row.last_seen_at),
        "last_seen_ip": row.last_seen_ip,
        "connectivity": collection.connectivity(row.last_seen_at, datetime.now(timezone.utc)),
        "hardware_model": row.hardware_model,
        "os_build": row.os_build,
        "os_release": row.os_release,
        "kernel_version": row.kernel_version,
        "arch": row.arch,
        "disk_encryption": row.disk_encryption,
        "last_result_at": _iso(row.last_result_at),
        "last_error": row.last_error,
        "last_error_at": _iso(row.last_error_at),
        # None: installed before live queries, its installer must be run again.
        "live_since": _iso(row.live_since),
        # When osquery was found gone from it.
        "uninstalled_at": _iso(row.uninstalled_at),
        "trash": {
            "since": _iso(row.trashed_at), "was": row.trashed_from,
            "still_installed": trash.still_installed(row),
            # None: kept until someone deletes it.
            "deleted_at": _iso(trash.deleted_at(row, timedelta(days=settings.OSQUERY_TRASH_DAYS))),
        } if row.status == NodeStatus.TRASHED.value else None,
    }


def _event(row: models.OsqueryNodeEvent) -> dict[str, Any]:
    return {"id": row.id, "node_id": row.node_id, "kind": row.kind, "host_identifier": row.host_identifier,
            "detail": row.detail, "ip": row.ip, "at": _iso(row.at)}


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).isoformat()
