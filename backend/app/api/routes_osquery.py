"""
/osquery — a client's osquery set-up and the devices that enrolled.

The enrollment secret is only returned by its own route, to an
administrator, and that reading is recorded in the activity log. Devices
talk to the agent gateway (app.osquery.gateway_app), not to these routes;
what they sent is read here (GET /osquery/nodes/{id}).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.activity.record import changed, describe
from app.api.deps import get_db, require_role
from app.core.config import settings
from app.core.crypto import decrypt_str, encrypt_str
from app.db import models
from app.osquery import collection
from app.osquery.administration import DecisionNotAllowed, NodeNotFound, OsqueryAdministration, OsqueryNotEnabled
from app.osquery.enrollment import NodeStatus

router = APIRouter(prefix="/osquery", tags=["osquery"])

AGENT_PATH = "/agent"


class SettingsBody(BaseModel):
    enabled: bool | None = None
    require_approval: bool | None = None


class RotateBody(BaseModel):
    # How long the current secret is still accepted (installers not yet redeployed).
    grace_hours: int = Field(default=24, ge=0, le=168)


def _administration(db: Session) -> OsqueryAdministration:
    return OsqueryAdministration(db, lambda: datetime.now(timezone.utc), encrypt_str, decrypt_str)


# ─── Settings ─────────────────────────────────────────────────────────────────

@router.get("/settings")
def get_settings(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    administration = _administration(db)
    return _settings(administration.settings_of(user["ws"]), _counts(administration, user["ws"]))


@router.put("/settings")
def put_settings(request: Request, body: SettingsBody, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    administration = _administration(db)
    current = administration.settings_of(user["ws"])
    before = _said(current)
    try:
        row = administration.configure(user["ws"], enabled=body.enabled, require_approval=body.require_approval)
    except OsqueryNotEnabled as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, changes=changed(before, _said(row)))
    return _settings(row, _counts(administration, user["ws"]))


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
    return _settings(row, _counts(administration, user["ws"]))


# ─── Devices ──────────────────────────────────────────────────────────────────

@router.get("/nodes")
def list_nodes(
    status: NodeStatus | None = Query(default=None),
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    return [_node(n) for n in _administration(db).nodes(user["ws"], status)]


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
        **_node(node),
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


@router.delete("/nodes/{node_id}")
def forget_node(request: Request, node_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    try:
        name = _administration(db).forget(user["ws"], node_id, user.get("uid"))
    except NodeNotFound:
        raise HTTPException(404, "device not found") from None
    except DecisionNotAllowed as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, resource=name)
    return {"ok": True}


def _decision(request: Request, decide, db: Session) -> dict[str, Any]:
    try:
        node = decide(_administration(db))
    except NodeNotFound:
        raise HTTPException(404, "device not found") from None
    except DecisionNotAllowed as exc:
        raise HTTPException(409, str(exc)) from None
    describe(request, resource=node.hostname or node.host_identifier)
    return _node(node)


# ─── Views ────────────────────────────────────────────────────────────────────

def agent_address(public_id: str) -> dict[str, str | None]:
    """Where the client's devices enroll: osquery takes the host (and port)
    in --tls_hostname and the paths apart."""
    base = settings.public_url
    host = urlsplit(base).netloc if base else None
    prefix = f"{AGENT_PATH}/{public_id}/v1"
    return {"url": f"{base}{AGENT_PATH}/{public_id}" if base else None, "tls_hostname": host, "path_prefix": prefix}


def _counts(administration: OsqueryAdministration, workspace_id: int) -> dict[str, int]:
    return {**administration.counts(workspace_id), **administration.connectivity_counts(workspace_id)}


def _settings(row: models.OsquerySettings | None, counts: dict[str, int]) -> dict[str, Any]:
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
    }


def _said(row: models.OsquerySettings | None) -> dict[str, Any]:
    """What the activity log says of the settings: never the secret."""
    if row is None:
        return {"enabled": False}
    return {"enabled": row.enabled, "require_approval": row.require_approval}


def _node(row: models.OsqueryNode) -> dict[str, Any]:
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
    }


def _event(row: models.OsqueryNodeEvent) -> dict[str, Any]:
    return {"id": row.id, "node_id": row.node_id, "kind": row.kind, "host_identifier": row.host_identifier,
            "detail": row.detail, "ip": row.ip, "at": _iso(row.at)}


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).isoformat()
