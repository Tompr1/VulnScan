"""
Business context of a client: its profile (CMDB or not, sector,
regulations), its critical services, its network zones, what a person says
about each folder, target, device, account or zone, and why a finding has
its priority.

A person's entry ("manual") is the only one written here; CMDB imports and
inferences write their own sources. Every change that can move a priority
recomputes the client's open findings.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.activity.record import changed, describe, public_url, some
from app.api.deps import get_db, require_role
from app.business_context.domain import (
    MAX_TEXT_LENGTH,
    ContextEntry,
    ContextSource,
    ContextValues,
    EffectiveContext,
    Environment,
    Exposure,
    Subject,
    SubjectKind,
)
from app.business_context.priority import decide, policy_summary
from app.business_context.profile import CmdbTool, Onboarding, Regulation, Sector
from app.business_context import (
    cmdb_connector, cmdb_export, cmdb_store, service_report, service_targets, suggestions, workload,
)
from app.business_context.glpi import ITEMTYPES, GlpiClient, GlpiError, GlpiSettings, api_url
from app.core.crypto import encrypt_str
from app.core.job_queue import CmdbSyncQueue, QueueUnavailableError, get_job_queue
from app.inventory.scheduling import SyncFrequency
from app.business_context.cmdb import (
    ASCENDING,
    DESCENDING,
    MAX_FILE_BYTES,
    CmdbFileError,
    CmdbRecord,
    Table,
    check_mapping,
    guess_mapping,
    guess_scale,
    parse_records,
    read_table,
)
from app.business_context.repository import BusinessContextRepository, subject_of
from app.db import models
from app.risk.severity import Severity

router = APIRouter(prefix="/business-context", tags=["business-context"])

_READERS = require_role("admin", "analyst", "viewer")
_WRITERS = require_role("admin", "analyst")
_ADMINS = require_role("admin")


class ContextBody(BaseModel):
    criticality: int | None = Field(default=None, ge=1, le=5)
    exposure: Exposure | None = None
    environment: Environment | None = None
    business_service: str | None = Field(default=None, max_length=MAX_TEXT_LENGTH)
    owner: str | None = Field(default=None, max_length=MAX_TEXT_LENGTH)

    @field_validator("business_service", "owner")
    @classmethod
    def _blank_is_none(cls, value: str | None) -> str | None:
        value = (value or "").strip()
        return value or None

    def values(self) -> ContextValues:
        return ContextValues(
            criticality=self.criticality,
            exposure=self.exposure,
            environment=self.environment,
            business_service=self.business_service,
            owner=self.owner,
        )


class ProfileBody(BaseModel):
    """Only the fields sent change."""

    onboarding: Onboarding | None = None
    has_cmdb: bool | None = None
    cmdb_tool: CmdbTool | None = None
    sector: Sector | None = None
    regulations: list[Regulation] | None = None

    @model_validator(mode="after")
    def _tool_needs_a_cmdb(self) -> ProfileBody:
        if self.cmdb_tool is not None and self.has_cmdb is False:
            raise ValueError("cmdb_tool needs has_cmdb")
        return self


def _required_name(value: str | None) -> str | None:
    if value is None:  # ZoneUpdate: "name" not changed
        return None
    if not value.strip():
        raise ValueError("name is required")
    return value.strip()


def _normalized_cidr(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        raise ValueError("cidr must be an IP network such as 10.1.0.0/16") from None


class ZoneBody(ContextBody):
    name: str = Field(min_length=1, max_length=MAX_TEXT_LENGTH)
    cidr: str = Field(min_length=1, max_length=64)

    _check_name = field_validator("name")(classmethod(lambda cls, value: _required_name(value)))
    _check_cidr = field_validator("cidr")(classmethod(lambda cls, value: _normalized_cidr(value)))


class ZoneUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=MAX_TEXT_LENGTH)
    cidr: str | None = Field(default=None, min_length=1, max_length=64)

    _check_name = field_validator("name")(classmethod(lambda cls, value: _required_name(value)))
    _check_cidr = field_validator("cidr")(classmethod(lambda cls, value: _normalized_cidr(value)))


class ServiceBody(ContextBody):
    """A critical service of the client: a folder of assets carrying its
    context, so what is put in it inherits that context."""

    name: str = Field(min_length=1, max_length=MAX_TEXT_LENGTH)
    criticality: int = Field(ge=1, le=5)
    parent_id: int | None = None
    # Its servers and URLs, one each: they become targets of the folder.
    targets: list[str] = Field(default_factory=list, max_length=service_targets.MAX_TARGETS)

    _check_name = field_validator("name")(classmethod(lambda cls, value: _required_name(value)))


class TargetsBody(BaseModel):
    """Servers and URLs to put in a folder; with a context, each of them
    gets it as its own (it wins over the folder's)."""

    targets: list[str] = Field(min_length=1, max_length=service_targets.MAX_TARGETS)
    context: ContextBody | None = None


# ── Policy, profile, overview ───────────────────────────────────────────────

@router.get("/policy")
def priority_policy(user=Depends(_READERS)):
    """How priorities are decided: the matrix, the steps, the deadlines."""
    return policy_summary()


@router.get("/profile")
def get_profile(user=Depends(_READERS), db: Session = Depends(get_db)):
    return BusinessContextRepository(db).profile(user["ws"]).to_json()


@router.put("/profile")
def set_profile(request: Request, body: ProfileBody, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Change the fields sent; naming a CMDB tool says the client has one."""
    repository = BusinessContextRepository(db)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("cmdb_tool") is not None:
        changes["has_cmdb"] = True
    before = repository.profile(user["ws"])
    profile = before.with_changes(**changes, updated_at=datetime.now(timezone.utc))
    moved = changed(before.to_json(), profile.to_json())
    moved.pop("updated_at", None)
    describe(request, changes=moved)
    repository.save_profile(user["ws"], profile)
    return profile.to_json()


@router.get("/overview")
def overview(user=Depends(_READERS), db: Session = Depends(get_db)):
    """The client's business context at a glance: its profile, its zones,
    and everything a person described."""
    repository = BusinessContextRepository(db)
    entries = repository.described(user["ws"])
    names = repository.names(user["ws"], [e.subject for e in entries])
    counts = service_targets.target_counts(db, user["ws"])
    described = [
        {"kind": e.subject.kind.value, "id": e.subject.id, "name": names[e.subject], **_values(e.values),
         **({"targets": counts.get(e.subject.id, 0)} if e.subject.kind is SubjectKind.ASSET else {})}
        for e in entries if e.subject.kind is not SubjectKind.ZONE and e.subject in names
    ]
    return {
        "profile": repository.profile(user["ws"]).to_json(),
        "zones": _zones(repository, user["ws"], entries),
        "described": described,
        "suggestions_pending": suggestions.pending_count(db, user["ws"]),
    }


# ── Critical services and network zones ─────────────────────────────────────

@router.post("/services", status_code=201)
def create_service(request: Request, body: ServiceBody, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """A folder for a critical service, with its context, and its servers
    and URLs as targets of the folder."""
    repository = BusinessContextRepository(db)
    describe(request, resource=body.name, context=_filled(body.values()))
    if body.parent_id is not None and not repository.subject_exists(user["ws"], Subject(SubjectKind.ASSET, body.parent_id)):
        raise HTTPException(404, "Parent folder not found")
    parsed = _parsed_targets(body.targets)
    folder = models.Asset(workspace_id=user["ws"], name=body.name, parent_id=body.parent_id, owner=body.owner or "")
    db.add(folder)
    db.flush()
    subject = Subject(SubjectKind.ASSET, folder.id)
    values = replace(body.values(), business_service=body.business_service or body.name)
    repository.save(user["ws"], subject, ContextSource.MANUAL, values, user_id=user.get("uid"))
    placed = service_targets.add_to_folder(db, user["ws"], folder.id, parsed.targets)
    db.flush()
    changed = repository.recompute_priorities(user["ws"]) if placed["added"] else 0
    db.commit()
    describe(request, resource_id=folder.id, targets=some(placed["added"]))
    return {"asset_id": folder.id, **_describe(repository, user["ws"], subject), "targets": placed,
            "findings_updated": changed}


@router.post("/services/{asset_id}/targets")
def add_service_targets(request: Request, asset_id: int, body: TargetsBody, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Put servers and URLs in a service's folder (any folder), with their
    own context when one is given."""
    repository = BusinessContextRepository(db)
    folder = _existing(db, user["ws"], SubjectKind.ASSET, asset_id)
    describe(request, resource=_subject_name(repository, user["ws"], folder))
    parsed = _parsed_targets(body.targets)
    placed = service_targets.add_to_folder(db, user["ws"], asset_id, parsed.targets)
    if body.context is not None and not body.context.values().is_empty:
        for target_id in placed["ids"].values():
            repository.save(user["ws"], Subject(SubjectKind.TARGET, target_id), ContextSource.MANUAL,
                            body.context.values(), user_id=user.get("uid"))
    db.flush()
    changed = repository.recompute_priorities(user["ws"])
    db.commit()
    describe(request, targets=some(placed["added"]), context=_filled(body.context.values()) if body.context else {})
    return {**placed, "findings_updated": changed}


def _parsed_targets(lines: list[str]) -> service_targets.ParsedTargets:
    parsed = service_targets.parse_targets(lines)
    if parsed.problem:
        raise HTTPException(422, parsed.problem)
    return parsed



@router.get("/zones")
def list_zones(user=Depends(_READERS), db: Session = Depends(get_db)):
    repository = BusinessContextRepository(db)
    return _zones(repository, user["ws"], repository.described(user["ws"]))


@router.post("/zones", status_code=201)
def create_zone(request: Request, body: ZoneBody, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """A network zone and what it says about the targets in it."""
    repository = BusinessContextRepository(db)
    describe(request, resource=body.name, cidr=body.cidr, context=_filled(body.values()))
    if repository.zone_with_cidr(user["ws"], body.cidr) is not None:
        raise HTTPException(409, f"A zone already covers {body.cidr}")
    zone = models.NetworkZone(workspace_id=user["ws"], name=body.name, cidr=body.cidr)
    db.add(zone)
    db.flush()
    describe(request, resource_id=zone.id)
    repository.save(user["ws"], Subject(SubjectKind.ZONE, zone.id), ContextSource.MANUAL, body.values(),
                    user_id=user.get("uid"))
    return _zone_saved(db, repository, user["ws"], zone)


@router.patch("/zones/{zone_id}")
def update_zone(request: Request, zone_id: int, body: ZoneUpdate, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Rename a zone or change its range (its context: PUT /zone/<id>)."""
    repository = BusinessContextRepository(db)
    zone = repository.zone(user["ws"], zone_id)
    if zone is None:
        raise HTTPException(404, "Zone not found")
    describe(request, resource=zone.name, changes=changed(
        {"name": zone.name, "cidr": zone.cidr}, {"name": body.name or zone.name, "cidr": body.cidr or zone.cidr}))
    if body.cidr is not None and body.cidr != zone.cidr:
        if repository.zone_with_cidr(user["ws"], body.cidr) is not None:
            raise HTTPException(409, f"A zone already covers {body.cidr}")
        zone.cidr = body.cidr
    if body.name is not None:
        zone.name = body.name
    return _zone_saved(db, repository, user["ws"], zone)


@router.delete("/zones/{zone_id}")
def delete_zone(request: Request, zone_id: int, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    repository = BusinessContextRepository(db)
    zone = repository.zone(user["ws"], zone_id)
    if zone is None:
        raise HTTPException(404, "Zone not found")
    describe(request, resource=zone.name, cidr=zone.cidr)
    repository.delete_zone(zone)
    db.flush()
    changed = repository.recompute_priorities(user["ws"])
    db.commit()
    return {"ok": True, "findings_updated": changed}


# ── Suggestions (inferred from scans, devices and accounts) ─────────────────

class SubjectRef(BaseModel):
    kind: SubjectKind
    id: int


class DecisionBody(BaseModel):
    decision: Literal["accept", "reject"]
    subjects: list[SubjectRef] = Field(min_length=1, max_length=1000)


@router.get("/suggestions")
def list_suggestions(user=Depends(_READERS), db: Session = Depends(get_db)):
    """What v0cday suggests and why: "suggested" ones wait for a person
    (criticality 4-5), "validated" ones apply, "rejected" ones were turned
    down. "overridden": a person's own criticality wins anyway."""
    items = suggestions.list_suggestions(db, user["ws"])
    pending = sum(1 for i in items if i["status"] == "suggested" and not i["overridden"])
    return {"items": items, "pending": pending}


@router.post("/suggestions/refresh")
def refresh_suggestions(request: Request, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Read the client's scans, devices and accounts again now."""
    result = suggestions.refresh_suggestions(db, user["ws"]).to_json()
    describe(request, **result)
    return result


@router.post("/suggestions/decide")
def decide_suggestions(request: Request, body: DecisionBody, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Accept or reject suggestions (another client's are ignored)."""
    names = BusinessContextRepository(db).names(user["ws"], (Subject(s.kind, s.id) for s in body.subjects))
    describe(request, decision=body.decision, subjects=some(names.values()))
    moved = suggestions.decide(
        db, user["ws"], (Subject(s.kind, s.id) for s in body.subjects), body.decision == "accept", user.get("uid"),
    )
    db.flush()
    findings_updated = BusinessContextRepository(db).recompute_priorities(user["ws"]) if moved else 0
    db.commit()
    describe(request, updated=moved)
    return {"updated": moved, "findings_updated": findings_updated}


# ── CMDB import and reconciliation ──────────────────────────────────────────

class AddTargetsBody(BaseModel):
    item_ids: list[int] = Field(min_length=1, max_length=1000)
    asset_id: int


@router.post("/cmdb/preview")
async def cmdb_preview(
    request: Request,
    file: UploadFile = File(...), mapping: str | None = Form(None), scale: str | None = Form(None),
    user=Depends(_WRITERS),
):
    """The columns of an export, which field each one seems to hold (or the
    mapping sent), and its first items read with it. Stores nothing."""
    describe(request, resource=file.filename or "")
    table = await _uploaded_table(file)
    columns = _mapping(mapping, table) if mapping else guess_mapping(table.headers)
    scale = _scale(scale) if scale else _guessed_scale(table, columns)
    parsed = parse_records(Table(table.headers, table.rows[:8]), columns, scale)
    return {
        "file_name": file.filename,
        "headers": list(table.headers),
        "mapping": columns,
        "scale": scale,
        "rows": len(table.rows),
        "preview": [_record(r) for r in parsed.records[:5]],
        "can_import": any(columns[f] is not None for f in ("name", "address", "serial")),
    }


@router.post("/cmdb/import")
async def cmdb_import(
    request: Request,
    file: UploadFile = File(...), mapping: str = Form(...), scale: str = Form(ASCENDING),
    user=Depends(_WRITERS), db: Session = Depends(get_db),
):
    """Replace the client's CMDB items with this export and give their
    context to the targets and devices they match."""
    describe(request, resource=file.filename or "")
    table = await _uploaded_table(file)
    columns = _mapping(mapping, table)
    scale = _scale(scale)
    parsed = parse_records(table, columns, scale)
    if not parsed.records:
        raise HTTPException(422, "No item could be read: every row lacks a name, an IP address and a serial number.")
    cmdb_store.save_import(db, user["ws"], file.filename or "", table, columns, scale, parsed, user.get("uid"))
    result = cmdb_store.sync_cmdb(db, user["ws"])
    describe(request, skipped_rows=len(parsed.skipped), **result.to_json())
    return {"import": cmdb_store.import_summary(db, user["ws"]), **result.to_json()}


@router.get("/cmdb")
def cmdb_reconciliation(user=Depends(_READERS), db: Session = Depends(get_db)):
    """The last import, its items and what each matches, and what is
    scanned or managed but missing from the CMDB."""
    return cmdb_store.reconciliation(db, user["ws"])


@router.delete("/cmdb")
def cmdb_forget(request: Request, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Forget the import: its items and the context they gave."""
    imported = cmdb_store.import_summary(db, user["ws"]) or {}
    describe(request, resource=imported.get("file_name") or "", items=imported.get("items", 0))
    return cmdb_store.forget_import(db, user["ws"]).to_json()


@router.post("/cmdb/add-targets")
def cmdb_add_targets(request: Request, body: AddTargetsBody, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Put items of the CMDB in a folder as scan targets (they get their
    context at once, and are scanned with the folder)."""
    repository, folder = BusinessContextRepository(db), Subject(SubjectKind.ASSET, body.asset_id)
    if not repository.subject_exists(user["ws"], folder):
        raise HTTPException(404, "Folder not found")
    added = cmdb_store.add_targets(db, user["ws"], body.item_ids, body.asset_id)
    describe(request, folder=_subject_name(repository, user["ws"], folder), added=added)
    return {"added": added, **cmdb_store.sync_cmdb(db, user["ws"]).to_json()}


# ── What to handle first, reports per business service, CMDB export ────────

@router.get("/workload")
def workload_view(
    service: str | None = Query(None, max_length=255),
    without_service: bool = False,
    priority: str | None = Query(None, pattern="^(P1|P2|P3|P4|none)$"),
    overdue: bool = False,
    limit: int = Query(200, ge=1, le=1000),
    user=Depends(_READERS), db: Session = Depends(get_db),
):
    """The client's current open findings, the first to handle first: by
    business priority, then deadline. Counts and services are of all of
    them; the list follows the filters."""
    now = datetime.now(timezone.utc)
    items = workload.open_findings(db, user["ws"], now)
    overview = workload.summary(items, now)
    if service is not None or without_service:
        items = workload.of_service(items, None if without_service else service)
    if priority:
        items = [i for i in items if i.priority == priority]
    if overdue:
        items = [i for i in items if i.overdue(now)]
    return {
        "now": now.isoformat(), **overview, "total": len(items),
        "items": [workload.to_json(i, now) for i in items[:limit]],
    }


@router.get("/services/report")
def service_report_download(
    request: Request,
    service: str | None = Query(None, max_length=255),
    format: str = Query("pdf", pattern="^(pdf|xlsx|csv|md)$"),
    user=Depends(_READERS), db: Session = Depends(get_db),
):
    """The report of one business service (left out: the findings without
    one), for its owners."""
    now = datetime.now(timezone.utc)
    items = workload.of_service(workload.open_findings(db, user["ws"], now), service)
    describe(request, resource=(service or "").strip() or "Findings without a service", format=format, findings=len(items))
    report = service_report.ServiceReport(_client_name(db, user["ws"]), (service or "").strip() or None, items, now)
    media_type, extension = service_report.FORMATS[format]
    return _download(service_report.render(report, format), media_type, report.file_name(extension))


@router.get("/cmdb/export")
def cmdb_export_download(
    request: Request,
    format: str = Query("xlsx", pattern="^(csv|xlsx)$"),
    user=Depends(_READERS), db: Session = Depends(get_db),
):
    """The light CMDB: every scanned host and managed device with its
    business context, in columns the CMDB import reads back."""
    now = datetime.now(timezone.utc)
    table = cmdb_export.rows(db, user["ws"], workload.open_findings(db, user["ws"], now))
    describe(request, format=format, items=len(table))
    media_type, extension = cmdb_export.FORMATS[format]
    return _download(cmdb_export.render(table, format), media_type,
                     cmdb_export.file_name(_client_name(db, user["ws"]), extension, now))


def _client_name(db: Session, workspace_id: int) -> str:
    workspace = db.get(models.Workspace, workspace_id)
    return workspace.name if workspace is not None else f"Client #{workspace_id}"


def _download(content: bytes, media_type: str, file_name: str) -> Response:
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{file_name}"'})


# ── CMDB tool connection (GLPI) ─────────────────────────────────────────────

def glpi_client_factory():
    """How v0cday reaches GLPI (tests plug a fake)."""
    return GlpiClient


def cmdb_sync_queue() -> CmdbSyncQueue:
    return get_job_queue()


class GlpiBody(BaseModel):
    url: str = Field(min_length=1, max_length=512)
    # Left out: the stored token is kept. An empty App-Token removes it.
    user_token: str | None = Field(None, max_length=255)
    app_token: str | None = Field(None, max_length=255)
    entity_id: int | None = Field(None, ge=0)
    itemtypes: list[str] = Field(default_factory=lambda: ["Computer", "NetworkEquipment"], min_length=1, max_length=4)
    mapping: dict[str, Any] | None = None
    scale: str | None = None
    sync_frequency: str = SyncFrequency.DAILY.value
    enabled: bool = True

    @field_validator("itemtypes")
    @classmethod
    def _known_types(cls, value: list[str]) -> list[str]:
        unknown = sorted(set(value) - set(ITEMTYPES))
        if unknown:
            raise ValueError(f"unknown GLPI item types: {', '.join(unknown)}")
        return [t for t in ITEMTYPES if t in value]

    @field_validator("sync_frequency")
    @classmethod
    def _frequency(cls, value: str) -> str:
        if value not in {f.value for f in SyncFrequency}:
            raise ValueError("sync_frequency must be manual, daily or weekly")
        return value


@router.get("/cmdb/glpi")
def glpi_connection(user=Depends(_READERS), db: Session = Depends(get_db)):
    """The client's GLPI connection (never its tokens), or null."""
    return cmdb_connector.describe(cmdb_connector.connection_of(db, user["ws"]))


@router.post("/cmdb/glpi/test")
def glpi_test(request: Request, body: GlpiBody, user=Depends(_ADMINS), db: Session = Depends(get_db),
              client_factory=Depends(glpi_client_factory)):
    """Connect with these settings (the stored tokens when left out): the
    columns GLPI offers, which field each seems to hold, the first items."""
    describe(request, resource=body.url)
    settings = _glpi_settings(body, cmdb_connector.connection_of(db, user["ws"]))
    try:
        mapping = cmdb_connector.clean_mapping(body.mapping)
        result = cmdb_connector.preview(settings, mapping, _scale(body.scale) if body.scale else None, client_factory)
    except (GlpiError, cmdb_connector.ConnectorError, CmdbFileError) as exc:
        raise HTTPException(422, str(exc)) from None
    return {**result, "preview": [_record(r) for r in result["preview"]]}


@router.put("/cmdb/glpi")
def glpi_save(request: Request, body: GlpiBody, user=Depends(_ADMINS), db: Session = Depends(get_db)):
    """Save the client's GLPI connection and the columns to read."""
    connection = cmdb_connector.connection_of(db, user["ws"])
    before = _glpi_said(connection)
    describe(request, resource=body.url)
    settings = _glpi_settings(body, connection)
    try:
        mapping = cmdb_connector.clean_mapping(body.mapping)
    except cmdb_connector.ConnectorError as exc:
        raise HTTPException(422, str(exc)) from None
    if mapping is None:
        raise HTTPException(422, "Choose the columns to read (test the connection first).")
    if connection is None:
        connection = models.CmdbConnection(workspace_id=user["ws"])
        db.add(connection)
    connection.url = settings.url
    connection.user_token_enc = encrypt_str(settings.user_token)
    connection.app_token_enc = encrypt_str(settings.app_token) if settings.app_token else None
    connection.entity_id = settings.entity_id
    connection.itemtypes = " ".join(settings.itemtypes)
    connection.mapping_json = json.dumps(mapping)
    connection.scale = _scale(body.scale or ASCENDING)
    connection.sync_frequency = body.sync_frequency
    connection.enabled = body.enabled
    describe(request, changes=changed(before, _glpi_said(connection)),
             replaced=[name for name in ("user_token", "app_token") if getattr(body, name)])
    db.commit()
    return cmdb_connector.describe(connection)


@router.post("/cmdb/glpi/sync")
def glpi_sync(request: Request, user=Depends(_WRITERS), db: Session = Depends(get_db), queue: CmdbSyncQueue = Depends(cmdb_sync_queue)):
    """Read GLPI now, in a worker; the outcome shows on the connection."""
    connection = cmdb_connector.connection_of(db, user["ws"])
    if connection is None:
        raise HTTPException(404, "No GLPI connection")
    describe(request, resource=connection.url)
    try:
        queue.enqueue_cmdb_sync(user["ws"])
    except QueueUnavailableError:
        raise HTTPException(503, "The task queue is unavailable: try again in a moment.") from None
    cmdb_connector.mark_queued(db, connection, datetime.now(timezone.utc))
    return cmdb_connector.describe(connection)


@router.delete("/cmdb/glpi")
def glpi_forget(request: Request, user=Depends(_ADMINS), db: Session = Depends(get_db)):
    """Forget the connection and its tokens. The items it brought stay
    until the next import, or until the CMDB is forgotten."""
    connection = cmdb_connector.connection_of(db, user["ws"])
    if connection is not None:
        describe(request, resource=connection.url)
        db.delete(connection)
        db.commit()
    return {"deleted": connection is not None}


def _glpi_said(connection: models.CmdbConnection | None) -> dict[str, Any]:
    """What the activity log says of the connection: never its tokens."""
    said = cmdb_connector.describe(connection) or {}
    return {
        "url": public_url(said.get("url") or "") or None,
        **{name: said.get(name) for name in ("entity_id", "itemtypes", "mapping", "scale", "sync_frequency", "enabled")},
    }


def _glpi_settings(body: GlpiBody, stored: models.CmdbConnection | None) -> GlpiSettings:
    try:
        url = api_url(body.url)
    except GlpiError as exc:
        raise HTTPException(422, str(exc)) from None
    previous = cmdb_connector.settings_of(stored) if stored is not None else None
    if previous is not None and api_url(previous.url) != url:
        previous = None  # stored tokens never go to another address
    user_token = (body.user_token or "").strip() or (previous.user_token if previous else "")
    if not user_token:
        raise HTTPException(422, "Give the API token of a GLPI user (its preferences > Remote access keys).")
    if body.app_token is None:
        app_token = previous.app_token if previous else None
    else:
        app_token = body.app_token.strip() or None
    return GlpiSettings(url=url, user_token=user_token, app_token=app_token, entity_id=body.entity_id,
                        itemtypes=tuple(body.itemtypes))


async def _uploaded_table(file: UploadFile) -> Table:
    content = await file.read(MAX_FILE_BYTES + 1)
    try:
        return read_table(file.filename or "", content)
    except CmdbFileError as exc:
        raise HTTPException(422, str(exc)) from None


def _mapping(raw: str, table: Table) -> dict[str, int | None]:
    try:
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError
    except ValueError:
        raise HTTPException(422, "mapping must be a JSON object: field → column index") from None
    try:
        return check_mapping(value, len(table.headers))
    except CmdbFileError as exc:
        raise HTTPException(422, str(exc)) from None


def _scale(value: str) -> str:
    if value not in (ASCENDING, DESCENDING):
        raise HTTPException(422, f"scale must be {ASCENDING} or {DESCENDING}")
    return value


def _guessed_scale(table: Table, columns: dict[str, int | None]) -> str:
    index = columns.get("criticality")
    return guess_scale(row[index] for row in table.rows) if index is not None else ASCENDING


def _record(record: CmdbRecord) -> dict[str, Any]:
    return {
        "row": record.row, "name": record.name, "addresses": list(record.addresses), "serial": record.serial,
        **_values(record.values), "problems": list(record.problems),
    }


# ── Why a finding has its priority ──────────────────────────────────────────

@router.get("/findings/{finding_id}")
def finding_priority(finding_id: int, user=Depends(_READERS), db: Session = Depends(get_db)):
    """Why a finding has its priority, from the client's context today."""
    row = db.execute(
        select(models.Finding, models.ScanJob.asset_id)
        .join(models.ScanJob, models.ScanJob.id == models.Finding.job_id)
        .where(models.Finding.id == finding_id, models.Finding.workspace_id == user["ws"])
    ).first()
    if row is None:
        raise HTTPException(404, "Finding not found")
    finding, asset_id = row
    repository = BusinessContextRepository(db)
    context = repository.load_index(user["ws"]).context_for(subject_of(finding, asset_id))
    decision = decide(Severity.parse(finding.severity) or Severity.INFO, context)
    return {
        "finding_id": finding.id,
        "severity": finding.severity,
        "priority": finding.priority,
        "sla_days": finding.sla_days,
        "current": {
            "priority": decision.priority.value if decision.priority else None,
            "sla_days": decision.sla_days,
            "reasons": list(decision.reasons),
        },
        "context": _effective(context, _origin_names(repository, user["ws"], context)),
    }


# ── One subject ─────────────────────────────────────────────────────────────

@router.get("/{subject_kind}/{subject_id}")
def get_context(subject_kind: SubjectKind, subject_id: int, user=Depends(_READERS), db: Session = Depends(get_db)):
    subject = _existing(db, user["ws"], subject_kind, subject_id)
    return _describe(BusinessContextRepository(db), user["ws"], subject)


@router.put("/{subject_kind}/{subject_id}")
def set_context(
    request: Request,
    subject_kind: SubjectKind, subject_id: int, body: ContextBody, user=Depends(_WRITERS), db: Session = Depends(get_db)
):
    """Set what a person says about the subject (empty: forget it)."""
    subject = _existing(db, user["ws"], subject_kind, subject_id)
    repository = BusinessContextRepository(db)
    _note_context(request, repository, user["ws"], subject, body.values())
    repository.save(user["ws"], subject, ContextSource.MANUAL, body.values(), user_id=user.get("uid"))
    db.flush()
    changed = repository.recompute_priorities(user["ws"])
    db.commit()
    return {**_describe(repository, user["ws"], subject), "findings_updated": changed}


@router.delete("/{subject_kind}/{subject_id}")
def clear_context(request: Request, subject_kind: SubjectKind, subject_id: int, user=Depends(_WRITERS), db: Session = Depends(get_db)):
    """Forget what a person said about the subject."""
    subject = _existing(db, user["ws"], subject_kind, subject_id)
    repository = BusinessContextRepository(db)
    _note_context(request, repository, user["ws"], subject, ContextValues())
    repository.save(user["ws"], subject, ContextSource.MANUAL, ContextValues(), user_id=user.get("uid"))
    db.flush()
    changed = repository.recompute_priorities(user["ws"])
    db.commit()
    return {**_describe(repository, user["ws"], subject), "findings_updated": changed}


# ── Helpers ─────────────────────────────────────────────────────────────────

def _existing(db: Session, workspace_id: int, kind: SubjectKind, subject_id: int) -> Subject:
    subject = Subject(kind, subject_id)
    if not BusinessContextRepository(db).subject_exists(workspace_id, subject):
        raise HTTPException(404, f"{kind.value.capitalize()} not found")
    return subject


def _subject_name(repository: BusinessContextRepository, workspace_id: int, subject: Subject) -> str:
    return repository.names(workspace_id, [subject]).get(subject, "")


def _filled(values: ContextValues) -> dict[str, Any]:
    return {name: value for name, value in _values(values).items() if value is not None}


def _note_context(
    request: Request, repository: BusinessContextRepository, workspace_id: int, subject: Subject, after: ContextValues,
) -> None:
    """Tell the activity log what a person said before of the subject, and now."""
    entries = repository.load_index(workspace_id).entries_of(subject)
    before = next((e.values for e in entries if e.source is ContextSource.MANUAL), ContextValues())
    describe(request, resource=_subject_name(repository, workspace_id, subject), kind=subject.kind.value,
             changes=changed(_values(before), _values(after)))


def _describe(repository: BusinessContextRepository, workspace_id: int, subject: Subject) -> dict[str, Any]:
    index = repository.load_index(workspace_id)
    updated = repository.updated_at(workspace_id, subject)
    context = index.context_of(subject)
    names = _origin_names(repository, workspace_id, context, extra=[subject])
    return {
        "subject": {"kind": subject.kind.value, "id": subject.id, "name": names.get(subject)},
        "entries": {
            entry.source.value: _entry(entry, updated.get(entry.source.value)) for entry in index.entries_of(subject)
        },
        "effective": _effective(context, names),
    }


def _origin_names(
    repository: BusinessContextRepository, workspace_id: int, context: EffectiveContext, extra=()
) -> dict[Subject, str]:
    return repository.names(workspace_id, [*(o.subject for o in context.origins.values()), *extra])


def _zone_saved(db: Session, repository: BusinessContextRepository, workspace_id: int, zone: models.NetworkZone):
    db.flush()
    changed = repository.recompute_priorities(workspace_id)
    db.commit()
    return {**_zones(repository, workspace_id, repository.described(workspace_id), only=zone.id)[0],
            "findings_updated": changed}


def _zones(repository: BusinessContextRepository, workspace_id: int, entries, only: int | None = None):
    said = {e.subject.id: e for e in entries if e.subject.kind is SubjectKind.ZONE}
    return [
        {"id": zone.id, "name": zone.name, "cidr": zone.cidr,
         "context": _values(said[zone.id].values) if zone.id in said else None}
        for zone in repository.zones(workspace_id) if only is None or zone.id == only
    ]


def _entry(entry: ContextEntry, updated_at) -> dict[str, Any]:
    return {
        **_values(entry.values),
        "status": entry.status.value,
        "updated_at": updated_at.isoformat() if updated_at else None,
    }


def _effective(context: EffectiveContext, names: dict[Subject, str] | None = None) -> dict[str, Any]:
    names = names or {}
    return {
        **_values(context.values),
        "criticality": context.criticality,
        "criticality_known": context.values.criticality is not None,
        "origins": {
            name: {
                "kind": origin.subject.kind.value, "id": origin.subject.id, "source": origin.source.value,
                "name": names.get(origin.subject),
            }
            for name, origin in context.origins.items()
        },
        "sla_overrides": dict(context.sla_overrides),
    }


def _values(values: ContextValues) -> dict[str, Any]:
    return {
        "criticality": values.criticality,
        "exposure": values.exposure.value if values.exposure else None,
        "environment": values.environment.value if values.environment else None,
        "business_service": values.business_service,
        "owner": values.owner,
    }
