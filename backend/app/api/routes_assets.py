import ipaddress
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.activity.record import changed, describe, some
from app.api.deps import get_db, require_role
from app.business_context.domain import Subject, SubjectKind
from app.business_context.index import FindingSubject
from app.business_context.priority import invalid_sla_overrides
from app.business_context.repository import BusinessContextRepository
from app.api.routes_scan import serialize_finding
from app.db import models
from app.discovery.known_targets import known_targets
from app.scan_jobs import target_history

logger = logging.getLogger("v0cday.assets")

router = APIRouter(prefix="/assets", tags=["assets"])


class AssetCreate(BaseModel):
    name: str
    description: str | None = ""
    parent_id: int | None = None
    owner: str | None = ""
    default_profile_id: int | None = None
    default_credential_id: int | None = None
    tags: list[str] | None = None
    # Remediation deadline in days by priority: {"P1": 1, "P3": 45}.
    sla_overrides: dict | None = None

    @field_validator("sla_overrides")
    @classmethod
    def _check_sla(cls, value: dict | None) -> dict | None:
        return _checked_sla_overrides(value)


def _checked_sla_overrides(value: dict | None) -> dict | None:
    if value:
        invalid = invalid_sla_overrides(value)
        if invalid:
            raise ValueError(
                f"sla_overrides takes days (1-3650) by priority P1-P4; invalid: {', '.join(invalid)}"
            )
    return value


class AssetUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    parent_id: int | None = None
    owner: str | None = None
    default_profile_id: int | None = None
    default_credential_id: int | None = None
    tags: list[str] | None = None
    sla_overrides: dict | None = None

    @field_validator("sla_overrides")
    @classmethod
    def _check_sla(cls, value: dict | None) -> dict | None:
        return _checked_sla_overrides(value)


def _serialize(a: models.Asset, db: Session) -> dict:
    """Serialize an asset with computed rollups (severity counts, last_scan, risk)."""
    ws = a.workspace_id
    # Severity counts from findings of jobs in this asset
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    last_scan_at = None
    target_set = set()
    risk_max = 0.0

    job_rows = (
        db.query(models.ScanJob)
        .filter(models.ScanJob.workspace_id == ws, models.ScanJob.asset_id == a.id)
        .all()
    )
    for j in job_rows:
        target_set.add(j.target)
        if j.created_at and (last_scan_at is None or j.created_at > last_scan_at):
            last_scan_at = j.created_at
    target_set.update(
        t.target for t in db.query(models.AssetTarget.target).filter(
            models.AssetTarget.workspace_id == ws, models.AssetTarget.asset_id == a.id
        )
    )

    if job_rows:
        job_ids = [j.id for j in job_rows]
        findings = (
            db.query(models.Finding)
            .filter(models.Finding.workspace_id == ws, models.Finding.job_id.in_(job_ids))
            .all()
        )
        for f in findings:
            if f.severity in sev_counts:
                sev_counts[f.severity] += 1
            if f.risk_score and f.risk_score > risk_max:
                risk_max = f.risk_score

    try:
        tags = json.loads(a.tags_json or "[]")
    except Exception:
        tags = []
    try:
        sla = json.loads(a.sla_overrides_json) if a.sla_overrides_json else None
    except Exception:
        sla = None

    return {
        "id": a.id,
        "name": a.name,
        "description": a.description,
        "parent_id": a.parent_id,
        "owner": a.owner,
        "default_profile_id": a.default_profile_id,
        "default_credential_id": a.default_credential_id,
        "tags": tags,
        "sla_overrides": sla,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        # Rollups
        "targets": len(target_set),
        "target_list": sorted(target_set),
        "scans": len(job_rows),
        "critical": sev_counts["critical"],
        "high":     sev_counts["high"],
        "medium":   sev_counts["medium"],
        "low":      sev_counts["low"],
        "info":     sev_counts["info"],
        "risk":     round(risk_max, 1) if risk_max else 0,
        "last_scan_at": last_scan_at.isoformat() if last_scan_at else None,
    }


_REFERENCES = {
    "parent_id": (models.Asset, "Parent asset not found"),
    "default_profile_id": (models.Profile, "Default profile not found"),
    "default_credential_id": (models.Credential, "Default credential not found"),
}


def _require_references_in_workspace(db: Session, workspace_id: int, fields: dict) -> None:
    """An asset may only point at objects of its own workspace: a credential
    or profile of another one would be used by this workspace's scans."""
    for name, (model, message) in _REFERENCES.items():
        ref_id = fields.get(name)
        if ref_id is None:
            continue
        found = db.query(model.id).filter(model.workspace_id == workspace_id, model.id == ref_id).first()
        if not found:
            raise HTTPException(400, message)


def _said(db: Session, a: models.Asset) -> dict:
    """What the activity log says of a folder, with names for numbers."""
    def name(model, row_id: int | None) -> str | None:
        row = db.get(model, row_id) if row_id else None
        return row.name if row else None

    return {
        "name": a.name, "description": a.description, "owner": a.owner, "parent": name(models.Asset, a.parent_id),
        "default_profile": name(models.Profile, a.default_profile_id),
        "default_credential": name(models.Credential, a.default_credential_id),
        "tags": json.loads(a.tags_json or "[]"), "deadlines": json.loads(a.sla_overrides_json or "null"),
    }


@router.get("")
def list_assets(
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """List all assets for the workspace, with rollups."""
    assets = (
        db.query(models.Asset)
        .filter(models.Asset.workspace_id == user["ws"])
        .order_by(models.Asset.name)
        .all()
    )
    return [_serialize(a, db) for a in assets]


@router.post("")
def create_asset(
    request: Request,
    body: AssetCreate,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if not body.name or not body.name.strip():
        raise HTTPException(400, "Name is required")

    describe(request, resource=body.name.strip())
    _require_references_in_workspace(db, user["ws"], body.model_dump())

    a = models.Asset(
        workspace_id=user["ws"],
        name=body.name.strip(),
        description=body.description or "",
        parent_id=body.parent_id,
        owner=body.owner or "",
        default_profile_id=body.default_profile_id,
        default_credential_id=body.default_credential_id,
        tags_json=json.dumps(body.tags or []),
        sla_overrides_json=json.dumps(body.sla_overrides) if body.sla_overrides else None,
    )
    db.add(a)
    db.commit()
    db.refresh(a)
    describe(request, resource_id=a.id, **{k: v for k, v in _said(db, a).items() if v})
    logger.info("Asset #%d created: %s", a.id, a.name)
    return _serialize(a, db)


class HostAssetIn(BaseModel):
    name: str  # the alias of the host ("ERP"); its address when left as is
    target: str  # the IPv4 address that was discovered
    parent_id: int | None = None  # the folder to add the host to
    default_credential_id: int | None = None
    description: str | None = ""


class HostAssetsCreate(BaseModel):
    assets: list[HostAssetIn]


def _alias(name: str, target: str) -> str | None:
    """The alias to store: none when it is just the address."""
    name = (name or "").strip()[:255]
    return name if name and name != target else None


@router.post("/from-hosts")
def create_assets_from_hosts(
    request: Request,
    body: HostAssetsCreate,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Add discovered hosts to the assets.

    With a folder, the host becomes a target of that folder, under its alias
    (the name typed in, when it is not the address). Without one, it gets an
    asset of its own, named after it.

    All or nothing: if any entry is invalid, nothing is added. A host
    already on an asset of the client is refused (409), so adding the same
    discovery twice cannot create duplicates."""
    if not body.assets:
        raise HTTPException(400, "No host selected")

    hosts = [item.target for item in body.assets]
    describe(request, resource=hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts", hosts=some(hosts))
    targets: list[str] = []  # normalized, in the order of body.assets
    for item in body.assets:
        if not item.name or not item.name.strip():
            raise HTTPException(400, f"Name is required for {item.target}")
        try:
            addr = ipaddress.ip_address(item.target.strip())
        except ValueError:
            raise HTTPException(400, f"Not an IP address: {item.target}")
        if addr.version != 4 or not addr.is_private:
            raise HTTPException(400, f"Only private IPv4 addresses can be added: {item.target}")
        target = str(addr)
        if target in targets:
            raise HTTPException(400, f"Duplicate host in selection: {target}")
        targets.append(target)
        _require_references_in_workspace(db, user["ws"], {
            "parent_id": item.parent_id,
            "default_credential_id": item.default_credential_id,
        })

    known = known_targets(db, user["ws"])
    already = [f"{t} (asset \"{known[t][1]}\")" for t in targets if t in known]
    if already:
        raise HTTPException(409, f"Already in assets: {', '.join(already)}")

    added = []
    for item, target in zip(body.assets, targets):
        if item.parent_id is not None:
            asset_id = item.parent_id
        else:
            a = models.Asset(
                workspace_id=user["ws"],
                name=item.name.strip(),
                description=item.description or "",
                default_credential_id=item.default_credential_id,
                tags_json="[]",
            )
            db.add(a)
            db.flush()  # assigns a.id for the target row
            asset_id = a.id
        db.add(models.AssetTarget(
            workspace_id=user["ws"],
            asset_id=asset_id,
            target=target,
            name=_alias(item.name, target),
            credential_id=item.default_credential_id,
        ))
        added.append((asset_id, target, _alias(item.name, target)))

    db.commit()
    names = dict(db.query(models.Asset.id, models.Asset.name).filter(
        models.Asset.workspace_id == user["ws"],
        models.Asset.id.in_({asset_id for asset_id, _, _ in added}),
    ).all())
    describe(request, folders=some(sorted(set(names.values()))))
    logger.info("Added %d discovered host(s) to the assets", len(added))
    return {"added": [
        {"target": target, "name": alias, "asset_id": asset_id, "asset_name": names.get(asset_id)}
        for asset_id, target, alias in added
    ]}


@router.patch("/{asset_id}")
def update_asset(
    request: Request,
    asset_id: int,
    body: AssetUpdate,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    a = db.query(models.Asset).filter(
        models.Asset.workspace_id == user["ws"],
        models.Asset.id == asset_id,
    ).first()
    if not a:
        raise HTTPException(404, "Asset not found")

    before = _said(db, a)
    describe(request, resource=a.name)
    data = body.model_dump(exclude_unset=True)
    _require_references_in_workspace(db, user["ws"], data)
    if "name" in data and data["name"]:
        a.name = data["name"].strip()
    if "description" in data:
        a.description = data["description"] or ""
    if "parent_id" in data:
        if data["parent_id"] == asset_id:
            raise HTTPException(400, "Asset cannot be its own parent")
        a.parent_id = data["parent_id"]
    if "owner" in data:
        a.owner = data["owner"] or ""
    if "default_profile_id" in data:
        a.default_profile_id = data["default_profile_id"]
    if "default_credential_id" in data:
        a.default_credential_id = data["default_credential_id"]
    if "tags" in data:
        a.tags_json = json.dumps(data["tags"] or [])
    if "sla_overrides" in data:
        a.sla_overrides_json = json.dumps(data["sla_overrides"]) if data["sla_overrides"] else None
    if "parent_id" in data or "sla_overrides" in data:
        # The asset inherits another folder's context, or other deadlines.
        db.flush()
        BusinessContextRepository(db).recompute_priorities(user["ws"])

    db.commit()
    db.refresh(a)
    describe(request, changes=changed(before, _said(db, a)))
    return _serialize(a, db)


@router.delete("/{asset_id}")
def delete_asset(
    request: Request,
    asset_id: int,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    a = db.query(models.Asset).filter(
        models.Asset.workspace_id == user["ws"],
        models.Asset.id == asset_id,
    ).first()
    if not a:
        raise HTTPException(404, "Asset not found")

    describe(request, resource=a.name, targets=some(
        target for (target,) in db.query(models.AssetTarget.target).filter(
            models.AssetTarget.workspace_id == user["ws"], models.AssetTarget.asset_id == asset_id,
        ).order_by(models.AssetTarget.id)
    ))

    # Reparent children to this asset's parent (or top-level)
    db.query(models.Asset).filter(
        models.Asset.workspace_id == user["ws"],
        models.Asset.parent_id == asset_id,
    ).update({models.Asset.parent_id: a.parent_id}, synchronize_session="fetch")

    # Unlink jobs
    db.query(models.ScanJob).filter(
        models.ScanJob.workspace_id == user["ws"],
        models.ScanJob.asset_id == asset_id,
    ).update({models.ScanJob.asset_id: None}, synchronize_session="fetch")

    # The business context said about the asset and its targets goes with it
    # (the foreign keys cascade too; SQLite does not enforce them).
    target_ids = select(models.AssetTarget.id).where(
        models.AssetTarget.workspace_id == user["ws"], models.AssetTarget.asset_id == asset_id
    )
    db.execute(delete(models.BusinessContext).where(
        models.BusinessContext.workspace_id == user["ws"],
        or_(models.BusinessContext.asset_id == asset_id, models.BusinessContext.asset_target_id.in_(target_ids)),
    ))
    db.delete(a)
    db.flush()
    BusinessContextRepository(db).recompute_priorities(user["ws"])
    db.commit()
    return {"ok": True, "deleted_asset_id": asset_id}


@router.get("/{asset_id}")
def asset_detail(
    asset_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    a = db.query(models.Asset).filter(
        models.Asset.workspace_id == user["ws"],
        models.Asset.id == asset_id,
    ).first()
    if not a:
        raise HTTPException(404, "Asset not found")
    return _serialize(a, db)


@router.get("/{asset_id}/jobs")
def asset_jobs(
    asset_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """All scan jobs tagged with this asset."""
    rows = (
        db.query(models.ScanJob)
        .filter(
            models.ScanJob.workspace_id == user["ws"],
            models.ScanJob.asset_id == asset_id,
        )
        .order_by(models.ScanJob.created_at.desc())
        .all()
    )
    # Findings of each job, by severity.
    counts: dict[int, dict[str, int]] = {}
    if rows:
        for job_id, severity, n in (
            db.query(models.Finding.job_id, models.Finding.severity, func.count(models.Finding.id))
            .filter(models.Finding.workspace_id == user["ws"], models.Finding.job_id.in_([j.id for j in rows]))
            .group_by(models.Finding.job_id, models.Finding.severity)
        ):
            counts.setdefault(job_id, {})[severity] = n
    return [
        {
            "id": j.id,
            "target": j.target,
            "profile_id": j.profile_id,
            "status": j.status,
            "scan_type": j.scan_type or "internal",
            "created_at": j.created_at.isoformat() if j.created_at else None,
            "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            "findings": counts.get(j.id, {}),
            # None while the scan has not reported yet.
            "findings_total": sum(counts.get(j.id, {}).values()) if j.status == "done" or j.id in counts else None,
        }
        for j in rows
    ]


@router.get("/{asset_id}/targets")
def asset_targets(
    asset_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Distinct targets in this asset, with last-scan + finding count."""
    rows = (
        db.query(models.ScanJob)
        .filter(
            models.ScanJob.workspace_id == user["ws"],
            models.ScanJob.asset_id == asset_id,
        )
        .all()
    )
    by_target: dict[str, dict] = {}
    for j in rows:
        slot = by_target.setdefault(j.target, {
            "target": j.target,
            "scans": 0,
            "last_scan_at": None,
            "findings": 0,
        })
        slot["scans"] += 1
        if j.created_at and (slot["last_scan_at"] is None or j.created_at > slot["last_scan_at"]):
            slot["last_scan_at"] = j.created_at

    if rows:
        job_ids = [j.id for j in rows]
        f_rows = (
            db.query(models.Finding.job_id, models.Finding.target)
            .filter(
                models.Finding.workspace_id == user["ws"],
                models.Finding.job_id.in_(job_ids),
            )
            .all()
        )
        # group findings count by target — match via job lookup
        job_to_target = {j.id: j.target for j in rows}
        for jid, _t in f_rows:
            t = job_to_target.get(jid)
            if t and t in by_target:
                by_target[t]["findings"] += 1

    # Registered targets that have not been scanned yet still belong here.
    registered = (
        db.query(models.AssetTarget)
        .filter(
            models.AssetTarget.workspace_id == user["ws"],
            models.AssetTarget.asset_id == asset_id,
        )
        .all()
    )
    aliases: dict[str, models.AssetTarget] = {}
    for reg in registered:
        by_target.setdefault(reg.target, {
            "target": reg.target,
            "scans": 0,
            "last_scan_at": None,
            "findings": 0,
        })
        aliases[reg.target] = reg

    contexts = BusinessContextRepository(db).load_index(user["ws"])
    out = []
    for slot in by_target.values():
        reg = aliases.get(slot["target"])
        context = (contexts.context_of(Subject(SubjectKind.TARGET, reg.id)) if reg
                   else contexts.context_for(FindingSubject(slot["target"], asset_id)))
        out.append({
            **slot,
            # Registered targets carry a business context (/business-context/target/<id>).
            "id": reg.id if reg else None,
            "name": reg.name if reg else None,
            "credential_id": reg.credential_id if reg else None,
            "last_scan_at": slot["last_scan_at"].isoformat() if slot["last_scan_at"] else None,
            # What the target inherits or was told (app.business_context).
            "context": {
                "criticality": context.criticality,
                "criticality_known": context.values.criticality is not None,
                "exposure": context.values.exposure.value if context.values.exposure else None,
                "environment": context.values.environment.value if context.values.environment else None,
            },
        })
    out.sort(key=lambda x: x["target"])
    return out


@router.get("/targets/overview")
def target_overview(
    request: Request,
    target: str,
    asset_id: int | None = None,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Everything about one target (a machine) of the client: every scan of
    it with its findings counted and what changed since the previous scan,
    the findings of its last completed scan and the services it exposes.

    Scans are those of the client on this target, whichever folder they are
    tagged to (or none). `asset_id`, the folder the page was opened from,
    only picks the business context shown."""
    ws = user["ws"]
    target = target.strip()
    describe(request, resource=target)
    if not target:
        raise HTTPException(400, "target is required")
    if asset_id is not None and not db.query(models.Asset.id).filter(
        models.Asset.workspace_id == ws, models.Asset.id == asset_id
    ).first():
        raise HTTPException(404, "Asset not found")

    jobs = (
        db.query(models.ScanJob)
        .filter(models.ScanJob.workspace_id == ws, models.ScanJob.target == target)
        .order_by(models.ScanJob.created_at.desc(), models.ScanJob.id.desc())
        .all()
    )
    registered = (
        db.query(models.AssetTarget)
        .filter(models.AssetTarget.workspace_id == ws, models.AssetTarget.target == target)
        .all()
    )
    if not jobs and not registered:
        raise HTTPException(404, "Target not found")

    rows_by_job: dict[int, list] = {j.id: [] for j in jobs}
    if jobs:
        rows = db.query(
            models.Finding.job_id, models.Finding.fingerprint, models.Finding.severity,
            models.Finding.risk_score, models.Finding.is_kev, models.Finding.priority,
        ).filter(models.Finding.workspace_id == ws, models.Finding.job_id.in_(list(rows_by_job)))
        for row in rows:
            rows_by_job[row.job_id].append(target_history.ScanFinding(
                fingerprint=row.fingerprint, severity=row.severity, risk_score=row.risk_score,
                is_kev=bool(row.is_kev), priority=row.priority,
            ))
    scans = [
        target_history.TargetScan(j.id, j.status, _utc(j.created_at), tuple(rows_by_job[j.id]),
                                  target_history.series_of(j.scan_type))
        for j in jobs
    ]
    summaries = target_history.summarize(scans)
    current = target_history.last_completed(scans)

    # Folders the target belongs to: registered on, or scans tagged to.
    folder_ids = {r.asset_id for r in registered} | {j.asset_id for j in jobs if j.asset_id}
    folder_names = dict(
        db.query(models.Asset.id, models.Asset.name).filter(
            models.Asset.workspace_id == ws, models.Asset.id.in_(folder_ids or {0})
        ).all()
    )
    profile_ids = {j.profile_id for j in jobs if j.profile_id}
    profile_names = dict(
        db.query(models.Profile.id, models.Profile.name).filter(
            models.Profile.workspace_id == ws, models.Profile.id.in_(profile_ids or {0})
        ).all()
    )
    probe_ids = {j.probe_id for j in jobs if j.probe_id}
    probe_names = dict(
        db.query(models.Probe.id, models.Probe.name).filter(
            models.Probe.workspace_id == ws, models.Probe.id.in_(probe_ids or {0})
        ).all()
    )

    reg = next((r for r in registered if r.asset_id == asset_id), None)
    alias = reg.name if reg and reg.name else next((r.name for r in registered if r.name), None)
    contexts = BusinessContextRepository(db).load_index(ws)
    context = (contexts.context_of(Subject(SubjectKind.TARGET, reg.id)) if reg
               else contexts.context_for(FindingSubject(target, asset_id)))

    def iso(moment):
        return moment.isoformat() if moment else None

    def scan_row(j: models.ScanJob) -> dict:
        s = summaries[j.id]
        started, finished = _utc(j.started_at), _utc(j.finished_at)
        return {
            "id": j.id,
            "status": j.status,
            "scan_type": j.scan_type or "internal",
            "profile_id": j.profile_id,
            "profile_name": profile_names.get(j.profile_id),
            "asset_id": j.asset_id,
            "asset_name": folder_names.get(j.asset_id),
            "runs_on": j.runs_on or "platform",
            "probe_name": probe_names.get(j.probe_id),
            "created_at": iso(j.created_at),
            "started_at": iso(j.started_at),
            "finished_at": iso(j.finished_at),
            "duration_s": round((finished - started).total_seconds()) if started and finished else None,
            "findings": s.counts,
            "total": s.total,
            "kev": s.kev,
            "max_risk": s.max_risk,
            "new": s.new,
            "fixed": s.fixed,
            "baseline": s.baseline,
        }

    findings, fixed, services = [], [], []
    current_summary = target_history.combined([summaries[s.job_id] for s in current]) if current else None
    if current:
        seen = target_history.first_seen(scans)
        current_rows = (
            db.query(models.Finding)
            .filter(models.Finding.workspace_id == ws, models.Finding.job_id.in_([s.job_id for s in current]))
            .order_by(models.Finding.risk_score.desc().nullslast(), models.Finding.id)
            .all()
        )
        for f in current_rows:
            first, count = seen.get(f.fingerprint, (None, 1))
            findings.append({**serialize_finding(f), "first_seen_at": iso(first), "seen_in": count,
                             "is_new": f.fingerprint in current_summary.new_fingerprints})
        services = [
            {"port": s.port, "protocol": s.protocol, "service": s.service, "banner": s.banner}
            for s in target_history.open_services(
                [f.evidence for f in current_rows if f.plugin_id.startswith("net.port.")]
            )
        ]
        # Fixed since the previous completed scan: what that scan reported
        # and the last one no longer does.
        gone = current_summary.fixed_fingerprints
        previous = [p.job_id for s in current if (p := target_history.previous_completed(scans, s.job_id))]
        if gone and previous:
            fixed = [
                {"id": f.id, "title": f.title, "severity": f.severity, "risk_score": f.risk_score,
                 "job_id": f.job_id, "fingerprint": f.fingerprint}
                for f in db.query(models.Finding)
                .filter(models.Finding.workspace_id == ws, models.Finding.job_id.in_(previous),
                        models.Finding.fingerprint.in_(list(gone)))
                .order_by(models.Finding.risk_score.desc().nullslast(), models.Finding.id)
            ]

    last_done = next((j for j in jobs if current and j.id == current[0].job_id), None)
    return {
        "target": target,
        "name": alias,
        "target_id": reg.id if reg else None,
        "folders": [
            {"id": fid, "name": folder_names[fid], "registered": any(r.asset_id == fid for r in registered)}
            for fid in sorted(folder_names, key=lambda i: folder_names[i].lower())
        ],
        "context": {
            "criticality": context.criticality,
            "criticality_known": context.values.criticality is not None,
            "exposure": context.values.exposure.value if context.values.exposure else None,
            "environment": context.values.environment.value if context.values.environment else None,
        },
        "summary": {
            "scans": len(jobs),
            "done": sum(1 for j in jobs if j.status == "done"),
            "failed": sum(1 for j in jobs if j.status == "failed"),
            "active": sum(1 for j in jobs if j.status in ("queued", "running", "processing", "analyzing")),
            "first_scan_at": iso(min((j.created_at for j in jobs if j.created_at), default=None)),
            "last_scan_at": iso(max((j.created_at for j in jobs if j.created_at), default=None)),
        },
        "current": {
            "job_id": current[0].job_id,
            # A network device has two: its last scan, and its last version checks.
            "job_ids": [s.job_id for s in current],
            "scanned_at": iso(last_done.finished_at or last_done.created_at),
            "findings": current_summary.counts,
            "total": current_summary.total,
            "kev": current_summary.kev,
            "max_risk": current_summary.max_risk,
            "priorities": current_summary.priorities,
            "new": current_summary.new,
            "fixed": current_summary.fixed,
            "baseline": current_summary.baseline,
        } if current else None,
        "jobs": [scan_row(j) for j in jobs],
        "findings": findings,
        "fixed_findings": fixed,
        "services": services,
    }


def _utc(moment: datetime | None) -> datetime | None:
    """Columns are UTC; SQLite returns them without timezone, Postgres with."""
    if moment is None or moment.tzinfo is not None:
        return moment
    return moment.replace(tzinfo=timezone.utc)


class TargetRename(BaseModel):
    target: str
    name: str | None = None  # empty: back to the bare address


@router.patch("/{asset_id}/targets")
def rename_target(
    request: Request,
    asset_id: int,
    body: TargetRename,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Give a target of the asset an alias (or remove it). A target only
    known from its scans gets registered on the asset with it."""
    a = db.query(models.Asset).filter(
        models.Asset.workspace_id == user["ws"],
        models.Asset.id == asset_id,
    ).first()
    if not a:
        raise HTTPException(404, "Asset not found")
    target = (body.target or "").strip()
    reg = db.query(models.AssetTarget).filter(
        models.AssetTarget.workspace_id == user["ws"],
        models.AssetTarget.asset_id == asset_id,
        models.AssetTarget.target == target,
    ).first()
    if reg is None:
        scanned = db.query(models.ScanJob.id).filter(
            models.ScanJob.workspace_id == user["ws"],
            models.ScanJob.asset_id == asset_id,
            models.ScanJob.target == target,
        ).first()
        if not target or not scanned:
            raise HTTPException(404, "Target not found in this asset")
        reg = models.AssetTarget(workspace_id=user["ws"], asset_id=asset_id, target=target)
        db.add(reg)
    alias = _alias(body.name or "", target)
    describe(request, resource=target, folder=a.name, changes=changed({"name": reg.name}, {"name": alias}))
    reg.name = alias
    db.commit()
    return {"id": reg.id, "target": target, "name": reg.name}
