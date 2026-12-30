"""
Threat Intel API — fused NVD + EPSS + CISA KEV per CVE.

Endpoints:
  GET /threat-intel/cves          — paginated, filterable, sortable list
  GET /threat-intel/cves/{cve_id} — single-CVE detail
  GET /threat-intel/cves/{cve_id}/affected — where it is on the open client's fleet
  GET /threat-intel/stats         — summary counters (used for dashboard tiles)
  POST /threat-intel/refresh      — rebuild the table if the datasets changed

The fusion is stored in a table by the datasets worker: these endpoints are
database queries, never a reload of the dataset files.
"""
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.activity.record import describe
from app.api.deps import get_db, require_role, require_shared_reader
from app.core.config import settings
from app.core.job_queue import get_job_queue
from app.threat_intel import aggregator, exposure

logger = logging.getLogger("v0cday.api.threat_intel")
router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])


@router.get("/stats")
def stats(
    user=Depends(require_shared_reader("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Summary counters for the Threat Intel page header / dashboard tiles."""
    return aggregator.stats(db)


@router.get("/cves")
def list_cves(
    q: str = Query("", description="Free-text search (CVE-ID / vendor / product / summary); a full CVE-ID is also looked up in the NVD history"),
    severity: Optional[str] = Query(None, description="Comma-separated: critical,high,medium,low"),
    kev_only: bool = Query(False),
    ransomware_only: bool = Query(False),
    min_epss: Optional[float] = Query(None, ge=0.0, le=1.0),
    min_cvss: Optional[float] = Query(None, ge=0.0, le=10.0),
    on_fleet: bool = Query(False, description="Only the CVEs found on the open client's fleet"),
    sort: str = Query("threat_score", description="threat_score | cvss | epss | kev_due | kev_added"),
    order: str = Query("desc", description="asc | desc"),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    user=Depends(require_shared_reader("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    sev_list = [s.strip() for s in (severity or "").split(",") if s.strip()] or None
    # The catalog is shared; the fleet is the open client's (none on Root).
    client_id = user.get("ws")
    if on_fleet and client_id is None:
        raise HTTPException(400, "Open a client to filter on its fleet")
    return aggregator.query(
        db,
        q=q, severity=sev_list,
        kev_only=kev_only, ransomware_only=ransomware_only,
        min_epss=min_epss, min_cvss=min_cvss,
        sort=sort, order=order,
        page=page, per_page=per_page,
        fleet_workspace=client_id, on_fleet_only=on_fleet,
    )


@router.get("/cves/{cve_id}")
def get_cve(
    cve_id: str,
    user=Depends(require_shared_reader("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    rec = aggregator.detail(db, cve_id)
    if not rec:
        raise HTTPException(404, f"CVE not found in Threat Intel: {cve_id}")
    return rec


@router.get("/cves/{cve_id}/affected")
def affected_assets(
    cve_id: str,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Devices and scan targets of the open client whose current findings
    name this CVE."""
    return exposure.affected_places(db, user["ws"], cve_id)


@router.post("/refresh")
def refresh_cache(
    request: Request,
    user=Depends(require_shared_reader("admin", "analyst")),
):
    """Queue a rebuild of the Threat Intel table (shared by every client);
    the worker skips it when the datasets did not change."""
    from redis import Redis
    from redis.exceptions import RedisError

    from app.core.job_queue import QueueUnavailableError

    try:
        queued = aggregator.request_rebuild(
            Redis.from_url(settings.REDIS_URL), get_job_queue().enqueue_threat_intel_rebuild,
        )
    except (RedisError, QueueUnavailableError) as exc:
        logger.warning("Threat Intel rebuild not queued: %s", exc)
        raise HTTPException(503, "The rebuild cannot be queued now: try again later") from None
    logger.info("Threat Intel rebuild requested by %s (queued=%s)", user.get("sub", "?"), queued)
    describe(request, queued=queued)  # False: one was already waiting
    return {"ok": True, "queued": queued}
