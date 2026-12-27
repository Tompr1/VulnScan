"""
AI Analysis API — endpoints for multi-provider AI deep analysis of scan findings.
"""
import json
import logging
from datetime import datetime, timezone

import redis
from rq import Queue
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.activity.record import FAILED, changed, describe, public_url
from app.activity.scans import describe_scan
from app.db import models
from app.ai.providers import DB_PROVIDER_PREFIX
from app.core.config import settings
from app.api.deps import get_db, require_role

logger = logging.getLogger("v0cday.api.ai")

router = APIRouter(prefix="/ai", tags=["ai"])

VALID_MODES = {"validate", "full", "full_exploit", "validate_then_exploit"}


def _redis():
    return redis.from_url(settings.REDIS_URL, decode_responses=True)


# ─────────────────────────────────────────────────────────────────────────
# AI Provider management
# ─────────────────────────────────────────────────────────────────────────

_VALID_PROVIDER_TYPES = {"openai", "claude_api", "gemini", "mistral", "azure_openai", "openai_compat"}

# The OpenAI SDK appends the route itself, so `endpoint` must be the BASE url.
# Pasting the full chat-completions URL from a provider's docs is an easy
# mistake and fails with a bare 404 from a doubled path
# (…/v1/chat/completions/chat/completions), which says nothing about the cause.
_ENDPOINT_SUFFIXES = ("/chat/completions", "/completions", "/responses")


def _gemini_extra(extra: dict) -> dict:
    """Validate the free-tier options of a Gemini provider (extra_json)."""
    from app.ai.gemini import DEFAULT_FREE_RPM

    free = extra.get("free_tier", True)
    if not isinstance(free, bool):
        raise HTTPException(400, "free_tier must be true or false")
    rpm = extra.get("rpm", DEFAULT_FREE_RPM)
    if isinstance(rpm, bool) or not isinstance(rpm, int) or not 1 <= rpm <= 1000:
        raise HTTPException(400, "rpm (requests per minute) must be a whole number from 1 to 1000")
    return {**extra, "free_tier": free, "rpm": rpm}


def _tier_fields(provider_type: str, extra_json: str | None) -> dict:
    """free_tier / rpm shown next to a Gemini provider; nothing for others."""
    if provider_type != "gemini":
        return {}
    from app.ai.gemini import GeminiOptions
    try:
        extra = json.loads(extra_json or "{}")
    except ValueError:
        extra = {}
    opts = GeminiOptions.from_extra(extra if isinstance(extra, dict) else {})
    return {"free_tier": opts.free_tier, "rpm": opts.rpm}


def _provider_said(row: models.AiProviderConfig) -> dict:
    """What the activity log says of a provider: never its key."""
    return {
        "type": row.provider_type, "name": row.name, "model": row.model,
        "endpoint": public_url(row.endpoint or "") or None, "enabled": row.enabled,
        **_tier_fields(row.provider_type, row.extra_json),
    }


def _normalize_endpoint(url: str | None) -> str | None:
    if not url:
        return url
    cleaned = url.strip().rstrip("/")
    for suffix in _ENDPOINT_SUFFIXES:
        if cleaned.lower().endswith(suffix):
            cleaned = cleaned[: -len(suffix)].rstrip("/")
            break
    return cleaned or None


@router.get("/providers")
def list_providers(
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Return merged list of AI providers from DB, env vars, and CLI detection."""
    from app.ai.providers import detect_cli_providers

    ws = user["ws"]
    providers = []
    seen_types = set()

    # 1. DB-configured providers (highest priority)
    db_rows = (
        db.query(models.AiProviderConfig)
        .filter(models.AiProviderConfig.workspace_id == ws)
        .order_by(models.AiProviderConfig.id)
        .all()
    )
    for r in db_rows:
        seen_types.add(r.provider_type)
        providers.append({
            "id": r.id,
            # `id` is the DB row id — the Test/Enable/Delete buttons need it.
            # `key` is what /ai/analyze and auto_ai_analysis.provider accept.
            # Row-addressed so two providers of the same type stay distinct.
            "key": f"{DB_PROVIDER_PREFIX}{r.id}",
            "provider_type": r.provider_type,
            "name": r.name,
            "model": r.model,
            "endpoint": r.endpoint or "",
            "enabled": r.enabled,
            "source": "db",
            **_tier_fields(r.provider_type, r.extra_json),
        })

    # 2. Env-configured providers (skip if DB has same type)
    for ep in settings.available_ai_providers():
        if ep["id"] not in seen_types:
            seen_types.add(ep["id"])
            providers.append({
                "id": ep["id"],
                "key": ep["id"],
                "provider_type": ep["id"],
                "name": ep["name"],
                "model": ep["model"],
                "endpoint": "",
                "enabled": True,
                "source": "env",
                **({"free_tier": settings.GEMINI_FREE_TIER, "rpm": settings.GEMINI_RPM}
                   if ep["id"] == "gemini" else {}),
            })

    # 3. CLI-detected providers
    for cli in detect_cli_providers():
        if cli["id"] not in seen_types:
            seen_types.add(cli["id"])
            providers.append({
                "id": cli["id"],
                "key": cli["id"],
                "provider_type": cli["id"],
                "name": cli["name"],
                "model": cli["model"],
                "endpoint": "",
                "enabled": True,
                "source": "cli",
            })

    return {"providers": providers}


@router.post("/providers")
def create_provider(
    request: Request,
    body: dict,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Add a new AI provider with API key (admin only)."""
    from app.core.crypto import encrypt_str

    provider_type = (body.get("provider_type") or "").strip()
    if provider_type not in _VALID_PROVIDER_TYPES:
        raise HTTPException(400, f"Invalid provider type: {provider_type}. Valid: {sorted(_VALID_PROVIDER_TYPES)}")

    name = (body.get("name") or "").strip()
    model = (body.get("model") or "").strip()
    api_key = (body.get("api_key") or "").strip()
    endpoint = _normalize_endpoint(body.get("endpoint"))
    extra = body.get("extra") or {}
    if not isinstance(extra, dict):
        raise HTTPException(400, "extra must be an object")
    if provider_type == "gemini":
        extra = _gemini_extra(extra)

    if not name:
        raise HTTPException(400, "Name is required")
    if not model:
        raise HTTPException(400, "Model is required")
    # API key is optional for openai_compat (local LLMs like Ollama, LM Studio)
    if not api_key and provider_type not in ("openai_compat",):
        raise HTTPException(400, "API key is required")

    row = models.AiProviderConfig(
        workspace_id=user["ws"],
        provider_type=provider_type,
        name=name,
        model=model,
        api_key_enc=encrypt_str(api_key) if api_key else None,
        endpoint=endpoint,
        extra_json=json.dumps(extra) if extra else "{}",
        enabled=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    describe(request, resource=row.name, resource_id=row.id, **_provider_said(row))
    return {"id": row.id, "ok": True}


@router.put("/providers/{provider_id}")
def update_provider(
    request: Request,
    provider_id: int,
    body: dict,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Update an AI provider config (admin only)."""
    from app.core.crypto import encrypt_str

    row = (
        db.query(models.AiProviderConfig)
        .filter(
            models.AiProviderConfig.id == provider_id,
            models.AiProviderConfig.workspace_id == user["ws"],
        )
        .first()
    )
    if not row:
        raise HTTPException(404, "Provider not found")

    before = _provider_said(row)
    describe(request, resource=row.name)
    if "name" in body and body["name"]:
        row.name = body["name"].strip()
    if "model" in body and body["model"]:
        row.model = body["model"].strip()
    if "api_key" in body and body["api_key"]:
        row.api_key_enc = encrypt_str(body["api_key"].strip())
    if "endpoint" in body:
        row.endpoint = _normalize_endpoint(body["endpoint"])
    if "enabled" in body:
        row.enabled = bool(body["enabled"])
    if "extra" in body:
        extra = body["extra"] or {}
        if not isinstance(extra, dict):
            raise HTTPException(400, "extra must be an object")
        if row.provider_type == "gemini":
            extra = _gemini_extra(extra)
        row.extra_json = json.dumps(extra)

    describe(request, changes=changed(before, _provider_said(row)), replaced=["api_key"] if body.get("api_key") else [])
    db.commit()
    return {"ok": True}


@router.delete("/providers/{provider_id}")
def delete_provider(
    request: Request,
    provider_id: int,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Delete an AI provider config (admin only)."""
    row = (
        db.query(models.AiProviderConfig)
        .filter(
            models.AiProviderConfig.id == provider_id,
            models.AiProviderConfig.workspace_id == user["ws"],
        )
        .first()
    )
    if not row:
        raise HTTPException(404, "Provider not found")
    describe(request, resource=row.name, **_provider_said(row))
    db.delete(row)
    db.commit()
    return {"ok": True}


@router.post("/providers/{provider_id}/test")
def test_provider(
    request: Request,
    provider_id: int,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Send a test prompt to verify provider configuration works."""
    from app.ai.providers import get_provider_from_db_config

    row = (
        db.query(models.AiProviderConfig)
        .filter(
            models.AiProviderConfig.id == provider_id,
            models.AiProviderConfig.workspace_id == user["ws"],
        )
        .first()
    )
    if not row:
        raise HTTPException(404, "Provider not found")

    describe(request, resource=row.name, model=row.model)
    try:
        provider = get_provider_from_db_config(row)
        resp = provider.generate(
            system_prompt="You are a helpful assistant. Respond in JSON.",
            user_prompt='Respond with exactly: {"status": "ok", "message": "v0cday AI test successful"}',
            # Thinking models (Gemini 2.5+, o-series) spend part of the output
            # budget reasoning: at 100 tokens the answer was cut off.
            max_tokens=1024,
        )
        return {"ok": True, "model": resp.model, "tokens": resp.tokens_used, "response": resp.content[:200]}
    except Exception as e:
        describe(request, outcome=FAILED)
        return {"ok": False, "error": str(e)[:500]}


@router.post("/providers/gemini/models")
def gemini_models(
    body: dict,
    user=Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Models a Gemini key can use, newest Flash first. Costs no request quota.

    Takes either the key being typed in the Add modal ({"api_key"}) or a saved
    provider ({"provider_id"}), whose stored key never leaves the server.
    """
    from app.ai.gemini import GeminiError, list_models
    from app.core.crypto import decrypt_str

    api_key = (body.get("api_key") or "").strip()
    if not api_key and body.get("provider_id") is not None:
        row = (
            db.query(models.AiProviderConfig)
            .filter(
                models.AiProviderConfig.id == body.get("provider_id"),
                models.AiProviderConfig.workspace_id == user["ws"],
                models.AiProviderConfig.provider_type == "gemini",
            )
            .first()
        )
        if not row:
            raise HTTPException(404, "Provider not found")
        api_key = decrypt_str(row.api_key_enc) if row.api_key_enc else ""
    if not api_key:
        raise HTTPException(400, "api_key or provider_id is required")
    try:
        return {"models": list_models(api_key)}
    except GeminiError as e:
        raise HTTPException(400, str(e))


def _provider_name(db: Session, workspace_id: int, provider: str) -> str:
    """A saved provider is addressed by its row ("db:3"): its name, for the log."""
    row_id = provider.removeprefix(DB_PROVIDER_PREFIX)
    if provider.startswith(DB_PROVIDER_PREFIX) and row_id.isdigit():
        row = db.get(models.AiProviderConfig, int(row_id))
        if row is not None and row.workspace_id == workspace_id:
            return row.name
    return provider


# ─────────────────────────────────────────────────────────────────────────
# POST /ai/analyze — start AI analysis
# ─────────────────────────────────────────────────────────────────────────

@router.post("/analyze")
def start_analysis(
    request: Request,
    body: dict,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Start an AI deep analysis on a completed scan job."""
    job_id = body.get("job_id")
    provider = body.get("provider", "")
    mode = body.get("mode", "validate")

    if not job_id:
        raise HTTPException(400, "job_id is required")
    if mode not in VALID_MODES:
        raise HTTPException(400, f"Invalid mode: {mode}. Valid: {', '.join(VALID_MODES)}")

    # Validate provider is available (DB + env + CLI)
    from app.ai.providers import detect_cli_providers
    available = set()
    # DB providers: both the row-addressed key and the bare type, so settings
    # saved before row-addressing existed keep working.
    for r in db.query(models.AiProviderConfig).filter(
        models.AiProviderConfig.workspace_id == user["ws"],
        models.AiProviderConfig.enabled == True,
    ).all():
        available.add(f"{DB_PROVIDER_PREFIX}{r.id}")
        available.add(r.provider_type)
    # Env providers
    for p in settings.available_ai_providers():
        available.add(p["id"])
    # CLI providers
    for c in detect_cli_providers():
        available.add(c["id"])

    if not available:
        raise HTTPException(400, "No AI providers configured. Add one via Settings > AI Providers")
    if provider not in available:
        raise HTTPException(400, f"Provider '{provider}' not available. Available: {', '.join(sorted(available))}")

    # Validate job exists and belongs to workspace
    job = db.query(models.ScanJob).filter(
        models.ScanJob.id == job_id,
        models.ScanJob.workspace_id == user["ws"],
    ).first()
    if not job:
        raise HTTPException(404, "Job not found")
    describe_scan(request, db, job, provider=_provider_name(db, user["ws"], provider), mode=mode)
    if job.status != "done":
        raise HTTPException(400, f"Job must be completed first (current status: {job.status})")

    # Check for findings
    finding_count = db.query(models.Finding).filter(
        models.Finding.job_id == job_id,
    ).count()
    if finding_count == 0:
        raise HTTPException(400, "No findings to analyze")

    # Dedup: check if same analysis is already running
    r = _redis()
    lock_key = f"ai_analysis:{job_id}:{provider}:{mode}"
    if not r.set(lock_key, "1", nx=True, ex=900):
        # Check if there's an existing analysis still running
        existing = db.query(models.AiAnalysis).filter(
            models.AiAnalysis.job_id == job_id,
            models.AiAnalysis.provider == provider,
            models.AiAnalysis.mode == mode,
            models.AiAnalysis.status.in_(["queued", "running"]),
        ).first()
        if existing:
            return {"analysis_id": existing.id, "status": existing.status, "message": "Analysis already in progress"}
        # Lock exists but no running analysis — clear stale lock
        r.delete(lock_key)
        r.set(lock_key, "1", nx=True, ex=900)

    # Create analysis record
    analysis = models.AiAnalysis(
        workspace_id=user["ws"],
        job_id=job_id,
        provider=provider,
        mode=mode,
        status="queued",
        progress_json=json.dumps({"pct": 0, "step": "Queued..."}),
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # Enqueue RQ task on "ai" queue
    try:
        redis_conn = redis.from_url(settings.REDIS_URL)
        q = Queue("ai", connection=redis_conn)
        from app.worker_tasks import run_ai_analysis
        q.enqueue(run_ai_analysis, analysis.id, job_timeout=settings.AI_ANALYSIS_TIMEOUT)
        logger.info("AI analysis #%d queued: job=%d provider=%s mode=%s", analysis.id, job_id, provider, mode)
    except Exception as e:
        analysis.status = "failed"
        analysis.error = f"Failed to enqueue: {e}"
        db.commit()
        r.delete(lock_key)
        raise HTTPException(500, f"Failed to enqueue analysis: {e}")

    return {
        "analysis_id": analysis.id,
        "status": "queued",
        "provider": provider,
        "mode": mode,
        "findings_count": finding_count,
    }


# ─────────────────────────────────────────────────────────────────────────
# GET /ai/status/{analysis_id} — poll analysis progress
# ─────────────────────────────────────────────────────────────────────────

@router.get("/status/{analysis_id}")
def analysis_status(
    analysis_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Poll the status/progress of an AI analysis."""
    analysis = db.query(models.AiAnalysis).filter(
        models.AiAnalysis.id == analysis_id,
        models.AiAnalysis.workspace_id == user["ws"],
    ).first()
    if not analysis:
        raise HTTPException(404, "Analysis not found")

    progress = {}
    if analysis.progress_json:
        try:
            progress = json.loads(analysis.progress_json)
        except Exception:
            pass

    result = {
        "id": analysis.id,
        "status": analysis.status,
        "provider": analysis.provider,
        "mode": analysis.mode,
        "progress": progress,
        "token_usage": analysis.token_usage,
        "duration_seconds": analysis.duration_seconds,
        "error": analysis.error,
        "created_at": analysis.created_at.isoformat() if analysis.created_at else None,
        "finished_at": analysis.finished_at.isoformat() if analysis.finished_at else None,
    }

    # Include results if done
    if analysis.status == "done" and analysis.result_json:
        try:
            result["result"] = json.loads(analysis.result_json)
        except Exception:
            result["result"] = None

    return result


# ─────────────────────────────────────────────────────────────────────────
# GET /ai/results/{job_id} — get all analyses for a job
# ─────────────────────────────────────────────────────────────────────────

@router.get("/results/{job_id}")
def job_analyses(
    job_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
):
    """Get all AI analyses for a scan job (history)."""
    analyses = db.query(models.AiAnalysis).filter(
        models.AiAnalysis.job_id == job_id,
        models.AiAnalysis.workspace_id == user["ws"],
    ).order_by(models.AiAnalysis.created_at.desc()).all()

    results = []
    for a in analyses:
        item = {
            "id": a.id,
            "provider": a.provider,
            "mode": a.mode,
            "status": a.status,
            "token_usage": a.token_usage,
            "duration_seconds": a.duration_seconds,
            "error": a.error,
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "finished_at": a.finished_at.isoformat() if a.finished_at else None,
        }
        if a.status == "done" and a.result_json:
            try:
                item["result"] = json.loads(a.result_json)
            except Exception:
                item["result"] = None
        results.append(item)

    return {"analyses": results}


# ─────────────────────────────────────────────────────────────────────────
# POST /ai/poc — generate PoC for a single finding
# ─────────────────────────────────────────────────────────────────────────

@router.post("/poc")
def generate_poc_endpoint(
    request: Request,
    body: dict,
    user=Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Generate a PoC exploit script for a specific finding.

    Accepts either:
      - { finding_id } — standalone mode, auto-creates/reuses an analysis record
      - { analysis_id, finding_id } — legacy mode tied to an existing analysis
    """
    analysis_id = body.get("analysis_id")
    finding_id = body.get("finding_id")

    if not finding_id:
        raise HTTPException(400, "finding_id is required")

    # Look up finding directly (no job_id filter so it works across jobs)
    finding = db.query(models.Finding).filter(
        models.Finding.id == finding_id,
    ).first()
    if not finding:
        raise HTTPException(404, "Finding not found")

    # Verify the finding's job belongs to this workspace
    job = db.query(models.ScanJob).filter(
        models.ScanJob.id == finding.job_id,
        models.ScanJob.workspace_id == user["ws"],
    ).first()
    if not job:
        raise HTTPException(404, "Finding not found")
    describe(request, resource=finding.title, resource_id=finding.id, scan=job.id, target=public_url(job.target))

    # Resolve or auto-create an analysis record for this job
    if analysis_id:
        analysis = db.query(models.AiAnalysis).filter(
            models.AiAnalysis.id == analysis_id,
            models.AiAnalysis.workspace_id == user["ws"],
        ).first()
        if not analysis:
            raise HTTPException(404, "Analysis not found")
    else:
        # Reuse any existing "done" analysis for this job, or create a poc-only one
        analysis = db.query(models.AiAnalysis).filter(
            models.AiAnalysis.job_id == finding.job_id,
            models.AiAnalysis.workspace_id == user["ws"],
            models.AiAnalysis.status == "done",
        ).order_by(models.AiAnalysis.created_at.desc()).first()

        if not analysis:
            # Pick first available provider
            available = settings.available_ai_providers()
            if not available:
                raise HTTPException(400, "No AI providers configured. Set API keys in .env")
            provider_id = available[0]["id"]

            analysis = models.AiAnalysis(
                workspace_id=user["ws"],
                job_id=finding.job_id,
                provider=provider_id,
                mode="poc_only",
                status="done",
                result_json=json.dumps({}),
                progress_json=json.dumps({"pct": 100, "step": "PoC generation"}),
            )
            db.add(analysis)
            db.commit()
            db.refresh(analysis)

    # Check if PoC already exists
    if analysis.result_json:
        try:
            existing = json.loads(analysis.result_json)
            if str(finding_id) in existing.get("poc_results", {}):
                return {
                    "status": "done",
                    "analysis_id": analysis.id,
                    "poc": existing["poc_results"][str(finding_id)],
                }
        except Exception:
            pass

    # Enqueue PoC generation
    try:
        redis_conn = redis.from_url(settings.REDIS_URL)
        q = Queue("ai", connection=redis_conn)
        from app.worker_tasks import run_ai_poc
        q.enqueue(run_ai_poc, analysis.id, finding_id, job_timeout=120)
        logger.info("PoC generation queued: analysis=%d finding=%d", analysis.id, finding_id)
    except Exception as e:
        raise HTTPException(500, f"Failed to enqueue PoC generation: {e}")

    return {"status": "queued", "analysis_id": analysis.id, "finding_id": finding_id}

