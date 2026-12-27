import logging
from datetime import datetime, timezone, timedelta

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import and_, or_, text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.activity.middleware import install_activity_log
from app.activity.protection import APPEND_ONLY_SQL
from app.db import models
from app.db.session import Base, SessionLocal, engine
from app.api.routes_auth import router as auth_router
from app.api.routes_credentials import router as cred_router
from app.api.routes_network_devices import router as network_devices_router
from app.api.routes_datasets import router as ds_router
from app.api.routes_scan import router as scan_router
from app.api.routes_settings import router as settings_router
from app.api.routes_graph import router as graph_router
from app.api.routes_integrations import router as integrations_router
from app.api.routes_ai import router as ai_router
from app.api.routes_api_scanner import router as api_scanner_router
from app.api.routes_iac_scanner import router as iac_scanner_router
from app.api.routes_web_auth import router as web_auth_router
from app.api.routes_threat_intel import router as threat_intel_router
from app.api.routes_assets import router as assets_router
from app.api.routes_reports import router as reports_router
from app.api.routes_events import router as events_router
from app.api.routes_analytics import router as analytics_router
from app.api.routes_inventory import router as inventory_router
from app.api.routes_identities import router as identities_router
from app.api.routes_leak_sources import router as leak_sources_router
from app.api.routes_access import router as access_router
from app.api.routes_activity import router as activity_router
from app.api.routes_activity_alerts import router as activity_alerts_router
from app.api.routes_business_context import router as business_context_router
from app.api.routes_probes import router as probes_router
from app.api.routes_probe_agent import router as probe_agent_router
from app.api.routes_osquery import router as osquery_router
from app.api.routes_osquery_live import router as osquery_live_router
from app.api.validation import install_validation_error_handler
from app.core.production import check_production_settings

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("v0cday")

app = FastAPI(
    title="v0cday Platform",
    version=settings.PLATFORM_VERSION,
    description="Enterprise Risk-Based Vulnerability Management Platform",
)

# ─── CORS ──────────────────────────────────────────────────────────────────────
origins = settings.cors_origins_list()
if origins == ["*"]:
    logger.warning(
        "CORS_ORIGINS is set to '*' — all origins allowed. "
        "Set CORS_ORIGINS to specific origins in .env for production."
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r".*",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
else:
    logger.info("CORS allowed origins: %s", origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


# 422 responses never echo passwords, secrets or tokens back.
install_validation_error_handler(app)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch-all so unhandled errors still carry CORS headers."""
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


from app.core.password import hash_password as _hash


def _run_migrations(db: Session) -> None:
    migrations = [
        """
        ALTER TABLE scan_jobs
            ADD COLUMN IF NOT EXISTS scan_type VARCHAR(20) NOT NULL DEFAULT 'internal';
        """,
        # Make profile_id nullable so profiles can be deleted while keeping job history
        """
        ALTER TABLE scan_jobs
            ALTER COLUMN profile_id DROP NOT NULL;
        """,
        # Drop the strict FK constraint and re-add with ON DELETE SET NULL
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.table_constraints
                WHERE constraint_name = 'scan_jobs_profile_id_fkey'
                AND table_name = 'scan_jobs'
            ) THEN
                ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_profile_id_fkey;
                ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_profile_id_fkey
                    FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE SET NULL;
            END IF;
        END $$;
        """,
        # Add asset_id column to scan_jobs (nullable FK to assets) — runs after create_all so assets table exists
        """
        ALTER TABLE scan_jobs
            ADD COLUMN IF NOT EXISTS asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL;
        """,
        # Add user tracking columns
        """
        ALTER TABLE users
            ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS last_login_ip VARCHAR(45),
            ADD COLUMN IF NOT EXISTS last_login_location VARCHAR(100);
        """,
        # Track who launched each scan job
        """
        ALTER TABLE scan_jobs
            ADD COLUMN IF NOT EXISTS created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
        """,
        # AI provider configs managed via UI (API keys stored encrypted)
        """
        CREATE TABLE IF NOT EXISTS ai_provider_configs (
            id SERIAL PRIMARY KEY,
            workspace_id INTEGER REFERENCES workspaces(id) ON DELETE CASCADE,
            provider_type VARCHAR(50) NOT NULL,
            name VARCHAR(100) NOT NULL,
            model VARCHAR(100) NOT NULL,
            api_key_enc TEXT,
            endpoint VARCHAR(500),
            extra_json TEXT DEFAULT '{}',
            enabled BOOLEAN DEFAULT TRUE,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        """,
        # Track when a worker actually starts an AI analysis, so the stale
        # watchdog can measure running time instead of time-since-created.
        """
        ALTER TABLE ai_analyses
            ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
        """,
        # Same for scans, so the stale-job watchdog can measure running time.
        """
        ALTER TABLE scan_jobs
            ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
        """,
        # Inventory audit findings link to their device (created by create_all above).
        """
        ALTER TABLE findings
            ADD COLUMN IF NOT EXISTS device_id INTEGER REFERENCES inventory_devices(id) ON DELETE SET NULL;
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_findings_device_id ON findings (device_id);
        """,
        # MSP access model: users belong to no client any more; their client
        # and role become an access grant (tables created by create_all above).
        """
        ALTER TABLE users
            ADD COLUMN IF NOT EXISTS is_global_admin BOOLEAN NOT NULL DEFAULT FALSE;
        """,
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'users' AND column_name = 'workspace_id'
            ) THEN
                INSERT INTO access_grants (user_id, workspace_id, role, created_at)
                    SELECT id, workspace_id,
                           CASE WHEN role IN ('admin', 'analyst', 'viewer') THEN role ELSE 'viewer' END,
                           NOW()
                    FROM users WHERE workspace_id IS NOT NULL;
                ALTER TABLE users DROP COLUMN workspace_id;
                ALTER TABLE users DROP COLUMN IF EXISTS role;
            END IF;
        END $$;
        """,
        # One account per email: an email that had an account in several
        # workspaces keeps its oldest account, which receives the grants of
        # the others (scans they launched now name it too).
        """
        DO $$
        BEGIN
            CREATE TEMP TABLE user_merges ON COMMIT DROP AS
                SELECT u.id AS duplicate_id, keeper.id AS keeper_id
                FROM users u
                JOIN LATERAL (
                    SELECT MIN(k.id) AS id FROM users k WHERE k.email = u.email
                ) keeper ON keeper.id <> u.id;
            UPDATE access_grants g SET user_id = m.keeper_id
                FROM user_merges m WHERE g.user_id = m.duplicate_id;
            UPDATE scan_jobs j SET created_by_user_id = m.keeper_id
                FROM user_merges m WHERE j.created_by_user_id = m.duplicate_id;
            DELETE FROM user_group_members gm USING user_merges m WHERE gm.user_id = m.duplicate_id;
            DELETE FROM users u USING user_merges m WHERE u.id = m.duplicate_id;
        END $$;
        """,
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email ON users (email);
        """,
        # Deleting an account keeps the scans it launched (created_by → NULL).
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'scan_jobs_created_by_user_id_fkey' AND confdeltype <> 'n'
            ) THEN
                ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_created_by_user_id_fkey;
                ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_created_by_user_id_fkey
                    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
            END IF;
        END $$;
        """,
        # Reference datasets are shared by every client. The refresh wrote one
        # record per workspace for the same file: keep one per file (an
        # enabled one if any), then drop the workspace.
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'cve_datasets' AND column_name = 'workspace_id'
            ) THEN
                DELETE FROM cve_datasets d USING (
                    SELECT id, ROW_NUMBER() OVER (
                        PARTITION BY path, kind ORDER BY enabled DESC, id DESC
                    ) AS rank FROM cve_datasets
                ) ranked
                WHERE d.id = ranked.id AND ranked.rank > 1;
                ALTER TABLE cve_datasets DROP COLUMN workspace_id;
            END IF;
        END $$;
        """,
        # Each refresh used to add a record for the same canonical file and
        # disable the previous one: keep one record per file (an enabled one
        # if any).
        """
        DELETE FROM cve_datasets d USING (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY path, kind ORDER BY enabled DESC, id DESC
            ) AS rank FROM cve_datasets
        ) ranked
        WHERE d.id = ranked.id AND ranked.rank > 1;
        """,
        # The dataset refresh schedule becomes a platform setting: keep an
        # enabled workspace schedule if there is one.
        """
        INSERT INTO platform_settings (key, value_json, updated_at)
            SELECT key, value_json, NOW() FROM workspace_settings
            WHERE key = 'dataset_refresh'
            ORDER BY (value_json LIKE '%"enabled": true%') DESC, id
            LIMIT 1
        ON CONFLICT (key) DO NOTHING;
        """,
        """
        DELETE FROM workspace_settings WHERE key = 'dataset_refresh';
        """,
        # Audit entries name the client of the session (none outside a
        # client), the account and the outcome; 0 was "no client" before.
        """
        ALTER TABLE audit_logs
            ALTER COLUMN workspace_id DROP NOT NULL,
            ADD COLUMN IF NOT EXISTS user_id INTEGER,
            ADD COLUMN IF NOT EXISTS status_code INTEGER;
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_user_id ON audit_logs (user_id);
        """,
        """
        UPDATE audit_logs SET workspace_id = NULL WHERE workspace_id = 0;
        """,
        # Activity log: entries name the action (app.activity.catalog), the
        # object it was done on and its outcome. Older entries keep an empty
        # event: their method and path still say what was done.
        """
        ALTER TABLE audit_logs
            ADD COLUMN IF NOT EXISTS session_id VARCHAR(32),
            ADD COLUMN IF NOT EXISTS event VARCHAR(64) NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS outcome VARCHAR(10) NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS resource_type VARCHAR(40) NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS resource_id VARCHAR(255) NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS details_json TEXT NOT NULL DEFAULT '{}',
            ADD COLUMN IF NOT EXISTS workspace_name VARCHAR(255) NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS location VARCHAR(100);
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs (created_at);
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_event ON audit_logs (event);
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_session_id ON audit_logs (session_id);
        """,
        # Entries from before they held the client's name: taken from the
        # client while it exists, so that they still read well once it is gone.
        """
        UPDATE audit_logs SET workspace_name = workspaces.name FROM workspaces
        WHERE audit_logs.workspace_id = workspaces.id AND audit_logs.workspace_name = '';
        """,
        # Last for this table: from then on its rows can no longer be changed.
        *APPEND_ONLY_SQL,
        # Who made a schedule: its scans are launched by no one.
        """
        ALTER TABLE scan_schedules
            ADD COLUMN IF NOT EXISTS created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
        """,
        # Scan probes (table created by create_all above): where each job
        # runs, and which probe claimed it.
        """
        ALTER TABLE scan_jobs
            ADD COLUMN IF NOT EXISTS runs_on VARCHAR(16) NOT NULL DEFAULT 'platform',
            ADD COLUMN IF NOT EXISTS probe_id INTEGER REFERENCES probes(id) ON DELETE SET NULL;
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_scan_jobs_probe_id ON scan_jobs (probe_id);
        """,
        # Probe versions and offline tracking (probe_events: create_all).
        """
        ALTER TABLE probes
            ADD COLUMN IF NOT EXISTS image VARCHAR(512),
            ADD COLUMN IF NOT EXISTS appliance_version VARCHAR(64),
            ADD COLUMN IF NOT EXISTS offline_since TIMESTAMPTZ;
        """,
        # Probe updates from Root (app.probes.updates).
        """
        ALTER TABLE probes
            ADD COLUMN IF NOT EXISTS build VARCHAR(64),
            ADD COLUMN IF NOT EXISTS update_status VARCHAR(16),
            ADD COLUMN IF NOT EXISTS update_target VARCHAR(64),
            ADD COLUMN IF NOT EXISTS update_detail TEXT,
            ADD COLUMN IF NOT EXISTS update_requested_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS update_finished_at TIMESTAMPTZ;
        """,
        # The same machine seen by two sources (app.inventory.merging).
        """
        ALTER TABLE inventory_devices
            ADD COLUMN IF NOT EXISTS merged_into_id INTEGER REFERENCES inventory_devices(id) ON DELETE SET NULL,
            ADD COLUMN IF NOT EXISTS identity VARCHAR(128);
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_inventory_devices_merged_into_id ON inventory_devices (merged_into_id);
        """,
        # Linux packages checked against their distribution's advisories (app.inventory.linux).
        """
        ALTER TABLE inventory_devices ADD COLUMN IF NOT EXISTS kernel_version VARCHAR(128);
        """,
        """
        ALTER TABLE inventory_device_apps ADD COLUMN IF NOT EXISTS source VARCHAR(512);
        """,
        # Directory accounts of an Entra tenant (app.identity; the account
        # tables themselves come from create_all).
        """
        ALTER TABLE inventory_connections
            ADD COLUMN IF NOT EXISTS collect_identities BOOLEAN NOT NULL DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS identity_sync_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS identity_sync_status VARCHAR(16),
            ADD COLUMN IF NOT EXISTS identity_sync_message TEXT;
        """,
        """
        ALTER TABLE directory_accounts
            ADD COLUMN IF NOT EXISTS sign_ins_known BOOLEAN NOT NULL DEFAULT TRUE;
        """,
        # Data leak monitoring of the directory's domains (app.identity.leaks;
        # the leak_exposures table comes from create_all).
        """
        ALTER TABLE inventory_connections
            ADD COLUMN IF NOT EXISTS check_leaks BOOLEAN NOT NULL DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS leak_check_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS leak_check_status VARCHAR(16),
            ADD COLUMN IF NOT EXISTS leak_check_message TEXT;
        """,
        # Leaked credentials detected by Entra ID Protection (app.identity.protection;
        # the credential_risk_detections table comes from create_all).
        """
        ALTER TABLE inventory_connections
            ADD COLUMN IF NOT EXISTS entra_p2 BOOLEAN,
            ADD COLUMN IF NOT EXISTS protection_check_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS protection_check_status VARCHAR(16),
            ADD COLUMN IF NOT EXISTS protection_check_message TEXT;
        """,
        # Directory account audit findings link to their account.
        """
        ALTER TABLE findings
            ADD COLUMN IF NOT EXISTS directory_account_id INTEGER REFERENCES directory_accounts(id) ON DELETE SET NULL;
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_findings_directory_account_id ON findings (directory_account_id);
        """,
        # Discovered hosts go into a folder as targets, with an alias.
        """
        ALTER TABLE asset_targets
            ADD COLUMN IF NOT EXISTS name VARCHAR(255),
            ADD COLUMN IF NOT EXISTS credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL;
        """,
        # Business priority P1-P4 (app.business_context; the
        # business_contexts table comes from create_all).
        """
        ALTER TABLE findings ADD COLUMN IF NOT EXISTS priority VARCHAR(2);
        """,
        """
        CREATE INDEX IF NOT EXISTS ix_findings_priority ON findings (priority);
        """,
        # Network zones carry a business context too (network_zones: create_all).
        """
        ALTER TABLE business_contexts
            ADD COLUMN IF NOT EXISTS network_zone_id INTEGER REFERENCES network_zones(id) ON DELETE CASCADE;
        """,
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_business_context_zone_source
            ON business_contexts (network_zone_id, source);
        """,
        f"""
        ALTER TABLE business_contexts DROP CONSTRAINT IF EXISTS ck_business_context_one_subject,
            ADD CONSTRAINT ck_business_context_one_subject CHECK ({models.ONE_SUBJECT_CHECK});
        """,
        # Suggestions a person turned down (app.business_context.inference).
        """
        ALTER TABLE business_contexts DROP CONSTRAINT IF EXISTS ck_business_context_status,
            ADD CONSTRAINT ck_business_context_status CHECK (status IN ('validated', 'suggested', 'rejected'));
        """,
        # Findings saved before priorities existed: no business context was
        # known then, and without one the priority is the severity. New
        # findings always get theirs when saved, so this only ever touches
        # the old ones and is harmless at every boot.
        """
        UPDATE findings SET priority = CASE severity
            WHEN 'critical' THEN 'P1' WHEN 'high' THEN 'P2'
            WHEN 'medium' THEN 'P3' WHEN 'low' THEN 'P4' END
        WHERE priority IS NULL AND severity IN ('critical', 'high', 'medium', 'low');
        """,
        # Threat Intel "present on my fleet": link the findings saved before
        # finding_cves existed (create_all) to the CVEs their text names —
        # once, the marker being written in the same statement. New findings
        # are linked when saved (app.cve.ids).
        """
        WITH marker AS (
            INSERT INTO platform_settings (key, value_json, updated_at)
            VALUES ('finding_cves_backfill', '{"done": true}', NOW())
            ON CONFLICT (key) DO NOTHING
            RETURNING key
        )
        INSERT INTO finding_cves (finding_id, workspace_id, cve)
        SELECT DISTINCT f.id, f.workspace_id, upper(m[1])
        FROM findings f
        CROSS JOIN LATERAL regexp_matches(
            concat_ws(' ', f.title, f.description, f.evidence, f.references_json),
            '\m(CVE-[0-9]{4}-[0-9]{4,})', 'gi'
        ) AS m
        WHERE EXISTS (SELECT 1 FROM marker) AND length(m[1]) <= 32
        ON CONFLICT (finding_id, cve) DO NOTHING;
        """,
        # Automatic updates of the osquery agents (app.osquery.updater).
        """
        ALTER TABLE osquery_settings
            ADD COLUMN IF NOT EXISTS auto_update BOOLEAN NOT NULL DEFAULT FALSE;
        """,
        """
        ALTER TABLE osquery_nodes
            ADD COLUMN IF NOT EXISTS updater_key_hash VARCHAR(64),
            ADD COLUMN IF NOT EXISTS updater_platform VARCHAR(32),
            ADD COLUMN IF NOT EXISTS updater_check VARCHAR(16),
            ADD COLUMN IF NOT EXISTS updater_checked_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS update_result VARCHAR(16),
            ADD COLUMN IF NOT EXISTS update_version VARCHAR(16),
            ADD COLUMN IF NOT EXISTS update_at TIMESTAMPTZ;
        """,
        # Pilots, stop on failures, "Update now" (app.osquery.rollout).
        """
        ALTER TABLE osquery_settings
            ADD COLUMN IF NOT EXISTS rollout_version VARCHAR(16),
            ADD COLUMN IF NOT EXISTS rollout_open BOOLEAN NOT NULL DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS rollout_since TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS rollout_stopped_at TIMESTAMPTZ;
        """,
        """
        ALTER TABLE osquery_nodes
            ADD COLUMN IF NOT EXISTS update_reported_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS updater_seen_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS updater_visits_alone INTEGER,
            ADD COLUMN IF NOT EXISTS update_sent_version VARCHAR(16),
            ADD COLUMN IF NOT EXISTS update_sent_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS update_pilot BOOLEAN NOT NULL DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS update_requested_version VARCHAR(16);
        """,
        # Uninstalled devices, the trash, announced versions (app.osquery.trash, .announcements).
        """
        ALTER TABLE osquery_nodes
            ADD COLUMN IF NOT EXISTS uninstalled_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS trashed_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS trashed_from VARCHAR(16);
        """,
        """
        ALTER TABLE osquery_settings
            ADD COLUMN IF NOT EXISTS announced_version VARCHAR(16),
            ADD COLUMN IF NOT EXISTS announced_release VARCHAR(16);
        """,
    ]
    for sql in migrations:
        try:
            # DDL needs ACCESS EXCLUSIVE, and a *queued* ACCESS EXCLUSIVE lock
            # blocks every later reader of the table — one long-running
            # transaction elsewhere is enough to freeze the whole application
            # behind a no-op "ADD COLUMN IF NOT EXISTS". Give up quickly
            # instead: these migrations are idempotent and retried next boot.
            db.execute(text("SET LOCAL lock_timeout = '3s'"))
            db.execute(text(sql.strip()))
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("Migration skipped (%s): %.120s", type(exc).__name__, sql.strip())


def _ensure_osquery_gateway_role(db: Session) -> None:
    """The osquery agent gateway's own database role, with its rights and
    the row-level security keeping it inside one client (app.osquery.database)."""
    from app.osquery.database import ensure_gateway_role

    try:
        ensure_gateway_role(db, settings.OSQUERY_GATEWAY_DB_PASSWORD)
    except Exception as exc:
        db.rollback()
        logger.warning("osquery gateway role not set up (%s): %s", type(exc).__name__, exc)


def _ensure_first_client(db: Session) -> None:
    """A first client so that a fresh platform can be used at once. Clients
    are then managed from Access: one renamed or deleted is not re-created."""
    if db.query(models.Workspace).first() is None:
        db.add(models.Workspace(name=settings.DEFAULT_WORKSPACE))
        db.commit()


@app.on_event("startup")
def startup() -> None:
    # First: in production, an unsafe setting stops the platform here.
    check_production_settings(settings)
    Base.metadata.create_all(bind=engine)

    db: Session = SessionLocal()
    try:
        # Same reasoning as inside _run_migrations: never let idempotent DDL
        # queue for an exclusive lock, because a queued ACCESS EXCLUSIVE lock
        # blocks every subsequent reader of that table.
        try:
            db.execute(text("SET lock_timeout = '3s'"))
            db.commit()
        except Exception:
            db.rollback()

        _run_migrations(db)
        _ensure_osquery_gateway_role(db)

        # Add scan_schedules table migration
        try:
            db.execute(text("""
                CREATE TABLE IF NOT EXISTS scan_schedules (
                    id SERIAL PRIMARY KEY,
                    workspace_id INTEGER REFERENCES workspaces(id),
                    name VARCHAR(255) NOT NULL,
                    target VARCHAR(512) NOT NULL,
                    profile_id INTEGER REFERENCES profiles(id),
                    scan_type VARCHAR(20) DEFAULT 'internal',
                    schedule_type VARCHAR(20) DEFAULT 'interval',
                    interval_hours INTEGER DEFAULT 24,
                    custom_datetime TIMESTAMPTZ,
                    repeat BOOLEAN DEFAULT TRUE,
                    enabled BOOLEAN DEFAULT TRUE,
                    last_run_at TIMESTAMPTZ,
                    next_run_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            """))
            db.commit()
            
            # Add integrations table migration
            db.execute(text("""
                CREATE TABLE IF NOT EXISTS integrations (
                    id SERIAL PRIMARY KEY,
                    workspace_id INTEGER REFERENCES workspaces(id),
                    provider VARCHAR(50) NOT NULL,
                    enabled BOOLEAN DEFAULT FALSE,
                    config_json TEXT DEFAULT '{}',
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            """))
            db.commit()

            # Add AI analyses table
            db.execute(text("""
                CREATE TABLE IF NOT EXISTS ai_analyses (
                    id SERIAL PRIMARY KEY,
                    workspace_id INTEGER REFERENCES workspaces(id),
                    job_id INTEGER REFERENCES scan_jobs(id),
                    provider VARCHAR(50) NOT NULL,
                    mode VARCHAR(50) NOT NULL,
                    status VARCHAR(50) DEFAULT 'queued',
                    progress_json TEXT,
                    result_json TEXT,
                    error TEXT,
                    token_usage INTEGER,
                    duration_seconds FLOAT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    finished_at TIMESTAMPTZ
                )
            """))
            db.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_analyses_job_id ON ai_analyses(job_id)"))
            db.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_analyses_workspace_id ON ai_analyses(workspace_id)"))
            db.commit()

            # Add columns to existing table if missing
            for col, coltype in [
                ("schedule_type", "VARCHAR(20) DEFAULT 'interval'"),
                ("custom_datetime", "TIMESTAMPTZ"),
                ("repeat", "BOOLEAN DEFAULT TRUE"),
            ]:
                try:
                    db.execute(text(f"ALTER TABLE scan_schedules ADD COLUMN IF NOT EXISTS {col} {coltype}"))
                    db.commit()
                except Exception:
                    db.rollback()
        except Exception:
            db.rollback()

        _ensure_first_client(db)

        admin = (
            db.query(models.User)
            .filter(models.User.email == settings.DEFAULT_ADMIN_EMAIL)
            .first()
        )
        if not admin:
            admin = models.User(
                email=settings.DEFAULT_ADMIN_EMAIL,
                password_hash=_hash(settings.DEFAULT_ADMIN_PASSWORD),
                is_global_admin=True,
            )
            db.add(admin)
            db.commit()
            logger.info("Created default admin: %s", settings.DEFAULT_ADMIN_EMAIL)
        elif not admin.is_global_admin:
            # The default admin is the MSP's first global admin.
            admin.is_global_admin = True
            db.commit()
            logger.info("Default admin %s is now a global admin", settings.DEFAULT_ADMIN_EMAIL)
    finally:
        db.close()


@app.get("/healthz", tags=["health"])
def healthz():
    return {"ok": True, "version": settings.PLATFORM_VERSION}


# ─── Schedule Runner (background) ─────────────────────────────────────────────
import asyncio as _asyncio
import threading as _threading

def _build_probe_watch():
    from app.probes.watch import ProbeWatch
    from app.scan_jobs.notifications import ScanNotifier
    from app.scan_jobs.repository import SqlIntegrationSource

    base = settings.public_url
    return ProbeWatch(
        SessionLocal,
        ScanNotifier(SqlIntegrationSource(SessionLocal)),
        lambda: datetime.now(timezone.utc),
        timedelta(minutes=settings.PROBE_OFFLINE_ALERT_MINUTES),
        f"{base}/#/root/probes" if base else None,
    )


def _build_osquery_rollouts():
    from app.osquery.rollout import RolloutWatch
    from app.scan_jobs.notifications import ScanNotifier
    from app.scan_jobs.repository import SqlIntegrationSource

    return RolloutWatch(SessionLocal, ScanNotifier(SqlIntegrationSource(SessionLocal)), lambda: datetime.now(timezone.utc),
                        settings.public_url)


def _build_osquery_announcements():
    from app.osquery.announcements import VersionAnnouncements
    from app.scan_jobs.notifications import ScanNotifier
    from app.scan_jobs.repository import SqlIntegrationSource

    return VersionAnnouncements(SessionLocal, ScanNotifier(SqlIntegrationSource(SessionLocal)), lambda: datetime.now(timezone.utc),
                                settings.public_url)


def _build_activity_watch():
    from app.activity.alerts import ChannelAlertSender
    from app.activity.watch import ActivityWatch
    from app.core.crypto import decrypt_str, encrypt_str

    base = settings.public_url
    sender = ChannelAlertSender(SessionLocal, encrypt_str, decrypt_str, f"{base}/#/root/activity" if base else None)
    return ActivityWatch(SessionLocal, sender, lambda: datetime.now(timezone.utc))


def _schedule_loop():
    """Background thread that checks for due scan schedules every 60s."""
    import os
    import subprocess
    import time
    import json as _json
    from pathlib import Path
    from redis import Redis
    from rq import Queue
    from app.core.job_queue import get_job_queue
    from app.network_devices import unattended
    from app.scan_jobs.scheduling import run_due_schedules

    logger.info("Scheduler started")
    from app.activity.retention import ActivityRetention
    from app.osquery.live.service import LiveQueryRetention
    from app.osquery.packages import PackageStore
    from app.osquery.trash import TrashRetention
    from app.osquery.updater import PackageShare
    from app.osquery.updates import ReleaseWatch

    probe_watch = _build_probe_watch()
    activity_watch = _build_activity_watch()
    activity_retention = ActivityRetention(SessionLocal, lambda: datetime.now(timezone.utc), settings.ACTIVITY_RETENTION_DAYS)
    live_query_retention = LiveQueryRetention(SessionLocal, lambda: datetime.now(timezone.utc), settings.OSQUERY_LIVE_RETENTION_DAYS)
    osquery_releases = ReleaseWatch(SessionLocal, lambda: datetime.now(timezone.utc), package_base_url=settings.OSQUERY_PACKAGE_BASE_URL)
    osquery_packages = PackageShare(SessionLocal, PackageStore(settings.OSQUERY_PACKAGE_DIR, settings.OSQUERY_PACKAGE_BASE_URL),
                                    settings.OSQUERY_UPDATE_DIR, lambda: datetime.now(timezone.utc))

    osquery_rollouts = _build_osquery_rollouts()
    osquery_announcements = _build_osquery_announcements()
    osquery_trash = TrashRetention(SessionLocal, lambda: datetime.now(timezone.utc), settings.OSQUERY_TRASH_DAYS)

    # Counters for time-gated features
    _sla_check_counter = 0       # run every 60 ticks  (60 min)
    _backup_counter = 0          # run every 1440 ticks (24 hours)
    _update_check_counter = 0    # run every 1440 ticks (24 hours)

    while True:
        time.sleep(60)
        _sla_check_counter += 1
        _backup_counter += 1
        _update_check_counter += 1

        db = None
        try:
            db = SessionLocal()
            now_utc = datetime.now(timezone.utc)
            run_due_schedules(db, get_job_queue(), now_utc)
            # ── Network devices to read again ────────────────────────────
            try:
                unattended.run_due(db, now_utc)
            except Exception as e_devices:
                logger.warning("Scheduled readings of network devices failed: %s", e_devices)
                db.rollback()
            # ── Scan probes gone offline, or back ───────────────────────
            try:
                probe_watch.check()
            except Exception as e_probes:
                logger.warning("Probe watch failed: %s", e_probes)
            # ── Activity log: suspicious sign-ins, then its retention ───
            for watch_name, run in (("watch", activity_watch.check), ("retention", activity_retention.run_if_due)):
                try:
                    run()
                except Exception as e_activity:
                    logger.warning("Activity %s failed: %s", watch_name, e_activity)
            # ── Answers to osquery live queries: their retention ─────────
            try:
                live_query_retention.run_if_due()
            except Exception as e_live:
                logger.warning("Live query retention failed: %s", e_live)
            # ── New osquery release: asked once a day, shown in Settings ─
            try:
                osquery_releases.run_if_due()
            except Exception as e_release:
                logger.warning("osquery release check failed: %s", e_release)
            # ── Each client told once about a newer osquery ──────────────
            try:
                osquery_announcements.run()
            except Exception as e_news:
                logger.warning("osquery versions not announced: %s", e_news)
            # ── osquery devices left in the trash long enough ────────────
            try:
                osquery_trash.run_if_due()
            except Exception as e_trash:
                logger.warning("osquery trash not emptied: %s", e_trash)
            # ── osquery updates: pilots first, stopped when they fail ────
            try:
                osquery_rollouts.run()
            except Exception as e_rollout:
                logger.warning("osquery rollouts not checked: %s", e_rollout)
            # ── Packages the clients' agents will update themselves with ─
            try:
                osquery_packages.run()
            except Exception as e_packages:
                logger.warning("osquery update packages not prepared: %s", e_packages)
            # ── Probe updates asked in Root that nobody finished ────────
            try:
                from app.probes.updates import close_stale_updates
                close_stale_updates(
                    db, now_utc,
                    pickup_after=timedelta(seconds=settings.PROBE_UPDATE_PICKUP_SECONDS),
                    run_after=timedelta(seconds=settings.PROBE_UPDATE_RUN_SECONDS),
                )
            except Exception as e_updates:
                logger.warning("Probe update watch failed: %s", e_updates)
                db.rollback()

            # ── Stale scan job detection ───────────────────────────────
            # RQ SIGKILLs a work-horse that overruns SCAN_JOB_TIMEOUT. A
            # SIGKILLed process runs no Python, so run_scan_job's own error
            # handler never fires and the row sits at "running" forever — the
            # UI shows it as in-progress indefinitely and the Failed tab stays
            # empty. Only an outside observer can close these out.
            scan_run_cutoff = now_utc - timedelta(seconds=settings.SCAN_STALE_AFTER_SECONDS)
            scan_queue_cutoff = now_utc - timedelta(seconds=settings.SCAN_STALE_AFTER_SECONDS * 4)
            stale_jobs = (
                db.query(models.ScanJob)
                .filter(
                    # "processing": the worker died while saving the findings.
                    models.ScanJob.status.in_(["queued", "running", "processing"]),
                    or_(
                        and_(
                            models.ScanJob.started_at.isnot(None),
                            models.ScanJob.started_at < scan_run_cutoff,
                        ),
                        and_(
                            models.ScanJob.started_at.is_(None),
                            models.ScanJob.created_at < scan_queue_cutoff,
                        ),
                    ),
                )
                .all()
            )
            for sj in stale_jobs:
                try:
                    # Keep whatever progress was recorded: the plugin it died on
                    # is the whole diagnostic value of one of these rows.
                    try:
                        meta = _json.loads(sj.meta_json or "{}")
                        if not isinstance(meta, dict):
                            meta = {}
                    except Exception:
                        meta = {}
                    progress = meta.get("progress") or {}
                    where = ""
                    if progress:
                        where = (
                            f" at {progress.get('pct', '?')}% "
                            f"(step {progress.get('step', '?')}/{progress.get('total', '?')}, "
                            f"plugin {progress.get('current_plugin', '?')})"
                        )

                    if sj.started_at:
                        ran = int((now_utc - sj.started_at).total_seconds())
                        meta["error"] = f"Scan stopped responding{where}"
                        meta["error_type"] = "timeout"
                        meta["error_detail"] = (
                            f"The scan ran for {ran}s without finishing (limit "
                            f"{settings.SCAN_STALE_AFTER_SECONDS}s) and its worker is gone. "
                            f"The work-horse was most likely killed after exceeding "
                            f"SCAN_JOB_TIMEOUT ({settings.SCAN_JOB_TIMEOUT}s). Raise "
                            f"SCAN_BUDGET_SECONDS, or disable the plugin it stalled on."
                        )
                    elif getattr(sj, "runs_on", "platform") == "probe":
                        waited = int((now_utc - sj.created_at).total_seconds())
                        meta["error"] = "Scan was never picked up by a probe"
                        meta["error_type"] = "queue"
                        meta["error_detail"] = (
                            f"The job waited {waited}s for a probe of this client. Check in "
                            f"Root > Probes that the client's probe is online, or run this "
                            f"scan type on the platform."
                        )
                    else:
                        waited = int((now_utc - sj.created_at).total_seconds())
                        meta["error"] = "Scan was never picked up by a worker"
                        meta["error_type"] = "queue"
                        meta["error_detail"] = (
                            f"The job sat queued for {waited}s without a worker claiming it. "
                            f"Check that the worker-scan container is running."
                        )

                    sj.meta_json = _json.dumps(meta)
                    sj.status = "failed"
                    sj.finished_at = now_utc
                    db.commit()
                    logger.info(
                        "Stale scan job #%d (%s) marked failed: %s",
                        sj.id, sj.target, meta["error"],
                    )
                except Exception as e_sj:
                    logger.warning("Failed to clean stale scan job #%d: %s", sj.id, e_sj)
                    db.rollback()

            # ── Stale AI analysis detection ────────────────────────────
            # Fail an analysis only once it has genuinely overrun. Time is
            # measured from started_at (when a worker picked it up), because
            # an analysis sitting behind a busy queue has not consumed any of
            # its budget yet — measuring from created_at used to fail those
            # before they ever ran. Analyses that never start still get a
            # much longer grace period so a dead worker is eventually noticed.
            run_cutoff = now_utc - timedelta(seconds=settings.AI_STALE_AFTER_SECONDS)
            queue_cutoff = now_utc - timedelta(seconds=settings.AI_STALE_AFTER_SECONDS * 4)
            stale_analyses = (
                db.query(models.AiAnalysis)
                .filter(
                    models.AiAnalysis.status.in_(["queued", "running"]),
                    or_(
                        and_(
                            models.AiAnalysis.started_at.isnot(None),
                            models.AiAnalysis.started_at < run_cutoff,
                        ),
                        and_(
                            models.AiAnalysis.started_at.is_(None),
                            models.AiAnalysis.created_at < queue_cutoff,
                        ),
                    ),
                )
                .all()
            )
            for sa in stale_analyses:
                try:
                    if sa.started_at:
                        waited = int((now_utc - sa.started_at).total_seconds())
                        sa.error = (
                            f"Timed out — analysis ran for {waited}s without "
                            f"finishing (limit {settings.AI_STALE_AFTER_SECONDS}s)"
                        )
                    else:
                        waited = int((now_utc - sa.created_at).total_seconds())
                        sa.error = (
                            f"Timed out — never picked up by an AI worker after "
                            f"{waited}s. Check that the worker-ai container is running."
                        )
                    sa.status = "failed"
                    sa.finished_at = now_utc
                    db.commit()
                    # Restore job status if stuck in "analyzing"
                    stuck_job = db.query(models.ScanJob).filter(
                        models.ScanJob.id == sa.job_id,
                        models.ScanJob.status == "analyzing",
                    ).first()
                    if stuck_job:
                        stuck_job.status = "done"
                        db.commit()
                        logger.info("Stale AI #%d for job #%d: failed + job -> done", sa.id, sa.job_id)
                    else:
                        logger.info("Stale AI #%d for job #%d: failed", sa.id, sa.job_id)
                except Exception as e2:
                    logger.warning("Failed to clean stale AI #%d: %s", sa.id, e2)
                    db.rollback()

            # ── Stale discovery detection ──────────────────────────────
            # A probe stops a discovery by itself at its budget: one still
            # open well after that lost its probe; one no probe took for a
            # while waits for a probe that is offline or too old.
            try:
                from app.discovery.jobs import close_stale_discoveries
                close_stale_discoveries(
                    db, now_utc,
                    running_after=timedelta(seconds=settings.DISCOVERY_STALE_AFTER_SECONDS),
                    unclaimed_after=timedelta(seconds=settings.DISCOVERY_UNCLAIMED_AFTER_SECONDS),
                )
            except Exception as e_disc:
                logger.warning("Failed to clean stale discoveries: %s", e_disc)
                db.rollback()

            # ── Feature 1: Auto Report Generation ─────────────────────────
            # Generate PDF reports for scan jobs that finished in the last 5 min
            # when the workspace has auto_report enabled.
            try:
                from app.core.workspace_settings import get_workspace_setting
                five_min_ago = now_utc - timedelta(minutes=5)
                recent_done_jobs = (
                    db.query(models.ScanJob)
                    .filter(
                        models.ScanJob.status == "done",
                        models.ScanJob.finished_at >= five_min_ago,
                        models.ScanJob.finished_at <= now_utc,
                    )
                    .all()
                )
                for rj in recent_done_jobs:
                    try:
                        auto_cfg = get_workspace_setting(
                            db, rj.workspace_id, "auto_report",
                            {"enabled": False, "format": "pdf"},
                        )
                        if not auto_cfg.get("enabled"):
                            continue
                        report_dir = Path("/data/reports")
                        report_dir.mkdir(parents=True, exist_ok=True)
                        report_path = report_dir / f"v0cday-auto-{rj.id}.pdf"
                        if report_path.exists():
                            continue
                        # Gather findings for this job
                        findings = (
                            db.query(models.Finding)
                            .filter(models.Finding.job_id == rj.id)
                            .all()
                        )
                        # Use default template
                        template = {
                            "name": "Auto-generated",
                            "sections": ["summary", "severity", "findings", "remediation"],
                        }
                        from app.api.routes_reports import _as_pdf
                        pdf_bytes = _as_pdf(rj, findings, template)
                        report_path.write_bytes(pdf_bytes)
                        logger.info(
                            "Auto-report generated for job #%d → %s (%d bytes)",
                            rj.id, report_path, len(pdf_bytes),
                        )
                    except Exception as e_rpt:
                        logger.warning("Auto-report for job #%d failed: %s", rj.id, e_rpt)
            except Exception as e_feat1:
                logger.warning("Auto-report feature error: %s", e_feat1)

            # ── Feature 2: SLA Breach Alert ───────────────────────────────
            # Check periodically for open findings that have exceeded their
            # SLA deadline.  Configurable per-workspace via /settings/sla-alert.
            # Default: disabled. Enable in Settings → SLA Alert.
            try:
                if _sla_check_counter >= 60:
                    _sla_check_counter = 0

                    # Get workspaces that have SLA alerts enabled
                    enabled_ws_ids = []
                    for ws_obj in db.query(models.Workspace).all():
                        sla_cfg = get_workspace_setting(
                            db, ws_obj.id, "sla_breach_alert",
                            {"enabled": False},
                        )
                        if sla_cfg.get("enabled"):
                            enabled_ws_ids.append(ws_obj.id)

                    if enabled_ws_ids:
                        open_findings = (
                            db.query(models.Finding)
                            .filter(
                                models.Finding.status == "open",
                                models.Finding.sla_days.isnot(None),
                                models.Finding.workspace_id.in_(enabled_ws_ids),
                            )
                            .all()
                        )
                        if open_findings:
                            r = Redis.from_url(settings.REDIS_URL)
                            from app.scanner.notifier import (
                                send_slack_notification,
                                send_teams_notification,
                                send_email_notification,
                                send_webhook_notification,
                            )
                            for f in open_findings:
                                try:
                                    days_open = (now_utc - f.opened_at).days if f.opened_at else 0
                                    if days_open <= f.sla_days:
                                        continue
                                    redis_key = f"sla_alert:{f.id}"
                                    if r.exists(redis_key):
                                        continue
                                    r.setex(redis_key, 86400, "1")
                                    msg_text = (
                                        f"SLA BREACH: Finding #{f.id} \"{f.title}\" "
                                        f"(severity={f.severity}) has been open for "
                                        f"{days_open} days (SLA limit: {f.sla_days} days)"
                                    )
                                    integrations = (
                                        db.query(models.Integration)
                                        .filter(
                                            models.Integration.workspace_id == f.workspace_id,
                                            models.Integration.enabled == True,
                                        )
                                        .all()
                                    )
                                    for integ in integrations:
                                        try:
                                            cfg = _json.loads(integ.config_json or "{}")
                                            if integ.provider == "slack":
                                                send_slack_notification(cfg, msg_text)
                                            elif integ.provider == "teams":
                                                send_teams_notification(cfg, {"title": "SLA Breach", "text": msg_text})
                                            elif integ.provider == "email":
                                                send_email_notification(cfg, f"v0cday SLA Breach — Finding #{f.id}", msg_text)
                                            elif integ.provider == "webhook":
                                                send_webhook_notification(cfg, {
                                                    "event": "sla_breach", "finding_id": f.id,
                                                    "title": f.title, "severity": f.severity,
                                                    "days_open": days_open, "sla_days": f.sla_days,
                                                })
                                        except Exception as e_integ:
                                            logger.warning("SLA alert (%s) finding #%d: %s", integ.provider, f.id, e_integ)
                                    logger.info(
                                        "SLA breach alert sent for finding #%d (%d days > %d SLA)",
                                        f.id, days_open, f.sla_days,
                                    )
                                except Exception as e_f:
                                    logger.warning("SLA check for finding #%d failed: %s", f.id, e_f)
            except Exception as e_feat2:
                logger.warning("SLA breach alert feature error: %s", e_feat2)

            # ── Feature 5: Scheduled Dataset Refresh ──────────────────────
            # Without this, CVE data is only as fresh as the last time someone
            # remembered to press the button — which is how a 4-day-old,
            # silently incomplete NVD dataset ended up in production.
            # The datasets are shared by every client: one schedule, one refresh.
            try:
                from app.core.platform_settings import (
                    DATASET_REFRESH_KEY, DEFAULT_DATASET_REFRESH, dataset_refresh_due,
                    get_platform_setting, mark_dataset_refresh_queued,
                )
                # Timed from the last queued refresh, stored in the database:
                # a tick counter restarted with the API, so a platform
                # redeployed more often than the interval never refreshed.
                if dataset_refresh_due(db, now_utc):
                    # run_dataset_refresh holds a Redis lock, so a trigger that
                    # lands while one is still running is a no-op, not a clash.
                    from app.worker_tasks import run_dataset_refresh
                    Queue("datasets", connection=Redis.from_url(settings.REDIS_URL)).enqueue(
                        run_dataset_refresh, None, job_timeout=7200,
                    )
                    mark_dataset_refresh_queued(db, now_utc)
                    cfg = get_platform_setting(db, DATASET_REFRESH_KEY, DEFAULT_DATASET_REFRESH)
                    logger.info("Scheduled dataset refresh queued (every %sh)", cfg.get("interval_hours", 24))
                    from app.core.job_queue import get_job_queue
                    get_job_queue().enqueue_cve_catalog_sync()
            except Exception as e_feat5:
                logger.warning("Scheduled dataset refresh error: %s", e_feat5)

            # ── Threat Intel table ────────────────────────────────────────
            # Rebuilt by the datasets worker when a dataset it is built
            # from changed (upload, toggle, first start). Cheap check: the
            # files' size and modification time.
            try:
                from app.core.job_queue import get_job_queue
                from app.threat_intel import aggregator as _ti

                if _ti.queue_rebuild_if_needed(
                    db, Redis.from_url(settings.REDIS_URL), get_job_queue().enqueue_threat_intel_rebuild,
                ):
                    logger.info("Threat Intel rebuild queued: the datasets changed")
            except Exception as e_ti:
                logger.warning("Threat Intel rebuild check error: %s", e_ti)

            # ── Device inventory sync (Intune…) ───────────────────────────
            # Each connection is synced daily or weekly; the request time is
            # recorded, so a sync still queued is never queued twice.
            try:
                from app.core.job_queue import get_job_queue
                from app.inventory.scheduling import queue_due_syncs
                from app.scan_jobs.submission import ScanJobSubmission

                queued = queue_due_syncs(
                    SessionLocal,
                    lambda session, connection: ScanJobSubmission(session, get_job_queue()).submit_inventory(
                        connection, None, now_utc,
                    ),
                    now_utc,
                )
                if queued:
                    logger.info("Scheduled inventory sync queued for %d connection(s)", queued)
            except Exception as e_inventory:
                logger.warning("Scheduled inventory sync error: %s", e_inventory)

            # ── CMDB tool sync (GLPI) ─────────────────────────────────────
            # Same rhythm as the inventory: daily or weekly per client.
            try:
                from app.business_context.cmdb_connector import queue_due_syncs as queue_due_cmdb_syncs
                from app.core.job_queue import get_job_queue

                queued = queue_due_cmdb_syncs(SessionLocal, get_job_queue().enqueue_cmdb_sync, now_utc)
                if queued:
                    logger.info("Scheduled CMDB sync queued for %d client(s)", queued)
            except Exception as e_cmdb:
                logger.warning("Scheduled CMDB sync error: %s", e_cmdb)

            # ── Feature 3: Database Backup ────────────────────────────────
            # Run pg_dump every 1440 ticks (≈24 hours), keep last 7 backups.
            try:
                if _backup_counter >= 1440:
                    _backup_counter = 0
                    backup_dir = Path("/data/backups")
                    backup_dir.mkdir(parents=True, exist_ok=True)
                    date_str = now_utc.strftime("%Y%m%d-%H%M%S")
                    backup_file = backup_dir / f"v0cday-{date_str}.sql.gz"

                    # Parse DATABASE_URL for pg_dump connection params
                    db_url = settings.DATABASE_URL
                    env = os.environ.copy()
                    # DATABASE_URL format: postgresql://user:pass@host:port/dbname
                    import re as _re
                    m = _re.match(
                        r"postgresql(?:\+\w+)?://([^:]+):([^@]+)@([^:/]+)(?::(\d+))?/(.+)",
                        db_url,
                    )
                    if m:
                        pg_user, pg_pass, pg_host, pg_port, pg_db = m.groups()
                        pg_port = pg_port or "5432"
                        env["PGPASSWORD"] = pg_pass
                        cmd = (
                            f"pg_dump -h {pg_host} -p {pg_port} -U {pg_user} -d {pg_db} "
                            f"| gzip > {backup_file}"
                        )
                    else:
                        # Fallback to default container names
                        env["PGPASSWORD"] = "app"
                        cmd = f"pg_dump -h db -U app -d app | gzip > {backup_file}"

                    result = subprocess.run(
                        cmd, shell=True, env=env,
                        capture_output=True, text=True, timeout=600,
                    )
                    if result.returncode == 0:
                        logger.info("Database backup created: %s", backup_file)
                    else:
                        logger.warning(
                            "Database backup failed (rc=%d): %s",
                            result.returncode, result.stderr[:500],
                        )

                    # Rotate: keep only the last 7 backups
                    existing = sorted(backup_dir.glob("v0cday-*.sql.gz"))
                    if len(existing) > 7:
                        for old in existing[:-7]:
                            try:
                                old.unlink()
                                logger.info("Deleted old backup: %s", old.name)
                            except Exception as e_del:
                                logger.warning("Failed to delete old backup %s: %s", old.name, e_del)
            except Exception as e_feat3:
                logger.warning("Database backup feature error: %s", e_feat3)

            # ── Feature 4: Auto Update Check ─────────────────────────────
            # Check GitHub for new releases every 1440 ticks (≈24 hours).
            # If update available, send notification via configured integrations.
            try:
                if _update_check_counter >= 1440:
                    _update_check_counter = 0
                    import urllib.request
                    current = settings.PLATFORM_VERSION
                    repo = settings.GITHUB_REPO
                    try:
                        url = f"https://api.github.com/repos/{repo}/releases/latest"
                        req = urllib.request.Request(url, headers={
                            "Accept": "application/vnd.github+json",
                            "User-Agent": "v0cday-Platform",
                        })
                        with urllib.request.urlopen(req, timeout=15) as resp:
                            release = _json.loads(resp.read().decode())

                        latest_tag = release.get("tag_name", "")
                        latest_ver = latest_tag.lstrip("vV")

                        def _vt(v):
                            try: return tuple(int(x) for x in v.split("."))
                            except: return (0, 0, 0)

                        if _vt(latest_ver) > _vt(current):
                            # Clear cached check so UI also picks it up
                            try:
                                r_upd = Redis.from_url(settings.REDIS_URL)
                                r_upd.delete("update_check_cache")
                            except Exception:
                                pass

                            # Only logged and shown in Settings → System: the integrations
                            # belong to the clients, and a platform update is the MSP's business.
                            logger.info("Update available: v%s → v%s", current, latest_ver)
                        else:
                            logger.debug("Update check: v%s is latest", current)
                    except Exception as e_gh:
                        logger.debug("Update check failed: %s", e_gh)
            except Exception as e_feat4:
                logger.warning("Update check feature error: %s", e_feat4)

        except Exception as e:
            logger.warning("Scheduler tick error: %s", e)
        finally:
            # Always return the connection to the pool — a tick that raises
            # before this point would otherwise leak one session per minute
            # and exhaust the SQLAlchemy pool.
            if db is not None:
                try:
                    db.close()
                except Exception as e_close:
                    logger.warning("Scheduler session close failed: %s", e_close)

@app.on_event("startup")
def start_scheduler():
    t = _threading.Thread(target=_schedule_loop, daemon=True)
    t.start()


# The session factory is looked up at each call: tests replace it.
install_activity_log(app, lambda: SessionLocal())


# ─── Routers ────────────────────────────────────────────────────────────────────
app.include_router(auth_router)
app.include_router(cred_router)
app.include_router(ds_router)
app.include_router(scan_router)
app.include_router(settings_router)
app.include_router(graph_router)
app.include_router(integrations_router)
app.include_router(ai_router)
app.include_router(api_scanner_router)
app.include_router(iac_scanner_router)
app.include_router(web_auth_router)
app.include_router(threat_intel_router)
app.include_router(network_devices_router)  # before /assets/{asset_id}, which would take /assets/devices
app.include_router(assets_router)
app.include_router(reports_router)
app.include_router(events_router)
app.include_router(analytics_router)
app.include_router(identities_router)
app.include_router(leak_sources_router)
app.include_router(inventory_router)
app.include_router(access_router)
app.include_router(activity_router)
app.include_router(activity_alerts_router)
app.include_router(business_context_router)
app.include_router(probes_router)
app.include_router(probe_agent_router)
app.include_router(osquery_router)
app.include_router(osquery_live_router)

