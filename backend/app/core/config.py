import os
from pydantic import BaseModel, field_validator


# ── AI timeout hierarchy ──────────────────────────────────────────────────
# These three MUST stay ordered:
#     AI_CLI_TIMEOUT  <  AI_ANALYSIS_TIMEOUT  <  AI_STALE_AFTER_SECONDS
#
#   AI_CLI_TIMEOUT         budget for a SINGLE provider call (CLI subprocess).
#                          The validate_then_exploit mode makes two calls in one
#                          job, so the default is half the job budget.
#   AI_ANALYSIS_TIMEOUT    RQ job_timeout. RQ SIGKILLs the work horse here, so
#                          it must exceed the provider budget — otherwise the
#                          task dies before its except-block can record why.
#   AI_STALE_AFTER_SECONDS the scheduler watchdog. Must exceed the RQ timeout,
#                          or it fails analyses that are still legitimately
#                          running (this is what produced the bogus
#                          "stuck for over 15 minutes" errors).
_AI_ANALYSIS_TIMEOUT = int(os.getenv("AI_ANALYSIS_TIMEOUT", "2700"))
# Per provider call. No longer derived from "two calls per job": findings are
# analysed in batches, so the call count varies with scan size. The engine
# refuses to start a batch it cannot finish inside the job budget instead.
_AI_CLI_TIMEOUT = int(os.getenv("AI_CLI_TIMEOUT", "0")) or 600
_AI_STALE_AFTER = int(os.getenv("AI_STALE_AFTER_SECONDS", "0")) or (_AI_ANALYSIS_TIMEOUT + 600)

# Self-correct a misordered configuration rather than failing scans at runtime.
# Two calls plus overhead must still fit inside the RQ job budget.
# At least one call plus overhead must fit, or nothing can ever run.
if _AI_CLI_TIMEOUT + 300 > _AI_ANALYSIS_TIMEOUT:
    _AI_CLI_TIMEOUT = max(60, _AI_ANALYSIS_TIMEOUT - 300)
if _AI_STALE_AFTER <= _AI_ANALYSIS_TIMEOUT:
    _AI_STALE_AFTER = _AI_ANALYSIS_TIMEOUT + 600


class Settings(BaseModel):
    # "production" makes the platform refuse to start with an unsafe setting
    # (app/core/production.py). docker-compose.prod.yml sets it.
    APP_ENV: str = os.getenv("APP_ENV", "development")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret-CHANGE-ME")
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", "postgresql+psycopg2://app:app@localhost:5432/app"
    )
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    # Comma-separated CIDR ranges + domain suffixes
    ALLOWLIST: str = os.getenv(
        "ALLOWLIST",
        "10.0.0.0/8,192.168.0.0/16,172.16.0.0/12,127.0.0.0/8,.internal.local,.local",
    )

    SCAN_TIMEOUT_SECONDS: int = int(os.getenv("SCAN_TIMEOUT_SECONDS", "15"))
    # Global scan budget: maximum wall-clock time for the entire scan (all plugins).
    # Must be LESS than RQ job_timeout to allow graceful completion.
    # Default 900s (15 min) with RQ job_timeout=1200s (20 min) gives 5 min headroom.
    SCAN_BUDGET_SECONDS: int = int(os.getenv("SCAN_BUDGET_SECONDS", "900"))
    # RQ job_timeout for a scan. Must exceed the engine's own worst case:
    # (budget - reserve) + one last plugin at the 20% cap + post-processing
    # (saving findings, compliance mapping, graph upserts). RQ SIGKILLs the
    # work-horse at this point, and a SIGKILLed scan loses every finding it
    # had collected, so the margin is deliberately generous.
    SCAN_JOB_TIMEOUT: int = int(os.getenv("SCAN_JOB_TIMEOUT", "0")) or (
        int(os.getenv("SCAN_BUDGET_SECONDS", "900")) + 600
    )
    # Stale-scan watchdog. RQ SIGKILLs the work-horse at SCAN_JOB_TIMEOUT, and a
    # SIGKILLed process cannot write its own status — the row would sit at
    # "running" forever. Must exceed SCAN_JOB_TIMEOUT so a job that is still
    # legitimately running is never touched.
    SCAN_STALE_AFTER_SECONDS: int = int(os.getenv("SCAN_STALE_AFTER_SECONDS", "0")) or (
        (int(os.getenv("SCAN_JOB_TIMEOUT", "0")) or
         int(os.getenv("SCAN_BUDGET_SECONDS", "900")) + 600) + 300
    )
    # Host discovery, run by the client's probe: the probe stops by itself at
    # this budget and keeps the hosts found so far. The watchdog closes a run
    # still open well after it (probe gone), and a discovery no probe took.
    DISCOVERY_BUDGET_SECONDS: int = int(os.getenv("DISCOVERY_BUDGET_SECONDS", "3600"))
    DISCOVERY_STALE_AFTER_SECONDS: int = int(os.getenv("DISCOVERY_BUDGET_SECONDS", "3600")) + 600
    DISCOVERY_UNCLAIMED_AFTER_SECONDS: int = int(os.getenv("DISCOVERY_UNCLAIMED_AFTER_SECONDS", "1800"))
    REPORTS_DIR: str = os.getenv("REPORTS_DIR", "/data/reports")

    # Scan probes. A probe receives the credentials of its scans in clear:
    # its API is refused over plain HTTP unless this is turned off (lab
    # without TLS). HTTPS is recognised from the request itself or from
    # X-Forwarded-Proto sent by a TRUSTED_PROXIES proxy.
    PROBE_REQUIRE_HTTPS: bool = os.getenv("PROBE_REQUIRE_HTTPS", "true").lower() in ("true", "1", "yes")
    PROBE_ENROLLMENT_TTL_HOURS: int = int(os.getenv("PROBE_ENROLLMENT_TTL_HOURS", "24"))
    # A probe not heard from for longer is shown offline.
    PROBE_ONLINE_SECONDS: int = int(os.getenv("PROBE_ONLINE_SECONDS", "120"))
    # Silence after which the client is told its probe is offline (once),
    # then told again when it is back.
    PROBE_OFFLINE_ALERT_MINUTES: int = int(os.getenv("PROBE_OFFLINE_ALERT_MINUTES", "10"))
    # The activity log and the sessions are deleted after this many days
    # (app.activity.retention). 0: never.
    ACTIVITY_RETENTION_DAYS: int = int(os.getenv("ACTIVITY_RETENTION_DAYS", "365"))
    # The probe image every probe should run, pinned by digest
    # (registry/v0cday-probe@sha256:...). Probes read it in their heartbeat;
    # each appliance's updater pulls it, checks its signature, and switches.
    # Empty: probes keep their image.
    PROBE_IMAGE: str = os.getenv("PROBE_IMAGE", "")
    # Updates of probes installed from the source (deploy/probe): Root asks a
    # probe to move to the platform's own commit, the updater installed on
    # the probe's VM does it. The commit comes from PLATFORM_BUILD, else from
    # the file scripts/deploy.sh writes.
    PLATFORM_BUILD: str = os.getenv("PLATFORM_BUILD", "")
    PLATFORM_BUILD_FILE: str = os.getenv("PLATFORM_BUILD_FILE", "/data/platform-build")
    # A request no updater took in this time fails (no updater installed);
    # an update not finished in this time fails (a build takes ~20 min).
    PROBE_UPDATE_PICKUP_SECONDS: int = int(os.getenv("PROBE_UPDATE_PICKUP_SECONDS", "600"))
    PROBE_UPDATE_RUN_SECONDS: int = int(os.getenv("PROBE_UPDATE_RUN_SECONDS", "3600"))

    # osquery agents on the clients' devices (app.osquery). They reach the
    # agent gateway, a process of its own, at /agent/<client public id>/….
    # Its API is refused over plain HTTP unless this is turned off.
    OSQUERY_REQUIRE_HTTPS: bool = os.getenv("OSQUERY_REQUIRE_HTTPS", "true").lower() in ("true", "1", "yes")
    # Password of the gateway's own database role (v0cday_gateway), created
    # by the backend at start. scripts/deploy.sh generates it.
    OSQUERY_GATEWAY_DB_PASSWORD: str = os.getenv("OSQUERY_GATEWAY_DB_PASSWORD", "")
    # Devices pending or active per client, unless set for the client.
    OSQUERY_MAX_DEVICES_PER_CLIENT: int = int(os.getenv("OSQUERY_MAX_DEVICES_PER_CLIENT", "5000"))
    # Enrollment attempts per minute from one address (a whole office behind
    # one NAT address enrolls at once after a mass deployment: osquery
    # retries, so a burst is only spread out).
    OSQUERY_ENROLLMENTS_PER_MINUTE: int = int(os.getenv("OSQUERY_ENROLLMENTS_PER_MINUTE", "120"))
    # How often devices send their inventory snapshots (seconds, at least 60).
    OSQUERY_SNAPSHOT_INTERVAL: int = int(os.getenv("OSQUERY_SNAPSHOT_INTERVAL", "3600"))
    # Config and log requests of one device per minute, and failed ones per address.
    OSQUERY_REQUESTS_PER_MINUTE: int = int(os.getenv("OSQUERY_REQUESTS_PER_MINUTE", "120"))
    # Live queries and their answers are deleted after this many days. 0: never.
    OSQUERY_LIVE_RETENTION_DAYS: int = int(os.getenv("OSQUERY_LIVE_RETENTION_DAYS", "30"))
    # Devices in the trash are deleted for good after this many days (0: never).
    OSQUERY_TRASH_DAYS: int = int(os.getenv("OSQUERY_TRASH_DAYS", "30"))
    # Official osquery packages, downloaded once and checked (app.osquery.packages).
    OSQUERY_PACKAGE_DIR: str = os.getenv("OSQUERY_PACKAGE_DIR", "/data/osquery/packages")
    # A mirror of https://github.com/osquery/osquery/releases/download (same layout).
    OSQUERY_PACKAGE_BASE_URL: str = os.getenv("OSQUERY_PACKAGE_BASE_URL", "https://github.com/osquery/osquery/releases/download")
    # Packages the agent gateway may read, for automatic updates (app.osquery.updater).
    OSQUERY_UPDATE_DIR: str = os.getenv("OSQUERY_UPDATE_DIR", "/data/osquery/updates")
    # The root of the CA of the platform's HTTPS certificate when it is not a
    # public one (Caddy internal): installers carry it. scripts/deploy.sh writes it.
    OSQUERY_SERVER_CA_FILE: str = os.getenv("OSQUERY_SERVER_CA_FILE", "/data/osquery/server-ca.pem")

    NEO4J_URI: str = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    NEO4J_USER: str = os.getenv("NEO4J_USER", "neo4j")
    NEO4J_PASSWORD: str = os.getenv("NEO4J_PASSWORD", "password")

    DEFAULT_ADMIN_EMAIL: str = os.getenv("DEFAULT_ADMIN_EMAIL", "admin@local")
    DEFAULT_ADMIN_PASSWORD: str = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123")
    DEFAULT_WORKSPACE: str = os.getenv("DEFAULT_WORKSPACE", "default")

    # Reverse proxies whose X-Forwarded-For header may be trusted. Anything
    # arriving from outside these ranges has its XFF ignored, because a client
    # can set that header to whatever it likes. Defaults cover the Docker
    # bridge networks and loopback, which is where the bundled Vite proxy and
    # docker-proxy sit.
    # Keep this to the actual proxy hops only. Adding a client network (e.g.
    # 192.168.0.0/16 here) would let any LAN user forge X-Forwarded-For and
    # rotate rate-limit buckets at will.
    TRUSTED_PROXIES: str = os.getenv(
        "TRUSTED_PROXIES", "127.0.0.0/8,::1/128,172.16.0.0/12"
    )

    # CORS: comma-separated origins, or "*" for all (NOT recommended in production)
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:8888")
    # Address of the web UI, for links in alerts (e.g. https://v0cday.example.com).
    # Empty: the first CORS origin, which is where the UI is served from.
    PUBLIC_URL: str = os.getenv("PUBLIC_URL", "")

    # ── Platform Update ────────────────────────────────────────────
    GITHUB_REPO: str = os.getenv("GITHUB_REPO", "Tompr1/VulnScan")
    PLATFORM_VERSION: str = os.getenv("PLATFORM_VERSION", "4.0.0")

    # ── AI Providers ──────────────────────────────────────────────
    AZURE_OPENAI_ENDPOINT: str = os.getenv("AZURE_OPENAI_ENDPOINT", "")
    AZURE_OPENAI_API_KEY: str = os.getenv("AZURE_OPENAI_API_KEY", "")
    AZURE_OPENAI_DEPLOYMENT: str = os.getenv("AZURE_OPENAI_DEPLOYMENT", "gpt-4.1-mini")
    AZURE_OPENAI_API_VERSION: str = os.getenv("AZURE_OPENAI_API_VERSION", "2025-01-01-preview")

    CLAUDE_CLI_PATH: str = os.getenv("CLAUDE_CLI_PATH", "claude")
    CLAUDE_CLI_MODEL: str = os.getenv("CLAUDE_CLI_MODEL", "claude-opus-4-6")
    CLAUDE_CLI_ENABLED: bool = os.getenv("CLAUDE_CLI_ENABLED", "false").lower() in ("true", "1", "yes")

    # Anthropic API — alternative to CLI when host CPU can't run Bun (no AVX)
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
    ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-opus-4-5")

    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    # A key from Google AI Studio without billing is on the free tier: few
    # requests per minute and per day. Calls are then spaced 60/GEMINI_RPM s.
    GEMINI_FREE_TIER: bool = os.getenv("GEMINI_FREE_TIER", "true").lower() in ("true", "1", "yes")
    GEMINI_RPM: int = max(1, int(os.getenv("GEMINI_RPM", "5") or 5))

    MISTRAL_API_KEY: str = os.getenv("MISTRAL_API_KEY", "")
    MISTRAL_MODEL: str = os.getenv("MISTRAL_MODEL", "mistral-large-latest")

    AI_ANALYSIS_TIMEOUT: int = _AI_ANALYSIS_TIMEOUT
    AI_CLI_TIMEOUT: int = _AI_CLI_TIMEOUT
    AI_STALE_AFTER_SECONDS: int = _AI_STALE_AFTER

    # Findings per provider call. Keep at or below prompts.MAX_FULL_DETAIL (30)
    # so every finding in a batch is sent with full detail: beyond that the
    # prompt builder degrades findings to title-only summaries, and past
    # MAX_FULL_DETAIL + MAX_SUMMARY it drops them entirely.
    AI_BATCH_SIZE: int = int(os.getenv("AI_BATCH_SIZE", "30"))

    # Output-token budget per batch call. For reasoning models (GLM, Qwen via
    # OpenRouter) the reasoning trace is billed against this same budget: at
    # 8192, GLM 5.3 Flash spent 6.6k-8.6k tokens reasoning over a 30-finding
    # validate batch and was cut off (finish_reason=length) before answering.
    AI_MAX_TOKENS: int = int(os.getenv("AI_MAX_TOKENS", "16384"))

    # GeoIP — path to GeoLite2-City.mmdb for IP → City/Country resolution
    GEOIP_DB_PATH: str = os.getenv("GEOIP_DB_PATH", "/data/GeoLite2-City.mmdb")

    @field_validator("SECRET_KEY")
    @classmethod
    def secret_key_not_empty(cls, v: str) -> str:
        if not v or len(v) < 8:
            raise ValueError("SECRET_KEY must be at least 8 characters")
        return v

    def cors_origins_list(self) -> list[str]:
        if self.CORS_ORIGINS == "*":
            return ["*"]
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def public_url(self) -> str | None:
        """Base URL of the web UI for links sent outside (alerts)."""
        if self.PUBLIC_URL.strip():
            return self.PUBLIC_URL.strip().rstrip("/")
        origins = [o for o in self.cors_origins_list() if o != "*"]
        return origins[0].rstrip("/") if origins else None

    def available_ai_providers(self) -> list[dict]:
        """Return list of configured AI providers."""
        import shutil
        providers = []
        if self.AZURE_OPENAI_ENDPOINT and self.AZURE_OPENAI_API_KEY:
            providers.append({
                "id": "azure_openai",
                "name": "Azure OpenAI",
                "model": self.AZURE_OPENAI_DEPLOYMENT,
            })
        if self.CLAUDE_CLI_ENABLED or shutil.which(self.CLAUDE_CLI_PATH):
            providers.append({
                "id": "claude_cli",
                "name": "Claude CLI",
                "model": self.CLAUDE_CLI_MODEL,
            })
        if self.ANTHROPIC_API_KEY:
            providers.append({
                "id": "claude_api",
                "name": "Claude (API)",
                "model": self.ANTHROPIC_MODEL,
            })
        if self.GEMINI_API_KEY:
            providers.append({
                "id": "gemini",
                "name": "Gemini (free tier)" if self.GEMINI_FREE_TIER else "Gemini",
                "model": self.GEMINI_MODEL,
            })
        if self.MISTRAL_API_KEY:
            providers.append({
                "id": "mistral",
                "name": "Mistral",
                "model": self.MISTRAL_MODEL,
            })
        return providers


settings = Settings()

