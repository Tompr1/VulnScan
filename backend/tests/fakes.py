"""
Test doubles shared by the test suite.

Vocabulary (Meszaros, xUnit Test Patterns):
- Stub  — returns canned answers (StubCvssEnricher, StubExecutor, StubIntegrationSource);
- Fake  — lightweight working implementation (InMemoryScanJobRepository, FakeClock);
- Spy   — records calls so the test can assert on them (SpyChannel, SpyJobQueue, ...).

They implement the production protocols, which is what makes them
substitutable (Liskov) without any patching.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

from app.core.job_queue import QueueUnavailableError
from app.cve.cpe import Cpe
from app.scan_jobs.notifications import Integration, ScanFailure, ScanSummary
from app.scan_jobs.assignment import ScanAssignment, ScanReport
from app.probe_agent.platform import Dataset
from app.scan_jobs.processing import ProcessedFinding
from app.scan_jobs.repository import JobCompletion, JobFailure, ScanJobSnapshot
from app.scanner.context import ScanContext
from app.scanner.plugins.base import Finding, Plugin, PluginMeta, PluginResult
from app.scanner.profile import ScanProfile
from app.scanner.resources import (
    CredentialError,
    CredentialLabel,
    InMemoryCredentialVault,
    InMemoryReferenceData,
    ScanCredential,
    ScanResources,
)


# ── Clock ─────────────────────────────────────────────────────────────────────

class FakeClock:
    """Monotonic clock and UTC clock that only move when told to."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.utc = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        return self.now

    def utc_now(self) -> datetime:
        return self.utc

    def advance(self, seconds: float) -> None:
        self.now += seconds
        self.utc += timedelta(seconds=seconds)


# ── Plugins ───────────────────────────────────────────────────────────────────

def meta(plugin_id: str, **overrides: Any) -> PluginMeta:
    values: dict[str, Any] = {"plugin_id": plugin_id, "name": plugin_id.title(), "category": "test"}
    values.update(overrides)
    return PluginMeta(**values)


class FakePlugin(Plugin):
    """Configurable plugin that also records the targets it was run against."""

    def __init__(
        self,
        plugin_meta: PluginMeta,
        findings: list[Finding] | None = None,
        artifacts: dict[str, Any] | None = None,
        error: Exception | None = None,
        sleep_seconds: float = 0.0,
        on_run=None,
    ) -> None:
        super().__init__(plugin_meta)
        self._findings = findings or []
        self._artifacts = artifacts or {}
        self._error = error
        self._sleep_seconds = sleep_seconds
        self._on_run = on_run
        self.targets: list[str] = []
        self.contexts: list[ScanContext] = []

    async def run(self, target: str, ctx: ScanContext) -> PluginResult:
        self.targets.append(target)
        self.contexts.append(ctx)
        if self._on_run:
            self._on_run(ctx)
        if self._sleep_seconds:
            await asyncio.sleep(self._sleep_seconds)
        if self._error:
            raise self._error
        return PluginResult(findings=list(self._findings), artifacts=dict(self._artifacts))

    @property
    def was_run(self) -> bool:
        return bool(self.targets)


def finding(title: str = "Finding", **overrides: Any) -> Finding:
    values: dict[str, Any] = {"plugin_id": "test.plugin", "title": title, "fingerprint": f"fp-{title}"}
    values.update(overrides)
    return Finding(**values)


# ── Scan cancellation & job queue ─────────────────────────────────────────────

class SpyCancellationSignal:
    def __init__(self, cancelled_jobs: set[int] | None = None) -> None:
        self._cancelled = set(cancelled_jobs or ())
        self.requested: list[int] = []

    def request(self, job_id: int) -> None:
        self.requested.append(job_id)
        self._cancelled.add(job_id)

    def consume(self, job_id: int) -> bool:
        if job_id in self._cancelled:
            self._cancelled.discard(job_id)
            return True
        return False


class SpyJobQueue:
    def __init__(self, available: bool = True) -> None:
        self.available = available
        self.scans: list[int] = []
        self.analyses: list[int] = []
        self.reports: list[tuple[int, dict]] = []
        self.cmdb_syncs: list[int] = []

    def enqueue_scan(self, job_id: int) -> None:
        self._check()
        self.scans.append(job_id)

    def enqueue_report(self, job_id: int, report: dict) -> None:
        self._check()
        self.reports.append((job_id, report))

    def enqueue_ai_analysis(self, analysis_id: int) -> None:
        self._check()
        self.analyses.append(analysis_id)

    def enqueue_cmdb_sync(self, workspace_id: int) -> None:
        self._check()
        self.cmdb_syncs.append(workspace_id)

    def _check(self) -> None:
        if not self.available:
            raise QueueUnavailableError("redis down")


# ── Finding processing ────────────────────────────────────────────────────────

class StubCvssEnricher:
    def __init__(self, scores: dict[str, tuple[float | None, float]] | None = None, default_confidence: float = 0.9) -> None:
        self._scores = scores or {}
        self._default_confidence = default_confidence

    def enrich_finding_cvss(self, cve_id: str, current_cvss: float | None) -> tuple[float | None, float]:
        return self._scores.get(cve_id, (current_cvss, self._default_confidence))


def no_compliance(cve: str | None, plugin_id: str) -> list[str]:
    return []


# ── Notifications ─────────────────────────────────────────────────────────────

class StubIntegrationSource:
    def __init__(self, integrations: list[Integration] | None = None, preferences: dict | None = None, error: Exception | None = None) -> None:
        self._integrations = integrations or []
        self._preferences = preferences or {}
        self._error = error

    def enabled_integrations(self, workspace_id: int) -> list[Integration]:
        if self._error:
            raise self._error
        return list(self._integrations)

    def notification_preferences(self, workspace_id: int) -> dict:
        return self._preferences


class SpyChannel:
    def __init__(self, error: Exception | None = None) -> None:
        self.completed: list[tuple[dict, ScanSummary]] = []
        self.failed: list[tuple[dict, ScanFailure]] = []
        self.alerts: list[tuple[dict, Any]] = []
        self._error = error

    def scan_completed(self, config: dict, summary: ScanSummary) -> None:
        if self._error:
            raise self._error
        self.completed.append((config, summary))

    def scan_failed(self, config: dict, failure: ScanFailure) -> None:
        if self._error:
            raise self._error
        self.failed.append((config, failure))

    def device_alert(self, config: dict, alert: Any) -> None:
        if self._error:
            raise self._error
        self.alerts.append((config, alert))

    def probe_status(self, config: dict, alert: Any) -> None:
        if self._error:
            raise self._error
        self.alerts.append((config, alert))

    def agent_updates_stopped(self, config: dict, alert: Any) -> None:
        if self._error:
            raise self._error
        self.alerts.append((config, alert))

    def agent_version_available(self, config: dict, alert: Any) -> None:
        if self._error:
            raise self._error
        self.alerts.append((config, alert))


class SpyNotifier:
    """Stands in for ScanNotifier in runner tests."""

    def __init__(self) -> None:
        self.completed: list[tuple[int, ScanSummary]] = []
        self.failed: list[tuple[int, ScanFailure]] = []
        self.alerts: list[tuple[int, Any]] = []

    def scan_completed(self, workspace_id: int, summary: ScanSummary) -> None:
        self.completed.append((workspace_id, summary))

    def scan_failed(self, workspace_id: int, failure: ScanFailure) -> None:
        self.failed.append((workspace_id, failure))

    def device_alert(self, workspace_id: int, alert: Any) -> None:
        self.alerts.append((workspace_id, alert))

    def probe_status(self, workspace_id: int, alert: Any) -> None:
        self.alerts.append((workspace_id, alert))

    def agent_updates_stopped(self, workspace_id: int, alert: Any) -> None:
        self.alerts.append((workspace_id, alert))

    def agent_version_available(self, workspace_id: int, alert: Any) -> None:
        self.alerts.append((workspace_id, alert))


# ── Scan job runner collaborators ─────────────────────────────────────────────

@dataclass
class StoredJob:
    snapshot: ScanJobSnapshot
    status: str = "queued"
    started_at: datetime | None = None
    finished_at: datetime | None = None
    failure: JobFailure | None = None
    completion: JobCompletion | None = None
    progress: list[str] = field(default_factory=list)


class InMemoryScanJobRepository:
    """Fake ScanJobRepository backed by dictionaries."""

    def __init__(self) -> None:
        self.jobs: dict[int, StoredJob] = {}
        self.profiles: dict[tuple[int, int], ScanProfile] = {}
        self.suppressed: dict[int, set[str]] = {}
        self.saved: dict[int, list[ProcessedFinding]] = {}
        self.deleted_credentials_for: list[int] = []
        self.fail_on_mark_failed = False

    def add_job(self, snapshot: ScanJobSnapshot) -> None:
        self.jobs[snapshot.id] = StoredJob(snapshot)

    def add_profile(self, workspace_id: int, profile_id: int, profile: ScanProfile) -> None:
        self.profiles[(workspace_id, profile_id)] = profile

    def status_of(self, job_id: int) -> str:
        return self.jobs[job_id].status

    def load_job(self, job_id: int) -> ScanJobSnapshot | None:
        stored = self.jobs.get(job_id)
        return stored.snapshot if stored else None

    def load_profile(self, workspace_id: int, profile_id: int | None) -> ScanProfile | None:
        return self.profiles.get((workspace_id, profile_id)) if profile_id is not None else None

    def mark_running(self, job_id: int, at: datetime) -> None:
        self.jobs[job_id].status, self.jobs[job_id].started_at = "running", at

    def start_processing(self, job_id: int) -> bool:
        if self.jobs[job_id].status != "running":
            return False
        self.jobs[job_id].status = "processing"
        return True

    def mark_failed(self, job_id: int, failure: JobFailure, at: datetime) -> None:
        if self.fail_on_mark_failed:
            raise RuntimeError("database unavailable")
        stored = self.jobs[job_id]
        stored.status, stored.failure, stored.finished_at = "failed", failure, at

    def mark_done(self, job_id: int, completion: JobCompletion, at: datetime) -> None:
        stored = self.jobs[job_id]
        stored.status, stored.completion, stored.finished_at = "done", completion, at

    def mark_analyzing(self, job_id: int) -> None:
        self.jobs[job_id].status = "analyzing"

    def write_progress(self, job_id: int, progress_json: str) -> None:
        self.jobs[job_id].progress.append(progress_json)

    def suppressed_fingerprints(self, workspace_id: int) -> set[str]:
        return self.suppressed.get(workspace_id, set())

    def compliance_rows(self) -> list[dict]:
        return []

    def save_findings(self, job: ScanJobSnapshot, findings: list[ProcessedFinding]) -> None:
        self.saved.setdefault(job.id, []).extend(findings)

    def delete_ephemeral_credential(self, job: ScanJobSnapshot) -> None:
        self.deleted_credentials_for.append(job.id)


class StubExecutor:
    def __init__(
        self,
        findings: list[Finding] | None = None,
        error: Exception | None = None,
        ai_analysis: bool = True,
    ) -> None:
        self.ai_analysis = ai_analysis
        self._findings = findings or []
        self._error = error
        self.received_assignments: list[ScanAssignment] = []
        self.received_resources: list[ScanResources] = []

    @property
    def received_profiles(self) -> list[ScanProfile]:
        return [assignment.profile for assignment in self.received_assignments]

    async def execute(self, assignment: ScanAssignment, resources: ScanResources, progress) -> list[Finding]:
        self.received_assignments.append(assignment)
        self.received_resources.append(resources)
        await progress(0, 1, "stub", "Stub", "running")
        if self._error:
            raise self._error
        await progress(0, 1, "stub", "Stub", "done")
        return list(self._findings)


class SpyGraph:
    def __init__(self) -> None:
        self.recorded: list[ProcessedFinding] = []
        self.closed = False

    def record(self, workspace_id: int, target: str, finding: ProcessedFinding) -> None:
        self.recorded.append(finding)

    def close(self) -> None:
        self.closed = True


class StubAiTrigger:
    def __init__(self, queues: bool = False, error: Exception | None = None) -> None:
        self._queues = queues
        self._error = error
        self.calls: list[tuple[int, int, int]] = []

    def maybe_queue(self, job_id: int, workspace_id: int, saved_findings: int) -> bool:
        self.calls.append((job_id, workspace_id, saved_findings))
        if self._error:
            raise self._error
        return self._queues


# ── Scan resources (credentials, reference data) ─────────────────────────────

def credential(credential_id: int = 1, **overrides: Any) -> ScanCredential:
    values: dict[str, Any] = {
        "id": credential_id, "name": f"cred-{credential_id}", "username": "audit",
        "secret_type": "password", "secret": "s3cret",
    }
    values.update(overrides)
    return ScanCredential(**values)


def scan_resources(
    *credentials: ScanCredential,
    datasets: dict[str, list[list[Any]]] | None = None,
    catalog=None,
) -> ScanResources:
    return ScanResources(InMemoryCredentialVault(credentials), InMemoryReferenceData(datasets, catalog))


class UnreadableCredentialVault:
    """Every credential exists but its secret cannot be decrypted."""

    def get(self, credential_id: int) -> ScanCredential | None:
        raise CredentialError(f"cannot decrypt #{credential_id}")

    def labels(self) -> list[CredentialLabel]:
        return []


def plugin_context(resources: ScanResources | None = None, **artifacts: Any) -> ScanContext:
    """Context of one plugin run; artifact keys use ``__`` for ``.``
    (``net__open_ports`` sets ``net.open_ports``)."""
    ctx = ScanContext(resources=resources)
    for key, value in artifacts.items():
        ctx.set(key.replace("__", "."), value)
    return ctx



# ── Probe agent ───────────────────────────────────────────────────────────────

class FakePlatform:
    """The platform as a probe sees it (PlatformClient), in memory.

    ``jobs`` are handed out in order; ``stop_after_progress`` makes the
    platform answer "stop" from that many progress documents on; ``fail``
    maps a method name to the exception it raises (once per entry)."""

    def __init__(self, jobs=(), datasets=None, catalog_complete=True, records=None, stop_after_progress=None):
        self.jobs = list(jobs)
        self.datasets = dict(datasets or {})  # kind -> (etag, content)
        self.catalog_complete = catalog_complete
        self.records = list(records or [])
        self.stop_after_progress = stop_after_progress
        self.fail: dict[str, list[Exception]] = {}
        self.progress_sent: list[tuple[int, dict]] = []
        self.reports: list[ScanReport] = []
        self.downloads: list[str] = []
        self.lookups: list[set] = []
        self.heartbeats = 0

    def _maybe_fail(self, method: str) -> None:
        if self.fail.get(method):
            raise self.fail[method].pop(0)

    def heartbeat(self, hostname=None):
        self._maybe_fail("heartbeat")
        self.heartbeats += 1
        return {"probe_id": 1, "workspace_id": 1, "server_time": "2026-11-26T12:00:00+00:00"}

    def next_job(self, wait=25):
        self._maybe_fail("next_job")
        return self.jobs.pop(0) if self.jobs else None

    def progress(self, job_id, document):
        self._maybe_fail("progress")
        self.progress_sent.append((job_id, document))
        return self.stop_after_progress is not None and len(self.progress_sent) >= self.stop_after_progress

    def report(self, job_id, report):
        self._maybe_fail("report")
        self.reports.append(report)

    def discovery_progress(self, discovery_id, probed, hosts):
        self._maybe_fail("discovery_progress")
        self.progress_sent.append((discovery_id, {"probed": probed, "hosts": list(hosts)}))
        return self.stop_after_progress is not None and len(self.progress_sent) >= self.stop_after_progress

    def discovery_report(self, report):
        self._maybe_fail("discovery_report")
        self.reports.append(report)

    def reference_status(self):
        self._maybe_fail("reference_status")
        return {"cve_catalog_complete": self.catalog_complete,
                "datasets": {kind: etag for kind, (etag, _) in self.datasets.items()}}

    def dataset(self, kind, etag=None):
        self._maybe_fail("dataset")
        current, content = self.datasets.get(kind, ("empty", []))
        if etag == current:
            return None
        self.downloads.append(kind)
        return Dataset(current, content)

    def cve_records(self, products):
        self._maybe_fail("cve_records")
        self.lookups.append(set(products))
        wanted = set(products)  # canonical keys, as the platform's catalog stores them
        return [r for r in self.records if any(Cpe.parse(m["cpe23"]).product_key in wanted for m in r["matches"])]


# ── The outside world, at the network level (acceptance tests) ────────────────
#
# Fakes of the cloud services a client tenant is read from, answering the HTTP
# requests the production clients send (GraphClient, HibpClient): status
# codes, error bodies and paging as the real services document them. Installed
# under httpx's transport, so the code under test runs unchanged, with its
# default factories, from the keys and secrets stored in the database.

def _json(status: int, body: Any) -> httpx.Response:
    return httpx.Response(status, json=body)


def graph_error(status: int, code: str, message: str = "") -> httpx.Response:
    return _json(status, {"error": {"code": code, "message": message or code}})


GRAPH_DENIED = "Authorization_RequestDenied"
GRAPH_NON_PREMIUM = "Authentication_RequestFromNonPremiumTenantOrB2CTenant"
REGISTRATION_REPORT = "/reports/authenticationMethods/userRegistrationDetails"


@dataclass
class FakeMicrosoftTenant:
    """One Entra ID tenant behind login.microsoftonline.com and
    graph.microsoft.com: an app registration (client id + secret) and the
    data Graph would return for it.

    ``denied`` holds the Graph paths (without /v1.0, exactly, or a prefix
    ending in "*") the application has no permission for: Graph answers 403
    Authorization_RequestDenied. Without ``premium`` (Entra ID P1), the
    sign-in activity and the registration report answer 403 with Graph's
    "no premium licence" code. Collections are paged ``page_size`` items at
    a time with @odata.nextLink, like Graph."""

    tenant_id: str
    client_id: str
    client_secret: str
    users: list[dict] = field(default_factory=list)
    registrations: list[dict] = field(default_factory=list)
    methods: dict[str, list[dict]] = field(default_factory=dict)
    roles: list[dict] = field(default_factory=list)
    role_members: dict[str, list[dict]] = field(default_factory=dict)
    group_users: dict[str, list[dict]] = field(default_factory=dict)
    devices: list[dict] = field(default_factory=list)
    apps: list[dict] = field(default_factory=list)
    app_devices: dict[str, list[str]] = field(default_factory=dict)
    skus: list[dict] = field(default_factory=list)
    risk_detections: list[dict] = field(default_factory=list)
    denied: set[str] = field(default_factory=set)
    premium: bool = True
    page_size: int = 2
    requests: list[httpx.Request] = field(default_factory=list)
    hosts = ("login.microsoftonline.com", "graph.microsoft.com")

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host == "login.microsoftonline.com":
            return self._token(request)
        if request.headers.get("authorization") != f"Bearer token-{self.tenant_id}":
            return graph_error(401, "InvalidAuthenticationToken", "Access token is empty or invalid.")
        path = request.url.path.removeprefix("/v1.0")
        if self._matches(path, self.denied):
            return graph_error(403, GRAPH_DENIED, "Insufficient privileges to complete the operation.")
        if not self.premium and (path == REGISTRATION_REPORT or (
                path == "/users" and "signInActivity" in request.url.params.get("$select", ""))):
            return graph_error(403, GRAPH_NON_PREMIUM, "Neither tenant is B2C or tenant doesn't have premium license")
        items = self._collection(path, request)
        if items is None:
            return graph_error(404, "Request_ResourceNotFound", f"Resource '{path}' does not exist.")
        return self._page(request, items)

    def _token(self, request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode())
        if request.url.path != f"/{self.tenant_id}/oauth2/v2.0/token":
            return _json(400, {"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
        if form.get("client_id") != [self.client_id]:
            return _json(400, {"error": "unauthorized_client", "error_description": "AADSTS700016: Application not found."})
        if form.get("client_secret") != [self.client_secret]:
            return _json(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
        return _json(200, {"token_type": "Bearer", "expires_in": 3599, "access_token": f"token-{self.tenant_id}"})

    @staticmethod
    def _matches(path: str, patterns: set[str]) -> bool:
        return any(path == p or (p.endswith("*") and path.startswith(p[:-1])) for p in patterns)

    def _collection(self, path: str, request: httpx.Request) -> list[dict] | None:
        parts = path.strip("/").split("/")
        if path == "/users":
            return self.users
        if path == REGISTRATION_REPORT:
            return self.registrations
        if parts[:1] == ["users"] and parts[2:] == ["authentication", "methods"]:
            return self.methods.get(parts[1], [])
        if path == "/directoryRoles":
            return self.roles
        if parts[:1] == ["directoryRoles"] and parts[2:] == ["members"]:
            return self.role_members.get(parts[1], [])
        if parts[:1] == ["groups"] and parts[2:] == ["transitiveMembers", "microsoft.graph.user"]:
            return self.group_users.get(parts[1], [])
        if path == "/deviceManagement/managedDevices":
            return self.devices
        if path == "/deviceManagement/detectedApps":
            return self.apps
        if parts[:2] == ["deviceManagement", "detectedApps"] and parts[3:] == ["managedDevices"]:
            return [{"id": d} for d in self.app_devices.get(parts[2], [])]
        if path == "/subscribedSkus":
            return self.skus
        if path == "/identityProtection/riskDetections":
            wanted = request.url.params.get("$filter", "")
            prefix = "riskEventType eq '"
            if wanted.startswith(prefix):
                event = wanted[len(prefix):].rstrip("'")
                return [d for d in self.risk_detections if d.get("riskEventType") == event]
            return self.risk_detections
        return None

    def _page(self, request: httpx.Request, items: list[dict]) -> httpx.Response:
        params = dict(request.url.params)
        start = int(params.pop("$skiptoken", 0))
        size = min(self.page_size, int(params.get("$top", self.page_size)))
        body: dict[str, Any] = {"value": list(items[start:start + size])}
        if start + size < len(items):
            query = urlencode({**params, "$skiptoken": start + size})
            body["@odata.nextLink"] = f"https://graph.microsoft.com{request.url.path}?{query}"
        return _json(200, body)

    def graph_paths(self) -> list[str]:
        return [r.url.path.removeprefix("/v1.0") for r in self.requests if r.url.host == "graph.microsoft.com"]


@dataclass
class FakeHibp:
    """haveibeenpwned.com/api/v3 for one API key: 401 for any other key, and
    the domain searches refused (403) for a domain not verified on it."""

    api_key: str
    catalog: list[dict] = field(default_factory=list)
    subscription: dict = field(default_factory=lambda: {"SubscriptionName": "Pro 1", "IncludesStealerLogs": True,
                                                        "SubscribedUntil": "2027-06-01T00:00:00",
                                                        "DomainSearchMaxBreachedAccounts": 1000})
    breached_domains: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    stealer_logs: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    verified_domains: set[str] = field(default_factory=set)
    requests: list[httpx.Request] = field(default_factory=list)
    hosts = ("haveibeenpwned.com",)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if not request.headers.get("user-agent"):
            return _json(403, {"statusCode": 403, "message": "Requests must include a user agent."})
        if request.headers.get("hibp-api-key") != self.api_key:
            return _json(401, {"statusCode": 401, "message": "Access denied due to invalid hibp-api-key."})
        path = request.url.path.removeprefix("/api/v3")
        if path == "/breaches":
            return _json(200, self.catalog)
        if path == "/subscription/status":
            return _json(200, self.subscription)
        if path == "/subscribedDomains":
            return _json(200, [{"DomainName": d, "PwnCount": None, "PwnCountExcludingSpamLists": None,
                                "NextSubscriptionRenewal": None} for d in sorted(self.verified_domains)])
        for prefix, answers in (("/breachedDomain/", self.breached_domains), ("/stealerLogsByEmailDomain/", self.stealer_logs)):
            if path.startswith(prefix):
                domain = path[len(prefix):]
                if domain not in self.verified_domains:
                    return _json(403, {"statusCode": 403, "message": "This domain has not been verified for this API key."})
                if prefix.startswith("/stealer") and not self.subscription.get("IncludesStealerLogs"):
                    return _json(403, {"statusCode": 403, "message": "Your subscription does not include stealer logs."})
                found = answers.get(domain)
                return _json(200, found) if found else httpx.Response(404)
        return httpx.Response(404)

    def paths(self) -> list[str]:
        return [r.url.path.removeprefix("/api/v3") for r in self.requests]


class FakeInternet:
    """Routes each request to the fake owning its host; any other host is
    unreachable, so a test never leaves the machine."""

    def __init__(self, *services: Callable[[httpx.Request], httpx.Response]) -> None:
        self._by_host = {host: service for service in services for host in service.hosts}
        self.unreachable: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        service = self._by_host.get(request.url.host)
        if service is None:
            self.unreachable.append(str(request.url))
            raise httpx.ConnectError(f"no route to {request.url.host} (FakeInternet)", request=request)
        request.read()
        return service(request)

    def install(self, monkeypatch) -> "FakeInternet":
        """Every httpx client of the process now talks to these fakes."""
        internet = self

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return internet(request)

        monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle_request)
        return self


# ── GLPI ──────────────────────────────────────────────────────────────────────

class FakeGlpi:
    """A GLPI REST API (apirest.php) for httpx.MockTransport: search options
    and items per item type, tokens checked, every request kept."""

    URL = "https://glpi.msp.example/apirest.php"
    USER_TOKEN, APP_TOKEN, SESSION = "user-token", "app-token", "session-1"

    def __init__(self, options=None, items=None, app_token_required=False, errors=None):
        self.options = options if options is not None else {}   # itemtype -> listSearchOptions body
        self.items = items if items is not None else {}         # itemtype -> [{option id: value}]
        self.app_token_required = app_token_required
        self.errors = errors or {}                              # path -> (status, body)
        self.requests: list = []
        self.entity: dict | None = None
        self.killed = False

    def __call__(self, request):
        import httpx

        self.requests.append(request)
        path = request.url.path.split("/apirest.php/", 1)[-1]
        if path in self.errors:
            status, body = self.errors[path]
            return httpx.Response(status, json=body)
        if self.app_token_required and request.headers.get("App-Token") != self.APP_TOKEN:
            return httpx.Response(400, json=["ERROR_WRONG_APP_TOKEN_PARAMETER", "missing"])
        if path == "initSession":
            if request.headers.get("Authorization") != f"user_token {self.USER_TOKEN}":
                return httpx.Response(401, json=["ERROR_GLPI_LOGIN_USER_TOKEN", "bad"])
            return httpx.Response(200, json={"session_token": self.SESSION})
        if request.headers.get("Session-Token") != self.SESSION:
            return httpx.Response(401, json=["ERROR_SESSION_TOKEN_INVALID", "no session"])
        if path == "killSession":
            self.killed = True
            return httpx.Response(200, json=True)
        if path == "changeActiveEntities":
            import json

            self.entity = json.loads(request.content)
            return httpx.Response(200, json=True)
        if path.startswith("listSearchOptions/"):
            itemtype = path.split("/", 1)[1]
            if itemtype not in self.options:
                return httpx.Response(400, json=["ERROR_RESOURCE_NOT_FOUND_NOR_COMMONDBTM", "unknown"])
            return httpx.Response(200, json=self.options[itemtype])
        if path.startswith("search/"):
            itemtype = path.split("/", 1)[1]
            items = self.items.get(itemtype, [])
            start, end = (int(x) for x in request.url.params["range"].split("-"))
            if items and start >= len(items):
                return httpx.Response(400, json=["ERROR_RANGE_EXCEED_TOTAL", "range"])
            shown = [int(v) for k, v in request.url.params.multi_items() if k.startswith("forcedisplay")]
            page = [{str(k): v for k, v in item.items() if k in shown or k == 1} for item in items[start:end + 1]]
            return httpx.Response(206 if end + 1 < len(items) else 200,
                                  json={"totalcount": len(items), "count": len(page), "data": page})
        return httpx.Response(404, text="<html>not found</html>")

    def client(self, settings=None, **changes):
        import httpx

        from app.business_context.glpi import GlpiClient, GlpiSettings

        settings = settings or GlpiSettings(self.URL, self.USER_TOKEN, **changes)
        return GlpiClient(settings, http=httpx.Client(transport=httpx.MockTransport(self)),
                          resolve=lambda host, port: [(2, 1, 6, "", ("192.168.10.5", 0))])

    def factory(self):
        """A GlpiClient factory reaching this fake, as the API and the sync take."""
        return lambda settings: self.client(settings)

    def searches(self) -> list:
        return [r for r in self.requests if "/search/" in r.url.path]


def glpi_options(*groups) -> dict:
    """listSearchOptions body: ("Group", {id: name, ...}), ... in order."""
    body = {}
    for n, (group, options) in enumerate(groups):
        body[f"group{n}"] = group
        for option_id, name in options.items():
            body[str(option_id)] = {"name": name, "table": "t", "field": "f", "datatype": "string"}
    return body
