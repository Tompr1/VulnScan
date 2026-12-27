from datetime import date, datetime, timezone
from sqlalchemy import and_, String, Integer, Text, Boolean, Date, DateTime, ForeignKey, Float, Index, UniqueConstraint, CheckConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.session import Base


def now():
    return datetime.now(timezone.utc)


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)


class User(Base):
    """An account of the MSP. It belongs to no client: the clients it may open,
    and its role on each, come from its access grants (app.access)."""

    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), index=True, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    # Admin of every client, present and future, without any grant.
    is_global_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    last_login_location: Mapped[str | None] = mapped_column(String(100), nullable=True)


class UserSession(Base):
    """A sign-in to the web interface, until it ends (app.core.sessions).
    Kept once ended and once its account is deleted: no foreign key."""

    __tablename__ = "user_sessions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # "sid" of its tokens
    user_id: Mapped[int] = mapped_column(Integer, index=True)
    email: Mapped[str] = mapped_column(String(255))
    ip: Mapped[str] = mapped_column(String(64), default="")
    location: Mapped[str | None] = mapped_column(String(100), nullable=True)
    user_agent: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # of its latest token
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_reason: Mapped[str | None] = mapped_column(String(20), nullable=True)


# ── Access control: who may open which client (workspace) ──────────────────

class ClientGroup(Base):
    """A set of clients granted together (e.g. a region, a sector)."""

    __tablename__ = "client_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ClientGroupMember(Base):
    __tablename__ = "client_group_members"
    __table_args__ = (UniqueConstraint("client_group_id", "workspace_id", name="uq_client_group_member"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_group_id: Mapped[int] = mapped_column(ForeignKey("client_groups.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)


class UserGroup(Base):
    """A team of users granted together (e.g. level-1 technicians)."""

    __tablename__ = "user_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class UserGroupMember(Base):
    __tablename__ = "user_group_members"
    __table_args__ = (UniqueConstraint("user_group_id", "user_id", name="uq_user_group_member"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_group_id: Mapped[int] = mapped_column(ForeignKey("user_groups.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)


class AccessGrant(Base):
    """A role given to a user or a user group, on a client or a client group.
    Exactly one principal and one scope are set; deleting either deletes the grant."""

    __tablename__ = "access_grants"
    __table_args__ = (
        CheckConstraint("(user_id IS NULL) <> (user_group_id IS NULL)", name="ck_access_grant_one_principal"),
        CheckConstraint("(workspace_id IS NULL) <> (client_group_id IS NULL)", name="ck_access_grant_one_scope"),
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="ck_access_grant_role"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    user_group_id: Mapped[int | None] = mapped_column(
        ForeignKey("user_groups.id", ondelete="CASCADE"), nullable=True, index=True
    )
    workspace_id: Mapped[int | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True, index=True
    )
    client_group_id: Mapped[int | None] = mapped_column(
        ForeignKey("client_groups.id", ondelete="CASCADE"), nullable=True, index=True
    )
    role: Mapped[str] = mapped_column(String(50))  # admin|analyst|viewer
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Credential(Base):
    __tablename__ = "credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(50), default="ssh")
    username: Mapped[str] = mapped_column(String(255))
    secret_enc: Mapped[str] = mapped_column(Text)
    secret_type: Mapped[str] = mapped_column(String(50), default="password")  # password|ssh_key
    passphrase_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class CveDataset(Base):
    """A reference dataset file (NVD, KEV, EPSS…), shared by every client."""

    __tablename__ = "cve_datasets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(50))
    path: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Profile(Base):
    __tablename__ = "profiles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    plugin_selection_json: Mapped[str] = mapped_column(Text, default="{}")
    options_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    target: Mapped[str] = mapped_column(String(512))
    # Nullable in the database since the startup migration: API, IaC and
    # inventory jobs have no scan profile.
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id"), nullable=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(50), default="queued")  # queued|running|done|failed|cancelled
    scan_type: Mapped[str] = mapped_column(String(20), default="internal")  # internal|external
    # The job outlives its author: deleting the account keeps the job.
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Stamped when a worker picks the job up. The stale-job watchdog measures
    # from here: a job still waiting behind a busy queue has not started
    # spending its budget yet.
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    meta_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Where the job runs: "platform" (an RQ worker) or "probe" (the client's
    # probe, which claims it), and which probe claimed it.
    runs_on: Mapped[str] = mapped_column(String(16), default="platform", server_default="platform")
    probe_id: Mapped[int | None] = mapped_column(
        ForeignKey("probes.id", ondelete="SET NULL"), nullable=True, index=True
    )


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True, index=True)
    owner: Mapped[str] = mapped_column(String(255), default="")
    default_profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id"), nullable=True)
    default_credential_id: Mapped[int | None] = mapped_column(ForeignKey("credentials.id"), nullable=True)
    tags_json: Mapped[str] = mapped_column(Text, default="[]")
    sla_overrides_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    schedule_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AssetTarget(Base):
    """A scan target (IP, hostname, CIDR…) registered on an asset, so it can
    be rescanned later even before any scan job has run against it."""

    __tablename__ = "asset_targets"
    __table_args__ = (UniqueConstraint("asset_id", "target", name="uq_asset_targets_asset_target"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    target: Mapped[str] = mapped_column(String(512))
    # What people call the target ("ERP", "Sophos"), shown next to its address.
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # The credential chosen for this target when it was added (discovery).
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class NetworkDevice(Base):
    """A target that is a network device (firewall, switch…): how to sign in
    to it over SSH, with the target's credential, and the host key people
    approved for it (app.network_devices)."""

    __tablename__ = "network_devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("asset_targets.id", ondelete="CASCADE"), unique=True)
    vendor: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(32))
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    host_key_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_key_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_connected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Whether the probe also reads the configuration: an administrator's choice.
    read_configuration: Mapped[bool] = mapped_column(Boolean, default=False)
    # Readings on a schedule (app.network_devices.unattended); None: never.
    read_every_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    next_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class NetworkDeviceIdentity(Base):
    """What a network device said it is, the last time it was read
    (app.network_devices.identity)."""

    __tablename__ = "network_device_identities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("network_devices.id", ondelete="CASCADE"), unique=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    # The operating system: app.network_devices.commands.Platform.
    platform: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(64))
    build: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # When it was read, not now.
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class NetworkDeviceVersion(Base):
    """A version a network device ran, from its first to its last reading:
    one row until the system, its version or the hardware changes."""

    __tablename__ = "network_device_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("network_devices.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    platform: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(64))
    build: Mapped[str | None] = mapped_column(String(64), nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class NetworkDeviceConfiguration(Base):
    """A configuration of a network device, its secrets masked by the probe,
    from its first to its last reading (app.network_devices.configurations)."""

    __tablename__ = "network_device_configurations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("network_devices.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    platform: Mapped[str] = mapped_column(String(32))
    content_enc: Mapped[str] = mapped_column(Text)  # compressed, then encrypted
    digest: Mapped[str] = mapped_column(String(64))  # of the masked text
    line_count: Mapped[int] = mapped_column(Integer)
    masked_count: Mapped[int] = mapped_column(Integer)
    version: Mapped[str] = mapped_column(String(64))  # of the system, when it was read
    # Set by the scan that follows the reading (app.network_devices.hardening).
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    gap_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DeviceCheck(Base):
    """A connection test of a network device, which also reads its version,
    run by the client's probe."""

    __tablename__ = "device_checks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("network_devices.id", ondelete="CASCADE"), index=True)
    # queued | running | done
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The key the device showed, approved or not.
    host_key_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    server_banner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Asked by a schedule or for several devices: nobody waits at the screen.
    unattended: Mapped[bool] = mapped_column(Boolean, default=False)
    # Why the configuration was asked for and not read.
    configuration_problem: Mapped[str | None] = mapped_column(Text, nullable=True)
    probe_id: Mapped[int | None] = mapped_column(ForeignKey("probes.id", ondelete="SET NULL"), nullable=True)
    # Who asked: the scan the reading leads to is theirs.
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DiscoveryJob(Base):
    """A host discovery of a private network, run by the client's probe: the
    API only creates it, and the page follows its progress and its hosts as
    the probe reports them."""

    __tablename__ = "discovery_jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    network_range: Mapped[str] = mapped_column(String(64))
    # queued | running | done | cancelled | failed
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    total: Mapped[int] = mapped_column(Integer, default=0)   # addresses to probe
    probed: Mapped[int] = mapped_column(Integer, default=0)  # addresses probed so far
    hosts_json: Mapped[str] = mapped_column(Text, default="[]")  # [{"ip", "hostname"}]
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The probe that took it (set when claimed).
    probe_id: Mapped[int | None] = mapped_column(ForeignKey("probes.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WorkspaceSetting(Base):
    __tablename__ = "workspace_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    key: Mapped[str] = mapped_column(String(100), index=True)
    value_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class PlatformSetting(Base):
    """A setting of the whole platform, shared by every client (app.core.platform_settings)."""

    __tablename__ = "platform_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(100), unique=True)
    value_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ReportTemplate(Base):
    __tablename__ = "report_templates"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    # Sections to include (JSON list of section ids)
    sections_json: Mapped[str] = mapped_column(Text, default='["summary","severity","findings","remediation"]')
    # Severity filter (JSON list, e.g. ["critical","high"])
    severities_json: Mapped[str] = mapped_column(Text, default='["critical","high","medium","low","info"]')
    # Branding & options
    options_json: Mapped[str] = mapped_column(Text, default='{}')
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    target: Mapped[str] = mapped_column(String(512))
    plugin_id: Mapped[str] = mapped_column(String(255), index=True)
    title: Mapped[str] = mapped_column(String(1024))
    severity: Mapped[str] = mapped_column(String(50), default="info")
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    references_json: Mapped[str] = mapped_column(Text, default="[]")
    evidence: Mapped[str] = mapped_column(Text, default="")
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)

    cvss_base: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)

    status: Mapped[str] = mapped_column(String(50), default="open")
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sla_days: Mapped[int | None] = mapped_column(Integer, nullable=True)

    compliance_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    # Business priority P1 (first) … P4, from the severity and the business
    # context of what the finding hits (app.business_context). None for
    # informational findings. The risk score stays technical.
    priority: Mapped[str | None] = mapped_column(String(2), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Set on inventory audit findings: the device page the alert links to.
    device_id: Mapped[int | None] = mapped_column(
        ForeignKey("inventory_devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Set on directory account audit findings: the account they are about.
    directory_account_id: Mapped[int | None] = mapped_column(
        ForeignKey("directory_accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )


class FindingCve(Base):
    """A CVE a finding names (app.cve.ids), so Threat Intel can tell which
    of its CVEs are on a client's fleet and where, without reading every
    finding's text."""

    __tablename__ = "finding_cves"
    __table_args__ = (
        UniqueConstraint("finding_id", "cve", name="uq_finding_cves_finding_cve"),
        Index("ix_finding_cves_workspace_cve", "workspace_id", "cve"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"))
    cve: Mapped[str] = mapped_column(String(32))


class SuppressedFinding(Base):
    __tablename__ = "suppressed_findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    target: Mapped[str] = mapped_column(String(512))
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"))
    scan_type: Mapped[str] = mapped_column(String(20), default="internal")
    # Schedule mode: "interval" (recurring) or "custom" (specific datetime)
    schedule_type: Mapped[str] = mapped_column(String(20), default="interval")
    interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    # For custom: specific datetime + optional repeat
    custom_datetime: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    repeat: Mapped[bool] = mapped_column(Boolean, default=True)  # False = run once then disable
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # None for the schedules made before this was kept, or by a deleted account.
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class AuditLog(Base):
    """The activity log (app.activity): one row per recorded request."""
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # The client the session had open; None for actions outside any client
    # (login, platform settings of a global admin without a client open).
    workspace_id: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    workspace_name: Mapped[str] = mapped_column(String(255), default="")  # as it was then
    user_id: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="")
    session_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)  # user_sessions.id
    event: Mapped[str] = mapped_column(String(64), index=True, default="")  # code of app.activity.catalog
    action: Mapped[str] = mapped_column(String(255))  # method and path
    outcome: Mapped[str] = mapped_column(String(10), default="")  # success | denied | failed
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # What it was done on: its type, its id and its name.
    resource_type: Mapped[str] = mapped_column(String(40), default="")
    resource_id: Mapped[str] = mapped_column(String(255), default="")
    resource: Mapped[str] = mapped_column(String(255), default="")
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    ip: Mapped[str] = mapped_column(String(64), default="")
    location: Mapped[str | None] = mapped_column(String(100), nullable=True)
    user_agent: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class Integration(Base):
    __tablename__ = "integrations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    provider: Mapped[str] = mapped_column(String(50))  # slack | email | webhook
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AiProviderConfig(Base):
    __tablename__ = "ai_provider_configs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    provider_type: Mapped[str] = mapped_column(String(50))       # openai | claude_api | gemini | mistral | azure_openai | openai_compat
    name: Mapped[str] = mapped_column(String(100))               # Display name
    model: Mapped[str] = mapped_column(String(100))              # Model ID
    api_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # Encrypted API key
    endpoint: Mapped[str | None] = mapped_column(String(500), nullable=True)  # Custom endpoint URL
    extra_json: Mapped[str] = mapped_column(Text, default="{}")  # Provider-specific config
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AiAnalysis(Base):
    __tablename__ = "ai_analyses"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    provider: Mapped[str] = mapped_column(String(50))          # azure_openai | claude_cli | gemini | mistral
    mode: Mapped[str] = mapped_column(String(50))              # validate | full | full_exploit
    status: Mapped[str] = mapped_column(String(50), default="queued")  # queued | running | done | failed
    progress_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    token_usage: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Set when a worker actually picks the analysis up. The stale-analysis
    # watchdog measures from here, not from created_at — otherwise an analysis
    # still waiting behind a busy queue gets failed before it ever runs.
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ── CVE catalog (global: the same NVD data serves every workspace) ──────────
# Imported page by page from the NVD API (app/cve/nvd_sync.py) and queried by
# product, so the whole history never has to be held in memory.

class CveEntry(Base):
    __tablename__ = "cve_catalog"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    references_json: Mapped[str] = mapped_column(Text, default="[]")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CveCpeMatch(Base):
    __tablename__ = "cve_cpe_matches"
    __table_args__ = (Index("ix_cve_cpe_matches_product", "vendor", "product"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("cve_catalog.cve_id", ondelete="CASCADE"), index=True)
    part: Mapped[str] = mapped_column(String(1))
    vendor: Mapped[str] = mapped_column(String(128))  # canonical vendor (aliases resolved)
    product: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(Text, default="*")
    start_including: Mapped[str | None] = mapped_column(Text, nullable=True)
    start_excluding: Mapped[str | None] = mapped_column(Text, nullable=True)
    end_including: Mapped[str | None] = mapped_column(Text, nullable=True)
    end_excluding: Mapped[str | None] = mapped_column(Text, nullable=True)


class CveSyncState(Base):
    """Progress of a catalog import, so an interrupted run resumes."""

    __tablename__ = "cve_sync_state"
    source: Mapped[str] = mapped_column(String(32), primary_key=True)  # "nvd"
    full_import_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    full_import_next_index: Mapped[int] = mapped_column(Integer, default=0)
    full_import_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    full_import_completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Changes up to this instant are in the catalog; the next incremental run starts here.
    synced_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LinuxAdvisoryFeed(Base):
    """The security advisories of one Linux release ("debian:bookworm"), shared
    by every client and refreshed by the audits (app.inventory.linux)."""

    __tablename__ = "linux_advisory_feeds"
    release: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    refreshed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    packages: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)  # why the last refresh failed


class LinuxAdvisoryPackage(Base):
    """The CVEs fixed in one package of a release: [[cve, fixed version, cvss,
    minor, module stream], …]."""

    __tablename__ = "linux_advisory_packages"
    __table_args__ = (UniqueConstraint("release", "package", name="uq_linux_advisory_package"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    release: Mapped[str] = mapped_column(String(64))
    package: Mapped[str] = mapped_column(String(255))
    fixes_json: Mapped[str] = mapped_column(Text, default="[]")


class ThreatIntelCve(Base):
    """One CVE of the Threat Intel page: NVD, CISA KEV, EPSS and vendor
    advisories fused by the datasets worker (app.threat_intel.aggregator),
    shared by every client. The API only queries it."""

    __tablename__ = "threat_intel_cves"
    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="", index=True)
    vendor: Mapped[str] = mapped_column(Text, default="")
    product: Mapped[str] = mapped_column(Text, default="")
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_due: Mapped[date | None] = mapped_column(Date, nullable=True)
    ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    # Threat score without its KEV recency bonus, which depends on the day
    # the page is read: the query adds it.
    base_score: Mapped[float] = mapped_column(Float, default=0.0)
    # Only shown on the detail of a CVE: matches, refs, vendor advisories, KEV notes.
    details_json: Mapped[str] = mapped_column(Text, default="{}")


# ── Device inventory (Intune, osquery) ──────────────────────────────────────

class InventoryConnection(Base):
    """Where devices are collected from: an Intune tenant, whose secret is
    stored encrypted (app.core.crypto) and never returned by the API, or the
    client's osquery agents (provider "osquery": created with the osquery
    settings, no tenant and no secret)."""

    __tablename__ = "inventory_connections"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    provider: Mapped[str] = mapped_column(String(32), default="intune")
    name: Mapped[str] = mapped_column(String(255))
    tenant_id: Mapped[str] = mapped_column(String(64))
    client_id: Mapped[str] = mapped_column(String(64))
    client_secret_enc: Mapped[str] = mapped_column(Text)
    sync_frequency: Mapped[str] = mapped_column(String(16), default="daily")  # manual | daily | weekly
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Set when a sync is queued, so the scheduler does not queue it twice.
    last_sync_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # queued | ok | error
    last_sync_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Directory accounts of the same Entra tenant (app.identity): opt-in, as
    # they are personal data and need more Graph permissions. Their outcome
    # is kept apart: a directory failure does not fail the device sync.
    collect_identities: Mapped[bool] = mapped_column(Boolean, default=False)
    identity_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    identity_sync_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok | partial | error
    identity_sync_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Data leak monitoring of the directory's mail domains (app.identity.leaks):
    # opt-in too, it sends the client's domains to the leak providers.
    check_leaks: Mapped[bool] = mapped_column(Boolean, default=False)
    leak_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    leak_check_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok | partial | error
    leak_check_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Leaked credentials detected by Microsoft Entra ID Protection
    # (app.identity.protection): read with the directory, when the tenant has
    # Entra ID P2 (entra_p2: NULL until known). Nothing leaves the tenant.
    entra_p2: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    protection_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    protection_check_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok | no_p2 | error
    protection_check_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class InventoryDevice(Base):
    __tablename__ = "inventory_devices"
    __table_args__ = (UniqueConstraint("connection_id", "external_id", name="uq_inventory_device_source_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    connection_id: Mapped[int] = mapped_column(ForeignKey("inventory_connections.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(255))
    platform: Mapped[str] = mapped_column(String(16), index=True)
    os_name: Mapped[str] = mapped_column(String(64), default="")
    os_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    manufacturer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(255), nullable=True)
    user_principal_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ownership: Mapped[str | None] = mapped_column(String(32), nullable=True)
    compliance_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_encrypted: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    security_patch_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kernel_version: Mapped[str | None] = mapped_column(String(128), nullable=True)  # Linux
    last_check_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Set when the device disappears from its source; history is kept.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The same machine as reported by another source, shown instead of this
    # row (app.inventory.merging).
    merged_into_id: Mapped[int | None] = mapped_column(
        ForeignKey("inventory_devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # What its findings are fingerprinted with, shared by the rows of one
    # machine; NULL: external_id.
    identity: Mapped[str | None] = mapped_column(String(128), nullable=True)

    @classmethod
    def listed(cls):
        """The condition for a device to count: present in its source, and not
        shown through another one."""
        return and_(cls.removed_at.is_(None), cls.merged_into_id.is_(None))


class InventoryDeviceApp(Base):
    __tablename__ = "inventory_device_apps"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("inventory_devices.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(512))
    version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    publisher: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source: Mapped[str | None] = mapped_column(String(512), nullable=True)  # Linux: source package


class InventoryDeviceChange(Base):
    """Journal of what changed on a device between two collections."""

    __tablename__ = "inventory_device_changes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("inventory_devices.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(512))
    before: Mapped[str | None] = mapped_column(String(255), nullable=True)
    after: Mapped[str | None] = mapped_column(String(255), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class InventoryAuditRun(Base):
    """One audit of a connection's inventory, run by an inventory job whose
    findings hold the issues. The device page shows the latest completed one;
    the alert policy compares two consecutive ones."""

    __tablename__ = "inventory_audit_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    connection_id: Mapped[int] = mapped_column(ForeignKey("inventory_connections.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    audited_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    devices: Mapped[int] = mapped_column(Integer, default=0)
    issues: Mapped[int] = mapped_column(Integer, default=0)
    # Lifecycle sources that could not be read, rule failures… empty when complete.
    warnings: Mapped[str] = mapped_column(Text, default="")


# ── Directory accounts (identity providers: Entra ID, later Google / AD) ─────

class DirectoryAccount(Base):
    """A user account of a client's directory. Lists (aliases, MFA methods,
    roles) are JSON; a NULL list means it could not be read, unlike []."""

    __tablename__ = "directory_accounts"
    __table_args__ = (UniqueConstraint("connection_id", "external_id", name="uq_directory_account_source_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    connection_id: Mapped[int] = mapped_column(ForeignKey("inventory_connections.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(128))
    user_principal_name: Mapped[str] = mapped_column(String(255), index=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mail: Mapped[str | None] = mapped_column(String(255), nullable=True)
    aliases_json: Mapped[str] = mapped_column(Text, default="[]")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    account_type: Mapped[str] = mapped_column(String(16), default="member")  # member | guest
    department: Mapped[str | None] = mapped_column(String(255), nullable=True)
    job_title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_in_directory_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sign_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_non_interactive_sign_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_successful_sign_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # False: the tenant did not give sign-ins (no licence), the dates are unknown.
    sign_ins_known: Mapped[bool] = mapped_column(Boolean, default=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_never_expires: Mapped[bool] = mapped_column(Boolean, default=False)
    synced_from_on_premises: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_methods_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_registered: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    roles_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Set when the account disappears from the directory; history is kept.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LeakExposure(Base):
    """An address of a client's mail domains found in leaked data by a leak
    provider. Never removed when a later check does not return it: leaks do
    not go away, and a provider failing silently must not "resolve" them.
    No password is ever stored, only whether one was exposed."""

    __tablename__ = "leak_exposures"
    __table_args__ = (UniqueConstraint("connection_id", "source", "leak", "email", name="uq_leak_exposure"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    connection_id: Mapped[int] = mapped_column(ForeignKey("inventory_connections.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(255), index=True)
    source: Mapped[str] = mapped_column(String(32))  # xposedornot, snusbase, dehashed…
    leak: Mapped[str] = mapped_column(String(255))  # the provider's id of the leak
    title: Mapped[str] = mapped_column(String(512))
    kind: Mapped[str] = mapped_column(String(16), default="breach")  # breach | stealer_log
    leaked_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    data_classes_json: Mapped[str] = mapped_column(Text, default="[]")
    password_exposed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)  # NULL: not said
    websites_json: Mapped[str] = mapped_column(Text, default="[]")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class CredentialRiskDetection(Base):
    """A leakedCredentials risk detection of Entra ID Protection: Microsoft
    found the account's valid password in a leak. Its state follows Entra's
    (at risk, remediated, dismissed…); kept when Entra stops returning it
    (detections are retained 90 days there)."""

    __tablename__ = "credential_risk_detections"
    __table_args__ = (UniqueConstraint("connection_id", "detection_id", name="uq_credential_risk_detection"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    connection_id: Mapped[int] = mapped_column(ForeignKey("inventory_connections.id", ondelete="CASCADE"), index=True)
    detection_id: Mapped[str] = mapped_column(String(128))
    user_external_id: Mapped[str] = mapped_column(String(128), index=True)
    user_principal_name: Mapped[str] = mapped_column(String(255))
    risk_state: Mapped[str] = mapped_column(String(32))
    risk_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    risk_detail: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    activity_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class DirectoryAccountChange(Base):
    """Journal of what changed on an account between two collections."""

    __tablename__ = "directory_account_changes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("directory_accounts.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(512))
    before: Mapped[str | None] = mapped_column(String(255), nullable=True)
    after: Mapped[str | None] = mapped_column(String(255), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Probe(Base):
    """A scan probe installed on a client's network. It connects out to the
    platform, claims the client's jobs routed to probes and reports back.

    Secrets are stored as SHA-256 digests: the enrollment token (one use,
    short-lived) and the secret the probe signs in with once enrolled."""

    __tablename__ = "probes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|active|revoked
    enrollment_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    enrollment_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Reported by the probe: the image it runs, and its appliance's version.
    image: Mapped[str | None] = mapped_column(String(512), nullable=True)
    appliance_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Set when the platform said the probe went offline; cleared when it is back.
    offline_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The commit the probe's code was built from (installs from the source).
    build: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Update asked from Root: requested -> running -> done | failed (app.probes.updates).
    update_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    update_target: Mapped[str | None] = mapped_column(String(64), nullable=True)
    update_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    update_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    update_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProbeEvent(Base):
    """What happened to a probe: enrollment, jobs claimed and reported,
    revocation, image changes, offline periods. Append-only."""

    __tablename__ = "probe_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    probe_id: Mapped[int] = mapped_column(ForeignKey("probes.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


# Exactly one subject column of business_contexts is set (also used by the
# startup migration that adds a subject kind).
ONE_SUBJECT_CHECK = " + ".join(
    f"CASE WHEN {column} IS NULL THEN 0 ELSE 1 END"
    for column in ("asset_id", "asset_target_id", "device_id", "directory_account_id", "network_zone_id")
).join(("(", ") = 1"))


class NetworkZone(Base):
    """A network range of a client (a DMZ, the production servers' VLAN…):
    its business context applies to the scan targets whose address is in it."""

    __tablename__ = "network_zones"
    __table_args__ = (UniqueConstraint("workspace_id", "cidr", name="uq_network_zone_workspace_cidr"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    cidr: Mapped[str] = mapped_column(String(64))  # normalised: 10.1.0.0/16
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class CmdbConnection(Base):
    """The client's CMDB tool v0cday reads its items from (GLPI), at most one
    per client. Tokens are stored encrypted (app.core.crypto) and never
    returned by the API. The columns are kept by their label in the tool."""

    __tablename__ = "cmdb_connections"
    __table_args__ = (UniqueConstraint("workspace_id", name="uq_cmdb_connection_workspace"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    provider: Mapped[str] = mapped_column(String(32), default="glpi")
    url: Mapped[str] = mapped_column(String(512))
    user_token_enc: Mapped[str] = mapped_column(Text)
    app_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    entity_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    itemtypes: Mapped[str] = mapped_column(String(255), default="Computer NetworkEquipment")  # space separated
    mapping_json: Mapped[str] = mapped_column(Text, default="{}")  # field -> column label
    scale: Mapped[str] = mapped_column(String(16), default="ascending")
    sync_frequency: Mapped[str] = mapped_column(String(16), default="daily")  # manual | daily | weekly
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_sync_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # queued | ok | error
    last_sync_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class CmdbItem(Base):
    """A configuration item of the client's last CMDB import: what it says
    and the row it came from. Its business context goes to the scan targets
    and devices it matches (app.business_context.cmdb_store)."""

    __tablename__ = "cmdb_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    row_number: Mapped[int] = mapped_column(Integer)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    addresses: Mapped[str] = mapped_column(Text, default="")  # space separated
    serial: Mapped[str | None] = mapped_column(String(255), nullable=True)
    criticality: Mapped[int | None] = mapped_column(Integer, nullable=True)
    environment: Mapped[str | None] = mapped_column(String(20), nullable=True)
    exposure: Mapped[str | None] = mapped_column(String(20), nullable=True)
    business_service: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    problems: Mapped[str] = mapped_column(Text, default="")  # one per line
    raw_json: Mapped[str] = mapped_column(Text, default="{}")  # the row as exported
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class BusinessContext(Base):
    """What one source (a person, the client's CMDB, an inference) says about
    the business context of one subject: an asset or folder, a scan target,
    an Intune device, a directory account or a network zone
    (app.business_context). Exactly one subject column is set."""

    __tablename__ = "business_contexts"
    __table_args__ = (
        UniqueConstraint("asset_id", "source", name="uq_business_context_asset_source"),
        UniqueConstraint("asset_target_id", "source", name="uq_business_context_target_source"),
        UniqueConstraint("device_id", "source", name="uq_business_context_device_source"),
        UniqueConstraint("directory_account_id", "source", name="uq_business_context_account_source"),
        UniqueConstraint("network_zone_id", "source", name="uq_business_context_zone_source"),
        CheckConstraint(ONE_SUBJECT_CHECK, name="ck_business_context_one_subject"),
        CheckConstraint("criticality IS NULL OR criticality BETWEEN 1 AND 5", name="ck_business_context_criticality"),
        CheckConstraint("source IN ('manual', 'cmdb', 'inferred')", name="ck_business_context_source"),
        CheckConstraint("status IN ('validated', 'suggested', 'rejected')", name="ck_business_context_status"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=True)
    asset_target_id: Mapped[int | None] = mapped_column(
        ForeignKey("asset_targets.id", ondelete="CASCADE"), nullable=True
    )
    device_id: Mapped[int | None] = mapped_column(
        ForeignKey("inventory_devices.id", ondelete="CASCADE"), nullable=True
    )
    directory_account_id: Mapped[int | None] = mapped_column(
        ForeignKey("directory_accounts.id", ondelete="CASCADE"), nullable=True
    )
    network_zone_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_zones.id", ondelete="CASCADE"), nullable=True
    )
    source: Mapped[str] = mapped_column(String(16))      # manual | cmdb | inferred
    status: Mapped[str] = mapped_column(String(16), default="validated")  # validated | suggested
    criticality: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 1 … 5
    exposure: Mapped[str | None] = mapped_column(String(16), nullable=True)  # internet | internal | isolated
    environment: Mapped[str | None] = mapped_column(String(16), nullable=True)  # production | staging | test
    business_service: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Why an inference or a CMDB says so (shown next to a suggestion).
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


# ── osquery agents on the clients' devices (app.osquery) ─────────────────────

class OsquerySettings(Base):
    """A client's osquery set-up: the address its devices enroll at and the
    secret they enroll with. At most one per client.

    ``public_id`` names the client in the agents' URL (/agent/<public_id>/…)
    without giving away its id. The enrollment secret is kept twice: as a
    SHA-256 digest, the only form the agent gateway may read, and encrypted
    (app.core.crypto), for the installers the platform builds. After a
    rotation the previous secret is still accepted until
    ``previous_secret_expires_at``."""

    __tablename__ = "osquery_settings"
    __table_args__ = (UniqueConstraint("workspace_id", name="uq_osquery_settings_workspace"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    public_id: Mapped[str] = mapped_column(String(64), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    enroll_secret_hash: Mapped[str] = mapped_column(String(64))
    enroll_secret_enc: Mapped[str] = mapped_column(Text)
    previous_secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    previous_secret_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    secret_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # New devices wait for an administrator before their data is collected.
    require_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    # Devices pending or active at most; None: OSQUERY_MAX_DEVICES_PER_CLIENT.
    max_devices: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The osquery version of the client's installers; None: the newest
    # (app.osquery.packages.DEFAULT_VERSION).
    osquery_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # A device not heard from for this long leaves the inventory (app.inventory.osquery).
    inventory_silent_days: Mapped[int] = mapped_column(Integer, default=30)
    # Devices behind osquery_version update themselves (app.osquery.updater).
    auto_update: Mapped[bool] = mapped_column(Boolean, default=False)
    # Where that update stands (app.osquery.rollout): the version it is about,
    # open to every device or to the pilots only, since when failures count.
    rollout_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    rollout_open: Mapped[bool] = mapped_column(Boolean, default=False)
    rollout_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rollout_stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The newest osquery version its integrations were told about (app.osquery.announcements):
    # one it can choose, and one osquery released that the platform does not offer yet.
    announced_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    announced_release: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class OsqueryDownloadLink(Base):
    """A temporary link to a client's osquery installers, for the person who
    deploys them (the client's IT provider), who has no account. The token
    is shown once and stored as a SHA-256 digest; the link lasts a week at
    most and can be revoked. The installers it gives hold the enrollment
    secret current at the time of each download."""

    __tablename__ = "osquery_download_links"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str] = mapped_column(String(120), default="")
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    download_count: Mapped[int] = mapped_column(Integer, default=0)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OsqueryNode(Base):
    """A device running osquery, enrolled by one client. Its node key (the
    secret it signs every request with) is stored as a SHA-256 digest.

    Rows are only ever reached through their client: the agent gateway
    resolves the client from the URL first, and PostgreSQL row-level
    security keeps its database role inside that client."""

    __tablename__ = "osquery_nodes"
    __table_args__ = (UniqueConstraint("settings_id", "host_identifier", name="uq_osquery_node_host"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    settings_id: Mapped[int] = mapped_column(ForeignKey("osquery_settings.id", ondelete="CASCADE"), index=True)
    host_identifier: Mapped[str] = mapped_column(String(255))
    node_key_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | active | blocked | uninstalled | trashed
    # When its own programs told that osquery was removed from it.
    uninstalled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # In the trash (app.osquery.trash) since then; the status it had before.
    trashed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    trashed_from: Mapped[str | None] = mapped_column(String(16), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    hardware_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hardware_serial: Mapped[str | None] = mapped_column(String(255), nullable=True)
    platform: Mapped[str | None] = mapped_column(String(32), nullable=True)
    os_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    osquery_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    first_enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    enroll_count: Mapped[int] = mapped_column(Integer, default=1)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Kept up to date from the device's system snapshots (app.osquery.collection).
    hardware_model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_build: Mapped[str | None] = mapped_column(String(64), nullable=True)
    os_release: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kernel_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    arch: Mapped[str | None] = mapped_column(String(32), nullable=True)
    disk_encryption: Mapped[str | None] = mapped_column(String(16), nullable=True)  # encrypted | not_encrypted | unknown
    last_result_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The last error osquery reported (a query that failed on this device).
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # When it first came for live queries; None: installed before they existed.
    live_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Its update program, as osquery reports it (app.osquery.updater): the
    # SHA-256 of its key, its last visit and its last attempt. None: not installed.
    updater_key_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updater_platform: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updater_check: Mapped[str | None] = mapped_column(String(16), nullable=True)
    updater_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    update_result: Mapped[str | None] = mapped_column(String(16), nullable=True)
    update_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    update_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # That attempt by the platform's clock, the program's last call to the
    # gateway, and the version it was given (until it says how it went).
    update_reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updater_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Its visits in a row without osquery calling in between (app.osquery.rollout).
    updater_visits_alone: Mapped[int | None] = mapped_column(Integer, nullable=True)
    update_sent_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    update_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Updates before the others; asked by an administrator to update now, to this version.
    update_pilot: Mapped[bool] = mapped_column(Boolean, default=False)
    update_requested_version: Mapped[str | None] = mapped_column(String(16), nullable=True)


class OsqueryResult(Base):
    """The latest snapshot of one query on one device: the rows osquery
    sent, as JSON, cut to size (app.osquery.collection). Replaced by the
    next snapshot; gone with the device."""

    __tablename__ = "osquery_results"
    __table_args__ = (UniqueConstraint("node_id", "query_name", name="uq_osquery_result_query"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("osquery_nodes.id", ondelete="CASCADE"), index=True)
    query_name: Mapped[str] = mapped_column(String(64))
    rows_json: Mapped[str] = mapped_column(Text, default="[]")
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class OsqueryLiveQuery(Base):
    """A question asked to some of a client's devices (app.osquery.live). Its
    SQL, one statement per system, is written once and never changed. Deleted
    with its answers after OSQUERY_LIVE_RETENTION_DAYS; the activity log
    still tells who asked what."""

    __tablename__ = "osquery_live_queries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    # The validated query it is (app.osquery.live.catalog); None: an administrator's own SQL.
    catalog_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    value: Mapped[str | None] = mapped_column(String(400), nullable=True)
    statements_json: Mapped[str] = mapped_column(Text)  # {"windows" | "macos" | "linux": SQL}
    target: Mapped[str] = mapped_column(String(16))  # all | windows | macos | linux | devices
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OsqueryLiveAnswer(Base):
    """What one device answers to a live query. Created when the question is
    asked: the device is handed the question because this row exists."""

    __tablename__ = "osquery_live_answers"
    __table_args__ = (UniqueConstraint("query_id", "node_id", name="uq_osquery_live_answer"),
                      Index("ix_osquery_live_answers_node_status", "node_id", "status"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    query_id: Mapped[int] = mapped_column(ForeignKey("osquery_live_queries.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("osquery_nodes.id", ondelete="CASCADE"))
    system: Mapped[str] = mapped_column(String(16))  # windows | macos | linux
    status: Mapped[str] = mapped_column(String(16), default="waiting")  # waiting | sent | answered | failed | unsupported
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    answered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rows_json: Mapped[str] = mapped_column(Text, default="[]")
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class OsqueryNodeEvent(Base):
    """What happened to a client's osquery devices: enrollments, refusals,
    approvals, blocks. Append-only."""

    __tablename__ = "osquery_node_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), index=True)
    node_id: Mapped[int | None] = mapped_column(ForeignKey("osquery_nodes.id", ondelete="SET NULL"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32))
    host_identifier: Mapped[str] = mapped_column(String(255), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
