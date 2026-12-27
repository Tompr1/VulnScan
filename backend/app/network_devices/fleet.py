"""
Every network device of a client at a glance: what it runs, its known
vulnerabilities, its configuration score, whether it is still read. In a
fixed number of queries, however many devices.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import models
from app.network_devices import checks
from app.network_devices.commands import Platform
from app.network_devices.domain import DeviceKind, Vendor
from app.scanner.target import ScanType

SEVERITIES = ("critical", "high", "medium", "low")
_PREFIX = "network_device."
# What the scan says when the CVEs of a version could not be looked up.
_CVES_UNCHECKED = re.compile(r"\b(?:CVEs?|NVD|KEV)\b")


@dataclass(frozen=True)
class DeviceFinding:
    """To fix: informational ones are left out."""

    rule: str
    title: str
    severity: str
    remediation: str
    is_kev: bool


@dataclass(frozen=True)
class FleetDevice:
    device: models.NetworkDevice
    target: models.AssetTarget
    folder: str
    identity: models.NetworkDeviceIdentity | None
    check: models.DeviceCheck | None
    score: dict[str, Any] | None
    # Of the last scan of the version read; None before the first one.
    findings: Sequence[DeviceFinding] | None = None
    cve_count: int | None = None  # None: not checked
    scan_id: int | None = None

    @property
    def name(self) -> str:
        return self.target.name or (self.identity.hostname if self.identity else None) or self.target.target

    def counts(self) -> dict[str, int]:
        return {s: sum(f.severity == s for f in self.findings or ()) for s in SEVERITIES}

    @property
    def exploited(self) -> bool:
        return any(f.is_kev for f in self.findings or ())

    @property
    def support(self) -> str | None:
        rules = {f.rule for f in self.findings or ()}
        return "ended" if "os_unsupported" in rules else "ending" if "os_support_ending" in rules else None

    def to_dict(self) -> dict[str, Any]:
        d, i, c = self.device, self.identity, self.check
        return {
            "id": d.id, "asset_id": self.target.asset_id, "folder": self.folder, "target": self.target.target,
            "name": self.name, "vendor_label": Vendor(d.vendor).label, "kind_label": DeviceKind(d.kind).label,
            "has_credential": self.target.credential_id is not None,
            "api": checks.over_api(d),
            "key_approved": checks.approved_key(d) is not None,
            "read_every_days": d.read_every_days,
            "next_read_at": checks.iso(d.next_read_at) if d.read_every_days else None,
            "read_configuration": d.read_configuration, "configuration_score": self.score,
            "identity": {
                "platform_label": Platform(i.platform).label, "version": i.version, "build": i.build, "model": i.model,
                "serial_number": i.serial_number, "read_at": checks.iso(i.read_at),
            } if i else None,
            "check": {
                "status": c.status, "outcome": c.outcome, "detail": c.detail, "unattended": c.unattended,
                "configuration_problem": c.configuration_problem, "finished_at": checks.iso(c.finished_at),
            } if c else None,
            "scan_id": self.scan_id,
            "findings": self.counts() if self.findings is not None else None,
            "cves": self.cve_count, "exploited": self.exploited, "support": self.support,
        }


@dataclass
class _Scan:
    id: int
    findings: list[DeviceFinding] = field(default_factory=list)
    vulnerable: int | None = None  # the finding that names the CVEs
    unchecked: bool = False


def devices_of(db: Session, workspace_id: int, now: datetime) -> list[FleetDevice]:
    rows = (
        db.query(models.NetworkDevice, models.AssetTarget, models.Asset.name)
        .join(models.AssetTarget, models.AssetTarget.id == models.NetworkDevice.target_id)
        .join(models.Asset, models.Asset.id == models.AssetTarget.asset_id)
        .filter(models.NetworkDevice.workspace_id == workspace_id).all()
    )
    if not rows:
        return []
    identities = {i.device_id: i for i in db.query(models.NetworkDeviceIdentity).filter(
        models.NetworkDeviceIdentity.workspace_id == workspace_id)}
    last_checks = {c.device_id: c for c in db.query(models.DeviceCheck).filter(
        models.DeviceCheck.workspace_id == workspace_id).order_by(models.DeviceCheck.id)}
    for device, _, _ in rows:
        check = last_checks.get(device.id)
        if check is not None and check.status in checks.ACTIVE:
            last_checks[device.id] = checks.latest_check(db, device, now)  # may be overdue
    scores = checks.scores(db, workspace_id)
    scans = _last_scans(db, workspace_id)
    cves = _cve_counts(db, [s.vulnerable for s in scans.values() if s.vulnerable is not None])

    fleet = []
    for device, target, folder in rows:
        identity = identities.get(device.id)
        # Without an identity, the last scan was maybe of another machine.
        scan = scans.get((target.asset_id, target.target)) if identity else None
        found = {} if scan is None else {
            "findings": tuple(scan.findings), "scan_id": scan.id,
            "cve_count": cves.get(scan.vulnerable, 0) if scan.vulnerable is not None else None if scan.unchecked else 0,
        }
        fleet.append(FleetDevice(device, target, folder, identity, last_checks.get(device.id),
                                 scores.get(device.id) if device.read_configuration else None, **found))
    return sorted(fleet, key=lambda f: (f.folder.lower(), f.name.lower(), f.device.id))


def _last_scans(db: Session, workspace_id: int) -> dict[tuple[int | None, str], _Scan]:
    """The last completed scan of each device, by folder and address."""
    jobs = (
        db.query(models.ScanJob.asset_id, models.ScanJob.target, func.max(models.ScanJob.id))
        .filter(models.ScanJob.workspace_id == workspace_id, models.ScanJob.status == "done",
                models.ScanJob.scan_type == ScanType.NETWORK_DEVICE.value)
        .group_by(models.ScanJob.asset_id, models.ScanJob.target)
    )
    scans = {(asset_id, target): _Scan(job_id) for asset_id, target, job_id in jobs}
    by_id = {scan.id: scan for scan in scans.values()}
    findings = db.query(
        models.Finding.id, models.Finding.job_id, models.Finding.plugin_id, models.Finding.title, models.Finding.severity,
        models.Finding.description, models.Finding.remediation, models.Finding.is_kev,
    ).filter(models.Finding.workspace_id == workspace_id, models.Finding.job_id.in_(by_id)).order_by(models.Finding.id)
    for f in findings:
        scan, rule = by_id[f.job_id], (f.plugin_id or "").removeprefix(_PREFIX)
        if rule == "os_vulnerable":
            scan.vulnerable = f.id
        elif rule == "os_to_confirm":
            scan.unchecked = True
        elif rule == "audit_incomplete":
            scan.unchecked |= bool(_CVES_UNCHECKED.search(f.description or ""))
        if f.severity in SEVERITIES:
            scan.findings.append(DeviceFinding(rule, f.title or "", f.severity, f.remediation or "", bool(f.is_kev)))
    return scans


def _cve_counts(db: Session, finding_ids: Sequence[int]) -> dict[int, int]:
    named: dict[int, int] = defaultdict(int)
    named.update(
        db.query(models.FindingCve.finding_id, func.count()).filter(models.FindingCve.finding_id.in_(finding_ids))
        .group_by(models.FindingCve.finding_id).all()
    )
    return named
