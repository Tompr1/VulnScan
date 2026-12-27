"""What one target (a machine) went through across its scans.

Each scan job stores its own findings, all on the job's target
(repository._finding_row). Following one target over time therefore means
comparing its jobs: the fingerprints a completed scan reports that the
previous completed scan did not (new), those it no longer reports (fixed),
and since when each finding of the last scan has been seen.

The scans of the machine from the network and those of the version it said it
runs (network devices) look at different things: each is compared with the
previous one of its own series, and the current state is the last of both.

Pure functions over plain rows: the API (routes_assets.target_overview) reads
the database and serializes.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from datetime import datetime

from app.scanner.target import ScanType

SEVERITIES = ("critical", "high", "medium", "low", "info")
NETWORK_DEVICE = ScanType.NETWORK_DEVICE.value


@dataclass(frozen=True)
class ScanFinding:
    fingerprint: str
    severity: str
    risk_score: float | None = None
    is_kev: bool = False
    priority: str | None = None


@dataclass(frozen=True)
class TargetScan:
    job_id: int
    status: str
    created_at: datetime | None
    findings: tuple[ScanFinding, ...] = ()
    series: str = "scan"


@dataclass(frozen=True)
class ScanSummary:
    """One scan of the target: its findings counted, and what changed since
    the previous completed scan. `new`/`fixed` are None for a scan that did
    not complete, and for the first completed one (`baseline`)."""

    job_id: int
    counts: dict[str, int]
    total: int
    kev: int
    max_risk: float | None
    priorities: dict[str, int]
    new: int | None = None
    fixed: int | None = None
    baseline: bool = False
    new_fingerprints: frozenset[str] = field(default_factory=frozenset)
    fixed_fingerprints: frozenset[str] = field(default_factory=frozenset)


def series_of(scan_type: str | None) -> str:
    return NETWORK_DEVICE if scan_type == NETWORK_DEVICE else "scan"


def summarize(scans: list[TargetScan]) -> dict[int, ScanSummary]:
    """A summary per job id. Scans are compared in creation order (ties by
    job id); only completed scans ("done") take part in the comparison: a
    failed or cancelled scan says nothing about what was fixed."""
    out: dict[int, ScanSummary] = {}
    last: dict[str, set[str]] = {}  # by series
    for scan in _chronological(scans):
        counts = {severity: 0 for severity in SEVERITIES}
        priorities: dict[str, int] = {}
        for f in scan.findings:
            if f.severity in counts:
                counts[f.severity] += 1
            if f.priority:
                priorities[f.priority] = priorities.get(f.priority, 0) + 1
        risks = [f.risk_score for f in scan.findings if f.risk_score is not None]
        base = dict(
            job_id=scan.job_id,
            counts=counts,
            total=len(scan.findings),
            kev=sum(1 for f in scan.findings if f.is_kev),
            max_risk=max(risks) if risks else None,
            priorities=priorities,
        )
        if scan.status != "done":
            out[scan.job_id] = ScanSummary(**base)
            continue
        current = {f.fingerprint for f in scan.findings}
        previous = last.get(scan.series)
        if previous is None:
            out[scan.job_id] = ScanSummary(**base, baseline=True)
        else:
            new, fixed = frozenset(current - previous), frozenset(previous - current)
            out[scan.job_id] = ScanSummary(**base, new=len(new), fixed=len(fixed),
                                           new_fingerprints=new, fixed_fingerprints=fixed)
        last[scan.series] = current
    return out


def last_completed(scans: list[TargetScan]) -> list[TargetScan]:
    """The target's current state: the last completed scan of each series,
    the most recent first."""
    latest = {s.series: s for s in _chronological(scans) if s.status == "done"}
    return _chronological(list(latest.values()))[::-1]


def combined(summaries: list[ScanSummary]) -> ScanSummary:
    """The current state as one summary, named after its most recent scan.
    Raises ValueError without any."""
    if not summaries:
        raise ValueError("nothing to combine")
    compared = [s for s in summaries if not s.baseline]
    risks = [s.max_risk for s in summaries if s.max_risk is not None]
    return ScanSummary(
        job_id=summaries[0].job_id,
        counts={severity: sum(s.counts[severity] for s in summaries) for severity in SEVERITIES},
        total=sum(s.total for s in summaries),
        kev=sum(s.kev for s in summaries),
        max_risk=max(risks) if risks else None,
        priorities={p: sum(s.priorities.get(p, 0) for s in summaries) for p in {p for s in summaries for p in s.priorities}},
        new=sum(s.new or 0 for s in compared) if compared else None,
        fixed=sum(s.fixed or 0 for s in compared) if compared else None,
        baseline=not compared,
        new_fingerprints=frozenset().union(*(s.new_fingerprints for s in compared)),
        fixed_fingerprints=frozenset().union(*(s.fixed_fingerprints for s in compared)),
    )


def previous_completed(scans: list[TargetScan], job_id: int) -> TargetScan | None:
    """The completed scan of the same series just before `job_id`."""
    series = next((s.series for s in scans if s.job_id == job_id), None)
    done = [s for s in _chronological(scans) if s.status == "done" and s.series == series]
    for i, scan in enumerate(done):
        if scan.job_id == job_id:
            return done[i - 1] if i > 0 else None
    return None


def first_seen(scans: list[TargetScan]) -> dict[str, tuple[datetime | None, int]]:
    """For each fingerprint: when a completed scan first reported it, and in
    how many completed scans it was reported."""
    seen: dict[str, tuple[datetime | None, int]] = {}
    for scan in _chronological(scans):
        if scan.status != "done":
            continue
        for fingerprint in {f.fingerprint for f in scan.findings}:
            first, count = seen.get(fingerprint, (scan.created_at, 0))
            seen[fingerprint] = (first, count + 1)
    return seen


def _chronological(scans: list[TargetScan]) -> list[TargetScan]:
    return sorted(scans, key=lambda s: (s.created_at is None, s.created_at or datetime.min, s.job_id))


# ── Open services ──────────────────────────────────────────────────────────

# nmap_portscan: "  22/tcp  open  ssh                   SSH-2.0-OpenSSH_9.6"
_NMAP_LINE = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*\S))?\s*$")
# port_scan: "open_ports=[22, 80, 443]"
_PORT_LIST = re.compile(r"open_ports=(\[[\d,\s]*\])")
# nmap_portscan risky service: "port=3389 service=RDP banner=…"
_RISKY = re.compile(r"port=(\d{1,5}) service=(\S+)")


@dataclass(frozen=True)
class OpenService:
    port: int
    protocol: str = "tcp"
    service: str | None = None
    banner: str | None = None


def open_services(evidences: list[str]) -> list[OpenService]:
    """The open ports the port scans of one scan report, by port. A port
    named by several plugins keeps the richest description."""
    by_port: dict[tuple[int, str], OpenService] = {}

    def add(found: OpenService) -> None:
        if not 0 < found.port < 65536:
            return
        key = (found.port, found.protocol)
        known = by_port.get(key)
        if known is None:
            by_port[key] = found
            return
        by_port[key] = OpenService(
            port=found.port, protocol=found.protocol,
            service=known.service if known.service and known.service != "unknown" else found.service,
            banner=known.banner or found.banner,
        )

    for evidence in evidences:
        for line in (evidence or "").splitlines():
            m = _NMAP_LINE.match(line)
            if m:
                add(OpenService(int(m[1]), m[2], m[3], m[4] or None))
        for m in _PORT_LIST.finditer(evidence or ""):
            try:
                ports = ast.literal_eval(m[1])
            except (ValueError, SyntaxError):
                continue
            for port in ports:
                add(OpenService(int(port)))
        for m in _RISKY.finditer(evidence or ""):
            add(OpenService(int(m[1]), "tcp", m[2]))
    return sorted(by_port.values(), key=lambda s: (s.port, s.protocol))
