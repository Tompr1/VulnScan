"""Historique d'une cible : ses scans comparés un à un, et ses ports ouverts."""
from datetime import datetime, timedelta, timezone

from app.scan_jobs.target_history import (
    OpenService, ScanFinding, TargetScan, combined, first_seen, last_completed, open_services, previous_completed, summarize,
)

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def f(fp, severity="high", risk=None, kev=False, priority=None):
    return ScanFinding(fp, severity, risk, kev, priority)


def scan(job_id, day, status="done", *findings):
    return TargetScan(job_id, status, T0 + timedelta(days=day), tuple(findings))


def test_each_completed_scan_is_compared_with_the_previous_completed_one():
    scans = [
        scan(3, 2, "done", f("b"), f("c")),
        scan(1, 0, "done", f("a"), f("b")),
        scan(2, 1, "failed", f("x")),
    ]

    s = summarize(scans)

    assert s[1].baseline and s[1].new is None and s[1].fixed is None
    assert s[2].new is None and s[2].fixed is None, "un scan échoué ne dit rien de ce qui est corrigé"
    assert (s[3].new, s[3].fixed) == (1, 1)
    assert s[3].fixed_fingerprints == {"a"}


def test_a_scan_counts_its_findings_by_severity_kev_risk_and_priority():
    s = summarize([scan(1, 0, "done",
                        f("a", "critical", 9.8, kev=True, priority="P1"),
                        f("b", "high", 7.5, priority="P2"),
                        f("c", "info"))])[1]

    assert s.counts == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 1}
    assert (s.total, s.kev, s.max_risk) == (3, 1, 9.8)
    assert s.priorities == {"P1": 1, "P2": 1}


def test_the_current_state_is_the_last_completed_scan():
    scans = [scan(1, 0, "done", f("a")), scan(2, 1, "done", f("b")), scan(3, 2, "running")]

    assert [s.job_id for s in last_completed(scans)] == [2]
    assert previous_completed(scans, 2).job_id == 1
    assert previous_completed(scans, 1) is None
    assert last_completed([scan(4, 0, "failed")]) == []


def test_reading_a_device_does_not_mark_the_network_findings_as_fixed():
    def read(job_id, day, *findings):
        return TargetScan(job_id, "done", T0 + timedelta(days=day), findings, "network_device")

    scans = [scan(1, 0, "done", f("a")), scan(2, 1, "done", f("a"), f("b", "critical", 9.0, kev=True, priority="P1")),
             read(3, 2, f("v1", "high", 7.0, priority="P1")), read(4, 3, f("v2", "low", 2.0))]
    s = summarize(scans)

    assert [c.job_id for c in last_completed(scans)] == [4, 2]
    assert s[3].baseline and (s[4].new, s[4].fixed) == (1, 1)
    assert previous_completed(scans, 4).job_id == 3 and previous_completed(scans, 3) is None

    both = combined([s[4], s[2]])
    assert (both.job_id, both.total, both.kev, both.max_risk, both.priorities) == (4, 3, 1, 9.0, {"P1": 1})
    assert (both.new_fingerprints, both.fixed_fingerprints) == ({"v2", "b"}, {"v1"})

    # Première lecture d'un équipement déjà scanné : rien n'est « nouveau ».
    first = combined([s[3], s[2]])
    assert (first.new, first.fixed, first.baseline) == (1, 0, False) and "v1" not in first.new_fingerprints
    assert combined([s[1], s[3]]).baseline and combined([s[1], s[3]]).new is None


def test_a_finding_is_dated_from_the_first_completed_scan_that_reported_it():
    scans = [scan(1, 0, "done", f("a")), scan(2, 1, "failed", f("b")), scan(3, 2, "done", f("a"), f("b"))]

    seen = first_seen(scans)

    assert seen["a"] == (T0, 2)
    assert seen["b"] == (T0 + timedelta(days=2), 1)


def test_open_services_come_from_the_port_scans_evidence():
    nmap = (
        "PORT SCAN RESULTS (2 open / 100 scanned)\n"
        "Mode: fast | Target: 10.0.0.5\n"
        "  22/tcp  open  ssh                   SSH-2.0-OpenSSH_9.6\n"
        "  3389/tcp  open  unknown"
    )

    services = open_services([nmap, "open_ports=[80, 22]", "port=3389 service=RDP banner=x"])

    assert services == [
        OpenService(22, "tcp", "ssh", "SSH-2.0-OpenSSH_9.6"),
        OpenService(80, "tcp", None, None),
        OpenService(3389, "tcp", "RDP", None),
    ]


def test_unreadable_port_evidence_is_ignored():
    assert open_services(["open_ports=[1, 2", "nothing here", "", None]) == []
