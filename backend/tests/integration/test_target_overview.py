"""Page d'une machine : tous ses scans avec leurs findings, son état actuel,
ce qui a changé depuis le scan précédent et ses services exposés."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_assets
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.db import models

pytestmark = pytest.mark.integration

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
IP = "10.0.0.5"


def job(id, day, status="done", target=IP, ws=1, asset_id=60, minutes=5):
    start = T0 + timedelta(days=day)
    return models.ScanJob(id=id, workspace_id=ws, target=target, status=status, profile_id=5 if ws == 1 else 6,
                          asset_id=asset_id, created_at=start, started_at=start,
                          finished_at=start + timedelta(minutes=minutes) if status == "done" else None)


def finding(id, job_id, fp, severity="high", risk=7.0, ws=1, target=IP, **extra):
    return models.Finding(id=id, workspace_id=ws, job_id=job_id, target=target, plugin_id=extra.pop("plugin_id", "p"),
                          title=f"Finding {fp}", severity=severity, fingerprint=fp, risk_score=risk, **extra)


@pytest.fixture
def base(db, workspace):
    db.add_all([
        models.Asset(id=60, workspace_id=1, name="Serveurs"),
        models.Asset(id=61, workspace_id=1, name="DMZ"),
        models.Asset(id=70, workspace_id=2, name="Autre client"),
        models.AssetTarget(id=80, workspace_id=1, asset_id=60, target=IP, name="ERP"),
    ])
    db.add_all([
        job(1, 0), job(2, 1, "failed"), job(3, 2, asset_id=61), job(4, 3, "running"),
        job(5, 0, target="10.0.0.6"),
        job(9, 0, ws=2, asset_id=70),
    ])
    db.add_all([
        finding(10, 1, "a", "critical", 9.8, is_kev=True, priority="P1"),
        finding(11, 1, "b", "medium", 5.0),
        finding(12, 2, "x"),
        finding(13, 3, "b", "medium", 5.0, priority="P3"),
        finding(14, 3, "c", "high", 7.5, priority="P2"),
        finding(15, 3, "ports", "info", None, plugin_id="net.port.discovery.v2", evidence="open_ports=[22, 443]"),
        finding(16, 5, "other-host"),
        finding(19, 9, "other-client"),
    ])
    db.commit()


@pytest.fixture
def client(session_factory, base, session_de):
    claims = session_de(1, "viewer")
    app = FastAPI()
    install_validation_error_handler(app)
    app.include_router(routes_assets.router)

    def test_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: claims})
    return TestClient(app, raise_server_exceptions=False)


def overview(client, **params):
    r = client.get("/assets/targets/overview", params={"target": IP, **params})
    assert r.status_code == 200, r.text
    return r.json()


def test_every_scan_of_the_machine_with_its_findings_newest_first(client):
    o = overview(client, asset_id=60)

    assert [j["id"] for j in o["jobs"]] == [4, 3, 2, 1], "les scans de la machine, quel que soit leur dossier"
    by_id = {j["id"]: j for j in o["jobs"]}
    assert by_id[1]["total"] == 2 and by_id[1]["findings"]["critical"] == 1 and by_id[1]["kev"] == 1
    assert by_id[1]["baseline"] and by_id[1]["duration_s"] == 300
    assert by_id[2]["total"] == 1 and by_id[2]["new"] is None
    assert (by_id[3]["new"], by_id[3]["fixed"]) == (2, 1)
    assert by_id[3]["asset_name"] == "DMZ" and by_id[3]["profile_name"] == "Default"
    assert o["summary"] == {"scans": 4, "done": 2, "failed": 1, "active": 1,
                            "first_scan_at": o["summary"]["first_scan_at"], "last_scan_at": o["summary"]["last_scan_at"]}


def test_the_current_state_is_the_last_completed_scan(client):
    o = overview(client, asset_id=60)

    cur = o["current"]
    assert cur["job_id"] == 3
    assert cur["total"] == 3 and cur["findings"]["high"] == 1 and cur["kev"] == 0
    assert cur["priorities"] == {"P2": 1, "P3": 1}
    assert [f["fingerprint"] for f in o["findings"]] == ["c", "b", "ports"], "par risque décroissant"
    b = next(f for f in o["findings"] if f["fingerprint"] == "b")
    assert b["seen_in"] == 2 and b["first_seen_at"].startswith("2026-12-01")
    assert [f["fingerprint"] for f in o["fixed_findings"]] == ["a"]
    assert o["services"] == [{"port": 22, "protocol": "tcp", "service": None, "banner": None},
                             {"port": 443, "protocol": "tcp", "service": None, "banner": None}]


def test_a_network_device_adds_its_version_checks_to_its_scans(client, db):
    lecture = job(6, 4)
    lecture.scan_type, lecture.profile_id = "network_device", None
    db.add_all([lecture, finding(30, 6, "fortios", "critical", 9.9, plugin_id="network_device.os_vulnerable")])
    db.commit()

    o = overview(client, asset_id=60)

    assert (o["current"]["job_id"], o["current"]["job_ids"], o["current"]["total"]) == (6, [6, 3], 4)
    assert (o["current"]["new"], o["current"]["fixed"], o["current"]["baseline"]) == (2, 1, False)
    assert [(f["fingerprint"], f["is_new"]) for f in o["findings"]] == [
        ("fortios", False), ("c", True), ("b", False), ("ports", True)]
    assert [f["fingerprint"] for f in o["fixed_findings"]] == ["a"], "les constats réseau ne sont pas « corrigés »"
    assert [s["port"] for s in o["services"]] == [22, 443]


@pytest.mark.parametrize("status", ["queued", "running", "processing", "analyzing"])
def test_a_scan_whose_results_are_being_saved_is_still_followed(client, db, status):
    db.add(job(21, 5, status, target="10.0.0.9"))
    db.commit()

    assert client.get("/assets/targets/overview", params={"target": "10.0.0.9"}).json()["summary"]["active"] == 1


def test_the_machine_keeps_its_alias_folders_and_context(client):
    o = overview(client, asset_id=60)

    assert (o["name"], o["target_id"]) == ("ERP", 80)
    assert o["folders"] == [{"id": 61, "name": "DMZ", "registered": False},
                            {"id": 60, "name": "Serveurs", "registered": True}]
    assert set(o["context"]) == {"criticality", "criticality_known", "exposure", "environment"}


def test_an_unknown_machine_is_not_found(client):
    assert client.get("/assets/targets/overview", params={"target": "10.9.9.9"}).status_code == 404
    assert client.get("/assets/targets/overview", params={"target": " "}).status_code == 400


def test_a_machine_whose_only_scan_failed_has_no_current_state(client, db):
    db.add(job(20, 5, "failed", target="10.0.0.8"))
    db.commit()

    o = client.get("/assets/targets/overview", params={"target": "10.0.0.8"}).json()

    assert o["current"] is None and o["findings"] == [] and o["services"] == []
    assert o["summary"]["failed"] == 1


def test_another_clients_scans_and_folders_stay_hidden(client):
    o = overview(client)
    assert 9 not in [j["id"] for j in o["jobs"]]
    assert "other-client" not in [f["fingerprint"] for f in o["findings"]]

    assert client.get("/assets/targets/overview", params={"target": IP, "asset_id": 70}).status_code == 404


def test_a_registered_target_never_scanned_has_an_empty_history(client, db):
    db.add(models.AssetTarget(workspace_id=1, asset_id=60, target="10.0.0.7"))
    db.commit()

    o = client.get("/assets/targets/overview", params={"target": "10.0.0.7", "asset_id": 60}).json()

    assert o["jobs"] == [] and o["current"] is None and o["findings"] == []
    assert o["folders"] == [{"id": 60, "name": "Serveurs", "registered": True}]


def test_a_folders_scan_history_counts_the_findings_of_each_scan(client):
    jobs = {j["id"]: j for j in client.get("/assets/60/jobs").json()}

    assert jobs[1]["findings"] == {"critical": 1, "medium": 1} and jobs[1]["findings_total"] == 2
    assert jobs[2]["findings_total"] == 1, "un scan échoué garde ce qu'il a trouvé"
    assert jobs[4]["findings_total"] is None, "un scan en cours n'a encore rien rapporté"
