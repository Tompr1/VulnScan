"""
Le parc des équipements réseau d'un client : sa vue d'ensemble, les lectures
groupées et planifiées, le rapport.
"""
import csv
import io
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from sqlalchemy import event

from app.api import routes_network_devices
from app.api.deps import get_db
from app.core.auth import require_auth
from app.core.config import settings
from app.core.crypto import encrypt_str
from app.core.workspace_settings import set_client_allowlist
from app.db import models
from app.network_devices import checks, unattended

pytestmark = pytest.mark.integration

MAINTENANT = datetime.now(timezone.utc).replace(microsecond=0)
CLE = {"host_key_type": "ssh-ed25519", "host_key_fingerprint": "SHA256:" + "a" * 43}


def utc(moment):
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


@pytest.fixture
def parc(db, workspace, session_factory, session_de, monkeypatch):
    """Trois équipements : 1 lu et approuvé, 2 approuvé mais jamais lu, 3 à approuver."""
    monkeypatch.setattr(settings, "ALLOWLIST", "")
    db.add_all([
        # Pas MAINTENANT, pris au chargement : en fin de longue suite, la sonde passerait pour hors ligne.
        models.Probe(id=40, workspace_id=1, name="sonde", status="active", last_seen_at=datetime.now(timezone.utc), secret_hash="x"),
        models.Asset(id=70, workspace_id=1, name="Réseau"),
        models.Credential(id=30, workspace_id=1, name="lecture", username="audit", secret_enc=encrypt_str("mdp")),
        *(models.AssetTarget(id=80 + n, workspace_id=1, asset_id=70, target=f"10.0.0.{n}", credential_id=30) for n in (1, 2, 3)),
    ])
    db.flush()
    db.add_all([
        models.NetworkDevice(id=1, workspace_id=1, target_id=81, vendor="fortinet", kind="firewall", read_configuration=True, **CLE),
        models.NetworkDevice(id=2, workspace_id=1, target_id=82, vendor="hpe_aruba", kind="switch", **CLE),
        models.NetworkDevice(id=3, workspace_id=1, target_id=83, vendor="hpe_aruba", kind="switch"),
    ])
    db.flush()
    db.add(models.NetworkDeviceIdentity(workspace_id=1, device_id=1, platform="fortios", version="7.4.8", hostname="fw-siege",
                                        model="FortiGate-60F", read_at=MAINTENANT - timedelta(days=2)))
    for ident, note in ((500, 40), (501, 73)):  # seule la dernière compte
        db.add(models.NetworkDeviceConfiguration(
            id=ident, workspace_id=1, device_id=1, platform="fortios", version="7.4.8", content_enc="illisible", digest="4" * 64,
            line_count=1, masked_count=0, score=note, gap_count=4, first_read_at=MAINTENANT, last_read_at=MAINTENANT))
    db.commit()
    role = {"role": "admin"}
    app = FastAPI()
    app.include_router(routes_network_devices.router)

    def test_db():
        with session_factory() as session:
            yield session

    sessions = {r: session_de(1, r, email=f"{r}@client.example") for r in ("admin", "analyst", "viewer")}
    app.dependency_overrides.update({get_db: test_db, require_auth: lambda: sessions[role["role"]]})
    client = TestClient(app)
    client.role = role
    return client


def scan(db, ident, constats, cible="10.0.0.1", etat="done"):
    db.add(models.ScanJob(id=ident, workspace_id=1, target=cible, asset_id=70, scan_type="network_device", status=etat))
    db.flush()
    for n, (regle, gravite, plus) in enumerate(constats):
        db.add(models.Finding(id=ident * 100 + n, workspace_id=1, job_id=ident, target=cible, plugin_id=f"network_device.{regle}",
                              severity=gravite, fingerprint=f"{regle}{n}", **{"title": regle, "remediation": f"corriger {regle}", **plus}))
    db.commit()


FAILLE = ("os_vulnerable", "critical", {"title": "FortiOS 7.4.8 has 2 known vulnerabilities", "is_kev": True})


def lire(parc):
    return {d["id"]: d for d in parc.get("/assets/devices").json()}


# ── La vue ───────────────────────────────────────────────────────────────────

def test_la_vue_dit_l_etat_de_chaque_equipement(parc, db):
    scan(db, 9, [("config.telnet", "high", {})])
    scan(db, 10, [FAILLE, ("os_unsupported", "high", {}), ("config.banner", "low", {}), ("identity", "info", {})])
    db.add_all([models.FindingCve(workspace_id=1, finding_id=1000, cve=c) for c in ("CVE-2025-1", "CVE-2025-2")])
    scan(db, 11, [], etat="failed")

    parc.role["role"] = "viewer"
    vus = lire(parc)

    un = vus[1]
    assert (un["name"], un["folder"], un["identity"]["version"], un["scan_id"]) == ("fw-siege", "Réseau", "7.4.8", 10)
    assert (un["cves"], un["exploited"], un["support"]) == (2, True, "ended")
    assert un["findings"] == {"critical": 1, "high": 1, "medium": 0, "low": 1}
    assert (un["configuration_score"]["score"], un["configuration_score"]["grade"]) == (73, "C")
    assert (vus[2]["identity"], vus[2]["findings"], vus[2]["cves"], vus[2]["name"]) == (None, None, None, "10.0.0.2")
    assert [vus[n]["key_approved"] for n in (1, 2, 3)] == [True, True, False]


def test_aucune_faille_n_est_pas_failles_non_verifiees(parc, db):
    scan(db, 10, [("identity", "info", {})])
    assert lire(parc)[1]["cves"] == 0
    scan(db, 11, [("audit_incomplete", "info", {"description": "- NVD does not list the Comware releases"})])
    assert lire(parc)[1]["cves"] is None
    scan(db, 12, [("audit_incomplete", "info", {"description": "- Configuration, 'The clock is synchronized': unknown."})])
    assert lire(parc)[1]["cves"] == 0


def test_la_vue_ne_coute_pas_une_requete_par_equipement(parc, db, session_factory):
    def compter():
        requetes = []
        moteur = session_factory.kw["bind"]
        noter = lambda *a: requetes.append(a[2])  # noqa: E731
        event.listen(moteur, "before_cursor_execute", noter)
        assert parc.get("/assets/devices").status_code == 200
        event.remove(moteur, "before_cursor_execute", noter)
        assert not any("content_enc" in r for r in requetes)
        return len(requetes)

    avant = compter()
    for n in range(100, 130):
        db.add(models.AssetTarget(id=n, workspace_id=1, asset_id=70, target=f"10.0.1.{n}"))
        db.flush()
        db.add(models.NetworkDevice(id=n, workspace_id=1, target_id=n, vendor="fortinet", kind="switch"))
    db.commit()
    assert compter() == avant and len(lire(parc)) == 33


def test_l_application_sert_la_vue_et_pas_la_fiche_d_un_dossier():
    """« /assets/devices » ne doit pas être pris par « /assets/{asset_id} »."""
    from app.main import app
    from starlette.routing import Match

    for methode, chemin, attendu in (("GET", "/assets/devices", "list_devices"), ("GET", "/assets/devices/report", "download_report"),
                                     ("POST", "/assets/devices/check", "read_devices"), ("PUT", "/assets/devices/schedule", "schedule_devices"),
                                     ("GET", "/assets/targets/overview", "target_overview"), ("GET", "/assets/7", None)):
        scope = {"type": "http", "method": methode, "path": chemin, "root_path": "", "headers": []}
        route = next(r for r in app.routes if r.matches(scope)[0] is Match.FULL)
        assert route.path.startswith("/assets") and attendu in (None, route.name), chemin


# ── Lectures groupées ────────────────────────────────────────────────────────

def test_lire_plusieurs_equipements_dit_lesquels_ne_peuvent_pas_l_etre(parc, db):
    recu = parc.post("/assets/devices/check", json={"device_ids": [1, 2, 3]}).json()

    assert recu["started"] == 2
    assert [(s["id"], s["target"]) for s in recu["skipped"]] == [(3, "10.0.0.3")] and "not approved" in recu["skipped"][0]["reason"]
    assert {(c.device_id, c.unattended, c.status) for c in db.query(models.DeviceCheck)} == {(1, True, "queued"), (2, True, "queued")}

    # Hors des réseaux autorisés, ou sonde absente : rien ne part.
    set_client_allowlist(db, 1, ["192.168.0.0/16"])
    assert parc.post("/assets/devices/check", json={"device_ids": [1]}).json()["started"] == 0
    assert parc.post("/assets/devices/check", json={"device_ids": [1, 999]}).status_code == 404
    parc.role["role"] = "viewer"
    assert parc.post("/assets/devices/check", json={"device_ids": [1]}).status_code == 403
    assert parc.put("/assets/devices/schedule", json={"device_ids": [1], "read_every_days": 1}).status_code == 403


def prendre(db, moment):
    from app.scanner.resources import ScanCredential
    recu = checks.claim(db, 1, 40, moment, lambda ws, i: ScanCredential(i, "lecture", "audit", "password", "mdp"), None)
    return recu and recu.host


def test_celui_qu_on_attend_passe_avant_les_lectures_groupees(parc, db):
    parc.post("/assets/devices/check", json={"device_ids": [1, 2]})
    parc.post("/assets/devices/2/check")  # quelqu'un attend celui-ci

    assert prendre(db, datetime.now(timezone.utc)) == "10.0.0.2"
    # Une heure plus tard, l'autre attend toujours son tour ; pas trois heures plus tard.
    plus_tard = datetime.now(timezone.utc) + timedelta(hours=1)
    assert checks.latest_check(db, db.get(models.NetworkDevice, 1), plus_tard).status == "queued"
    assert prendre(db, plus_tard + timedelta(hours=2)) is None
    assert prendre(db, plus_tard) == "10.0.0.1"


# ── Planification ────────────────────────────────────────────────────────────

def test_la_premiere_lecture_compte_depuis_la_derniere(parc, db):
    avant = datetime.now(timezone.utc)
    assert parc.put("/assets/devices/schedule", json={"device_ids": [1, 2], "read_every_days": 7}).json() == {"updated": 2}
    assert parc.put("/assets/devices/schedule", json={"device_ids": [1], "read_every_days": 3}).status_code == 422
    db.expire_all()
    lu, jamais_lu = db.get(models.NetworkDevice, 1), db.get(models.NetworkDevice, 2)
    assert utc(lu.next_read_at) == MAINTENANT + timedelta(days=5)
    assert avant <= utc(jamais_lu.next_read_at) <= datetime.now(timezone.utc)

    # Depuis la page d'un équipement : laissé de côté, inchangé ; 0, arrêté.
    corps = {"target": "10.0.0.1", "vendor": "fortinet", "kind": "firewall", "credential_id": 30}
    assert parc.put("/assets/70/device", json=corps).json()["read_every_days"] == 7
    arrete = parc.put("/assets/70/device", json={**corps, "read_every_days": 0}).json()
    assert (arrete["read_every_days"], arrete["next_read_at"]) == (None, None)


def planifier(db, *ids, jours=7, echeance=MAINTENANT):
    db.query(models.NetworkDevice).filter(models.NetworkDevice.id.in_(ids)).update(
        {"read_every_days": jours, "next_read_at": echeance}, synchronize_session=False)
    db.commit()


def test_les_lectures_echues_partent_une_seule_fois(parc, db):
    planifier(db, 1, 3)  # le 3 n'a pas de clé approuvée : il attend, sans bruit
    planifier(db, 2, echeance=MAINTENANT + timedelta(hours=1))

    unattended.run_due(db, MAINTENANT)
    unattended.run_due(db, MAINTENANT + timedelta(minutes=1))

    [lecture] = db.query(models.DeviceCheck)
    assert (lecture.device_id, lecture.unattended, lecture.created_by_user_id) == (1, True, None)
    [trace] = db.query(models.AuditLog)
    assert (trace.event, trace.actor_email, trace.resource) == ("device.schedule_ran", "system", "10.0.0.1")
    # Échouée, elle est retentée le lendemain et pas une semaine après.
    assert utc(db.get(models.NetworkDevice, 1).next_read_at) == MAINTENANT + timedelta(days=1)


def terminer(db, moment, **rapport):
    prendre(db, moment)
    check = db.query(models.DeviceCheck).filter_by(device_id=1).one()
    checks.finish(db, check, {"check_id": check.id, "detail": None, "server_banner": None, "host_key": {
        "type": CLE["host_key_type"], "fingerprint": CLE["host_key_fingerprint"]}, **rapport}, moment)


def test_une_lecture_reussie_repousse_la_suivante(parc, db):
    planifier(db, 1)
    unattended.run_due(db, MAINTENANT)
    terminer(db, MAINTENANT, outcome="auth_failed")
    assert utc(db.get(models.NetworkDevice, 1).next_read_at) == MAINTENANT + timedelta(days=1)

    demain = MAINTENANT + timedelta(days=1)
    db.query(models.Probe).update({"last_seen_at": demain})
    db.commit()
    unattended.run_due(db, demain)
    terminer(db, demain, outcome="connected", identity={"platform": "fortios", "version": "7.4.9", "build": None, "model": None,
                                                        "serial_number": None, "hostname": None, "uptime_seconds": None})
    assert utc(db.get(models.NetworkDevice, 1).next_read_at) == demain + timedelta(days=7)
    assert db.query(models.ScanJob).filter_by(scan_type="network_device").count() == 1


def test_sonde_hors_ligne_c_est_dit_et_retente_dans_l_heure(parc, db):
    db.query(models.Probe).update({"last_seen_at": MAINTENANT - timedelta(days=1)})
    db.add(models.DeviceCheck(workspace_id=1, device_id=2, status="done", outcome="host_key_changed", unattended=False,
                              host_key_type="ssh-ed25519", host_key_fingerprint="SHA256:" + "b" * 43))
    db.commit()
    planifier(db, 1, 2)

    unattended.run_due(db, MAINTENANT)

    vus = lire(parc)
    assert vus[1]["check"]["outcome"] == "no_answer" and "offline" in vus[1]["check"]["detail"]
    assert vus[1]["identity"]["version"] == "7.4.8"
    assert vus[2]["check"]["outcome"] == "host_key_changed"  # la clé à approuver reste à l'écran
    assert utc(db.get(models.NetworkDevice, 1).next_read_at) == MAINTENANT + timedelta(hours=1)
    assert db.query(models.AuditLog).count() == 0


def test_un_equipement_en_erreur_n_arrete_pas_les_autres(parc, db, monkeypatch):
    planifier(db, 1, 2)
    vrai = checks.start_check
    monkeypatch.setattr(checks, "start_check", lambda db, device, *a, **k: 1 / 0 if device.id == 1 else vrai(db, device, *a, **k))

    unattended.run_due(db, MAINTENANT)

    assert [c.device_id for c in db.query(models.DeviceCheck)] == [2]


# ── Rapport ──────────────────────────────────────────────────────────────────

def test_le_rapport_regroupe_ce_qui_est_a_corriger(parc, db):
    db.query(models.AssetTarget).filter_by(id=81).update({"name": "=CMD()"})
    db.add(models.NetworkDeviceIdentity(workspace_id=1, device_id=2, platform="aos_cx", version="10.13", read_at=MAINTENANT))
    db.commit()
    scan(db, 10, [("config.banner", "low", {"remediation": "corriger config.banner\n\n[SLA POLICY] This is a LOW…"}), FAILLE])
    scan(db, 11, [("config.banner", "low", {}), ("identity", "info", {})], cible="10.0.0.2")
    parc.role["role"] = "viewer"

    recu = parc.get("/assets/devices/report", params={"format": "xlsx"})
    classeur = load_workbook(io.BytesIO(recu.content))
    lignes = list(classeur["To fix"].iter_rows(values_only=True))
    assert lignes[1][:3] == ("critical", FAILLE[2]["title"], 1)
    assert lignes[2] == ("low", "config.banner", 2, "10.0.0.2 (10.0.0.2)\n=CMD() (10.0.0.1)", "corriger config.banner")
    assert len(lignes) == 3
    noms = [r[0] for r in classeur["Devices"].iter_rows(values_only=True)]
    assert noms == ["Device", "10.0.0.2", "10.0.0.3", "'=CMD()"]  # pas de formule
    assert 'filename="v0cday-network-devices-' in recu.headers["content-disposition"]

    table = list(csv.reader(io.StringIO(parc.get("/assets/devices/report", params={"format": "csv"}).content.decode("utf-8-sig")), delimiter=";"))
    assert dict(zip(table[0], table[3]))["Exploited"] == "yes" and dict(zip(table[0], table[2]))["System"] == "Not read yet"
    assert parc.get("/assets/devices/report").content.startswith(b"%PDF")
    assert parc.get("/assets/devices/report", params={"format": "exe"}).status_code == 422


def test_un_parc_vide_a_un_rapport(parc, db):
    db.query(models.NetworkDevice).delete()
    db.commit()
    assert parc.get("/assets/devices").json() == []
    assert parc.get("/assets/devices/report").content.startswith(b"%PDF")
