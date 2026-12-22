"""
Équipements réseau dans les Assets : déclarer une cible, tester la connexion
depuis la sonde du client, approuver la clé SSH ; de bout en bout avec
l'agent de la sonde et un vrai serveur SSH.
"""
import asyncio
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import paramiko
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes_network_devices, routes_probe_agent
from app.api.deps import get_db
from app.api.validation import install_validation_error_handler
from app.core.auth import require_auth
from app.core.config import settings
from app.core.crypto import encrypt_str
from app.core.workspace_settings import set_client_allowlist
from app.cve.kev import InMemoryKevCatalog, KevEntry
from app.cve.matcher import InMemoryCveCatalog
from app.db import models
from app.inventory.audit.base import ReferenceData
from app.inventory.audit.lifecycle import SupportCycle
from app.network_devices.audit import NetworkDeviceAudit
from app.network_devices.domain import HostKey
from app.probe_agent.agent import ProbeAgent, ReportOutbox
from app.probe_agent.platform import PlatformClient
from app.probe_agent.reference import RemoteReferenceData
from app.probes import secrets
from app.probes.gateway import ProbeGateway
from app.scan_jobs.assigner import JobAssigner
from app.scan_jobs.executors import NetworkDeviceScanExecutor
from app.scan_jobs.filtering import FindingFilterPolicy
from app.scan_jobs.processing import FindingProcessor
from app.scan_jobs.repository import SqlScanJobRepository
from app.scan_jobs.runner import ScanJobRunner
from app.scan_jobs.submission import ScanJobSubmission
from app.scanner.client_allowlists import SqlClientAllowlists
from app.scanner.sql_resources import SqlCredentialVault
from app.scanner.target import ScanType
from tests.fakes import SpyCancellationSignal, SpyGraph, SpyJobQueue, SpyNotifier, StubAiTrigger, no_compliance
from tests.ssh_server import Console, SshServer

pytestmark = pytest.mark.integration

PLATEFORME = "https://platform.example"
CLE, CLE_2 = paramiko.ECDSAKey.generate(), paramiko.ECDSAKey.generate()
EMPREINTE = HostKey.of(CLE.get_name(), CLE.asbytes())


class Banc:
    def __init__(self, app, role):
        self.api = TestClient(app, base_url=PLATEFORME)
        self.role = role

    def declarer(self, **corps):
        return self.api.put("/assets/70/device", json={
            "target": "127.0.0.1", "vendor": "fortinet", "kind": "firewall", "credential_id": 30, **corps})

    def lire(self, cible="127.0.0.1"):
        return self.api.get("/assets/70/device", params={"target": cible}).json()["device"]

    def tester(self, device_id):
        return self.api.post(f"/assets/devices/{device_id}/check")

    def approuver(self, device_id, empreinte):
        return self.api.post(f"/assets/devices/{device_id}/host-key", json={"fingerprint": empreinte})


@pytest.fixture
def banc(session_factory, db, workspace, session_de, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ALLOWLIST", "")
    maintenant = datetime.now(timezone.utc)
    secret = secrets.new_secret()
    db.add_all([
        models.Probe(id=40, workspace_id=1, name="sonde-paris", status="active", last_seen_at=maintenant,
                     secret_hash=secrets.digest(secret)),
        models.Asset(id=70, workspace_id=1, name="Réseau"),
        models.Credential(id=30, workspace_id=1, name="fw-lecture", username="audit",
                          secret_enc=encrypt_str("bon-mdp"), secret_type="password"),
        models.Credential(id=31, workspace_id=2, name="autre", username="x", secret_enc=encrypt_str("x")),
        models.AssetTarget(id=80, workspace_id=1, asset_id=70, target="127.0.0.1"),
        models.AssetTarget(id=81, workspace_id=1, asset_id=70, target="10.0.0.0/24"),
        models.ScanJob(id=90, workspace_id=1, target="10.0.0.7", profile_id=5, asset_id=70),
    ])
    db.commit()
    claims = {"role": "admin"}
    app = FastAPI()
    install_validation_error_handler(app)
    app.include_router(routes_network_devices.router)
    app.include_router(routes_probe_agent.router)
    gateway = ProbeGateway(
        session_factory,
        JobAssigner(SqlScanJobRepository(session_factory), lambda ws: SqlCredentialVault(session_factory, ws),
                    SqlClientAllowlists(session_factory, platform_default="")),
        file := SpyJobQueue(), SpyCancellationSignal(), lambda: datetime.now(timezone.utc), timedelta(hours=24),
    )

    def test_db():
        with session_factory() as session:
            yield session

    sessions = {role: session_de(1, role, email=f"{role}@client.example") for role in ("admin", "viewer")}
    app.dependency_overrides.update({
        get_db: test_db, require_auth: lambda: sessions[claims["role"]],
        routes_probe_agent.get_probe_gateway: lambda: gateway,
    })
    banc = Banc(app, claims)
    client = PlatformClient(TestClient(app, base_url=PLATEFORME), f"Probe {secrets.credential(40, secret)}", "test")
    agent = ProbeAgent(client, RemoteReferenceData(client, tmp_path / "ref"), lambda *a: {},
                       ReportOutbox(tmp_path / "outbox"), wait_seconds=0)
    banc.sonde = lambda: asyncio.run(agent.run_once())
    banc.client_sonde, banc.file, banc.sessions = client, file, session_factory
    return banc


# ── De bout en bout ──────────────────────────────────────────────────────────

def test_empreinte_approbation_puis_connexion(banc, db):
    with SshServer([CLE]) as fw:
        device = banc.declarer(ssh_port=fw.port).json()
        assert banc.tester(device["id"]).status_code == 202
        assert banc.sonde() is True

        vu = banc.lire()
        assert (vu["check"]["status"], vu["check"]["outcome"]) == ("done", "host_key_unknown")
        assert vu["check"]["host_key"] == EMPREINTE.to_dict()
        assert (vu["host_key"], fw.attempts) == (None, [])

        assert banc.approuver(device["id"], EMPREINTE.fingerprint).status_code == 200
        banc.tester(device["id"])
        banc.sonde()

        connecte = banc.lire()
        assert connecte["check"]["outcome"] == "connected"
        assert connecte["last_connected_at"] and connecte["host_key"]["fingerprint"] == EMPREINTE.fingerprint
        assert fw.attempts == [("audit", "bon-mdp")]
        assert "bon-mdp" not in json.dumps(connecte)

    # La clé change : arrêt, et la nouvelle reste à approuver.
    with SshServer([CLE_2]) as faux:
        db.query(models.NetworkDevice).update({"ssh_port": faux.port})
        db.commit()
        banc.tester(device["id"])
        banc.sonde()

        assert banc.lire()["check"]["outcome"] == "host_key_changed"
        assert faux.attempts == []


def test_le_secret_ne_quitte_pas_la_plateforme_sans_cle_approuvee(banc, db):
    device = banc.declarer().json()
    banc.tester(device["id"])

    sans_cle = banc.client_sonde.next_device_check()

    assert (sans_cle.host_key, sans_cle.credential, sans_cle.port) == (None, None, 22)
    assert banc.client_sonde.next_device_check() is None  # pris une seule fois


def approuver_directement(db):
    db.query(models.NetworkDevice).update({"host_key_type": EMPREINTE.type, "host_key_fingerprint": EMPREINTE.fingerprint})
    db.commit()


VERSION = ("get system status\n", "Version: FortiGate-60F v7.4.8,build2795,250523 (GA.M)\r\nSerial-Number: FGT60F1\r\n"
                                  "Hostname: fw-siege\r\nfw-siege # ")


def test_la_version_est_lue_et_gardee(banc, db):
    with SshServer([CLE], console=Console(dialogue=[VERSION], invite="fw-siege # ")) as fw:
        device = banc.declarer(ssh_port=fw.port, vendor="hpe_aruba").json()
        assert device["identity"] is None
        approuver_directement(db)
        banc.tester(device["id"])
        banc.sonde()

        lu = banc.lire()["identity"]
        assert (lu["platform"], lu["version"], lu["build"], lu["model"], lu["serial_number"], lu["hostname"]) == (
            "fortios", "7.4.8", "2795", "FortiGate-60F", "FGT60F1", "fw-siege")
        assert (lu["platform_label"], lu["other_vendor"]) == ("FortiOS (FortiGate)", "Fortinet")
        assert lu["read_at"]

        # Corriger le constructeur garde ce qui a été lu ; un test raté aussi.
        assert banc.declarer(ssh_port=fw.port).json()["identity"]["other_vendor"] is None
        fw.password = "change"
        banc.tester(device["id"])
        banc.sonde()
        assert (banc.lire()["check"]["outcome"], banc.lire()["identity"]["version"]) == ("auth_failed", "7.4.8")

    # Un autre port : peut-être un autre équipement.
    assert banc.declarer(ssh_port=2222).json()["identity"] is None


def lire_version(banc, db, texte):
    """La sonde lit un équipement qui répond ``texte`` à la première commande."""
    with SshServer([CLE], console=Console(dialogue=[("get system status\n", texte)], invite="fw-siege # ")) as fw:
        db.query(models.NetworkDevice).update({"ssh_port": fw.port})
        db.commit()
        banc.tester(banc.lire()["id"])
        banc.sonde()
    return banc.lire()


def executer(banc, job_id):
    """Le worker de la plateforme, avec de vraies fiches NVD."""
    sf = banc.sessions
    fiches = json.loads((Path(__file__).parents[1] / "data/nvd/network_devices.json").read_text())
    reference = ReferenceData(
        SimpleNamespace(cycles=lambda produit: [SupportCycle("7.4", support_ends_on=date(2028, 11, 11))]),
        InMemoryCveCatalog.from_flattened(fiches), InMemoryKevCatalog([KevEntry("CVE-2025-59718")]))
    executor = NetworkDeviceScanExecutor(lambda: NetworkDeviceAudit(sf, lambda: reference, lambda: date(2026, 12, 22)))
    ScanJobRunner(
        repository=SqlScanJobRepository(sf), executors={ScanType.NETWORK_DEVICE: executor},
        processor_factory=lambda job, profile: FindingProcessor(FindingFilterPolicy(), no_compliance),
        notifier=SpyNotifier(), graph_factory=SpyGraph, ai_trigger=StubAiTrigger(),
    ).run(job_id)


def test_la_lecture_mene_au_scan_de_la_version(banc, db):
    banc.declarer()
    approuver_directement(db)
    lire_version(banc, db, VERSION[1])

    [job_id] = banc.file.scans
    job = db.get(models.ScanJob, job_id)
    assert (job.scan_type, job.target, job.asset_id, job.profile_id, job.status, job.runs_on) == (
        "network_device", "127.0.0.1", 70, None, "queued", "platform")
    assert job.created_by_user_id == db.query(models.DeviceCheck).one().created_by_user_id

    executer(banc, job_id)
    db.expire_all()

    assert db.get(models.ScanJob, job_id).status == "done"
    constats = {f.plugin_id: f for f in db.query(models.Finding).filter_by(job_id=job_id)}
    assert set(constats) == {"network_device.identity", "network_device.os_vulnerable"}
    faille = constats["network_device.os_vulnerable"]
    assert (faille.severity, faille.is_kev, faille.target) == ("critical", True, "127.0.0.1")
    assert {c.cve for c in db.query(models.FindingCve).filter_by(finding_id=faille.id)} == {"CVE-2025-59718", "CVE-2025-25253"}

    # Relancer ce scan revérifie la même version ; sans équipement, il le dit.
    relance = ScanJobSubmission(db, banc.file).rescan(1, job_id, None)
    assert (json.loads(relance.meta_json), relance.asset_id) == ({"network_device_id": banc.lire()["id"]}, 70)
    executer(banc, relance.id)
    db.expire_all()
    assert db.query(models.Finding).filter_by(job_id=relance.id).count() == 2
    banc.api.delete(f"/assets/devices/{banc.lire()['id']}")
    relance = ScanJobSubmission(db, banc.file).rescan(1, job_id, None)
    executer(banc, relance.id)
    db.expire_all()
    relance = db.get(models.ScanJob, relance.id)
    assert relance.status == "failed" and "no longer set up as a network device" in relance.meta_json


def test_la_file_indisponible_ne_perd_pas_la_lecture(banc, db):
    banc.declarer()
    approuver_directement(db)
    banc.file.available = False

    lu = lire_version(banc, db, VERSION[1])

    assert (lu["check"]["outcome"], lu["identity"]["version"]) == ("connected", "7.4.8")
    assert db.query(models.ScanJob).filter_by(scan_type="network_device").one().status == "failed"


def test_l_historique_garde_une_ligne_par_version(banc, db):
    banc.declarer()
    approuver_directement(db)
    lire_version(banc, db, VERSION[1])
    lire_version(banc, db, VERSION[1].replace("Serial-Number: FGT60F1\r\n", ""))  # numéro non montré : même équipement
    versions = lire_version(banc, db, VERSION[1].replace("v7.4.8,build2795", "v7.4.9,build2829"))["versions"]

    assert [(v["version"], v["build"], v["serial_number"]) for v in versions] == [
        ("7.4.9", "2829", "FGT60F1"), ("7.4.8", "2795", "FGT60F1")]
    assert versions[1]["first_read_at"] < versions[1]["last_read_at"] < versions[0]["first_read_at"]

    # Un autre port oublie l'identité, pas l'historique ; retirer l'équipement, si.
    device = banc.declarer(ssh_port=2222).json()
    assert device["identity"] is None and len(device["versions"]) == 2
    banc.api.delete(f"/assets/devices/{device['id']}")
    assert db.query(models.NetworkDeviceVersion).count() == 0


def test_une_connexion_sans_version_ne_lance_pas_de_scan(banc, db):
    with SshServer([CLE]) as fw:
        device = banc.declarer(ssh_port=fw.port).json()
        approuver_directement(db)
        banc.tester(device["id"])
        banc.sonde()

    assert banc.lire()["identity"] is None and banc.file.scans == []


def test_une_autre_cle_approuvee_oublie_la_version(banc, db):
    device = banc.declarer().json()
    approuver_directement(db)
    db.add(models.NetworkDeviceIdentity(device_id=device["id"], workspace_id=1, platform="fortios", version="7.4.8",
                                        read_at=datetime.now(timezone.utc)))
    nouvelle = HostKey.of(CLE_2.get_name(), CLE_2.asbytes())
    db.add(models.DeviceCheck(workspace_id=1, device_id=device["id"], status="done", outcome="host_key_changed",
                              host_key_type=nouvelle.type, host_key_fingerprint=nouvelle.fingerprint))
    db.commit()

    assert banc.lire()["identity"]["version"] == "7.4.8"
    assert banc.approuver(device["id"], nouvelle.fingerprint).json()["identity"] is None


# ── Déclaration ──────────────────────────────────────────────────────────────

def test_declarer_puis_modifier(banc, db):
    premier = banc.declarer().json()
    db.query(models.NetworkDevice).update({"host_key_type": EMPREINTE.type, "host_key_fingerprint": EMPREINTE.fingerprint})
    db.commit()

    meme_port = banc.declarer(vendor="hpe_aruba", kind="switch").json()
    autre_port = banc.declarer(vendor="hpe_aruba", kind="switch", ssh_port=2222).json()

    assert premier["id"] == meme_port["id"] == autre_port["id"]
    assert (meme_port["vendor_label"], meme_port["host_key"]["fingerprint"]) == ("HPE Aruba", EMPREINTE.fingerprint)
    assert autre_port["host_key"] is None  # une autre adresse de service : à approuver de nouveau
    assert premier["credential"] == {"id": 30, "name": "fw-lecture", "username": "audit"}


def test_une_cible_connue_par_ses_scans_est_enregistree(banc, db):
    assert banc.declarer(target="10.0.0.7").status_code == 200
    assert db.query(models.AssetTarget).filter_by(target="10.0.0.7", asset_id=70).count() == 1


@pytest.mark.parametrize("corps, statut", [
    ({"target": "10.0.0.0/24"}, 400), ({"target": "10.9.9.9"}, 404), ({"credential_id": 31}, 404),
    ({"vendor": "cisco"}, 422), ({"ssh_port": 0}, 422),
])
def test_declarations_refusees(banc, db, corps, statut):
    assert banc.declarer(**corps).status_code == statut
    assert db.query(models.NetworkDevice).count() == 0


def test_un_lecteur_voit_mais_ne_change_rien(banc):
    device = banc.declarer().json()
    banc.role["role"] = "viewer"

    assert banc.lire()["id"] == device["id"]
    assert {banc.declarer().status_code, banc.tester(device["id"]).status_code,
            banc.approuver(device["id"], EMPREINTE.fingerprint).status_code,
            banc.api.delete(f"/assets/devices/{device['id']}").status_code} == {403}


def test_retirer_les_reglages_garde_la_cible(banc, db):
    device = banc.declarer().json()
    banc.tester(device["id"])

    assert banc.api.delete(f"/assets/devices/{device['id']}").status_code == 200
    assert banc.lire() is None
    assert (db.query(models.DeviceCheck).count(), db.query(models.AssetTarget).filter_by(id=80).count()) == (0, 1)


# ── Lancement d'un test ──────────────────────────────────────────────────────

def test_refus_de_lancement(banc, db):
    sans_acces = banc.declarer(credential_id=None).json()
    assert banc.tester(sans_acces["id"]).status_code == 400

    device = banc.declarer().json()
    set_client_allowlist(db, 1, ["192.168.0.0/16"])
    assert "allowed networks" in banc.tester(device["id"]).json()["detail"]

    set_client_allowlist(db, 1, ["127.0.0.0/8"])
    db.query(models.Probe).update({"last_seen_at": datetime.now(timezone.utc) - timedelta(days=1)})
    db.commit()
    hors_ligne = banc.tester(device["id"])
    assert (hors_ligne.status_code, "offline" in hors_ligne.json()["detail"]) == (409, True)
    assert db.query(models.DeviceCheck).count() == 0


def test_un_test_en_cours_n_est_pas_double(banc, db):
    device = banc.declarer().json()

    premier, second = banc.tester(device["id"]).json(), banc.tester(device["id"]).json()

    assert premier["check"]["id"] == second["check"]["id"]


@pytest.mark.parametrize("statut, age, attendu", [
    ("queued", 80, "queued"), ("queued", 100, "done"), ("running", 100, "running"), ("running", 160, "done"),
])
def test_un_test_sans_reponse_se_termine(banc, db, statut, age, attendu):
    device = banc.declarer().json()
    banc.tester(device["id"])
    avant = datetime.now(timezone.utc) - timedelta(seconds=age)
    db.query(models.DeviceCheck).update({"status": statut, "created_at": avant, "started_at": avant})
    db.commit()

    vu = banc.lire()["check"]

    assert vu["status"] == attendu
    assert vu["outcome"] == ("no_answer" if attendu == "done" else None)


def test_un_test_perime_n_est_plus_remis_a_la_sonde(banc, db):
    device = banc.declarer().json()
    banc.tester(device["id"])
    db.query(models.DeviceCheck).update({"created_at": datetime.now(timezone.utc) - timedelta(minutes=5)})
    db.commit()

    assert banc.client_sonde.next_device_check() is None


def test_un_identifiant_illisible_termine_le_test(banc, db):
    device = banc.declarer().json()
    db.query(models.NetworkDevice).update({"host_key_type": EMPREINTE.type, "host_key_fingerprint": EMPREINTE.fingerprint})
    db.query(models.Credential).filter_by(id=30).update({"secret_enc": "illisible"})
    db.commit()
    banc.tester(device["id"])

    assert banc.client_sonde.next_device_check() is None
    assert banc.lire()["check"]["outcome"] == "credential_unusable"


# ── Approbation et rapports ──────────────────────────────────────────────────

def test_on_n_approuve_que_la_cle_vue_par_le_dernier_test(banc, db):
    device = banc.declarer().json()
    assert banc.approuver(device["id"], EMPREINTE.fingerprint).status_code == 409  # aucun test

    banc.tester(device["id"])
    db.query(models.DeviceCheck).update({"status": "done", "outcome": "host_key_unknown",
                                         "host_key_type": EMPREINTE.type, "host_key_fingerprint": EMPREINTE.fingerprint})
    db.commit()
    assert banc.approuver(device["id"], "SHA256:" + "z" * 43).status_code == 409
    assert banc.lire()["host_key"] is None
    assert banc.approuver(device["id"], EMPREINTE.fingerprint).status_code == 200


@pytest.mark.parametrize("rapport", [
    {"outcome": "connected"}, {"outcome": "connected", "host_key": EMPREINTE.to_dict()},
    {"outcome": "host_key_unknown"}, {"outcome": "bizarre"}, {"outcome": "error", "identity": {"platform": "ios", "version": "1"}}, {"outcome": "error", "check_id": 999},
])
def test_un_rapport_incoherent_est_refuse(banc, db, rapport):
    device = banc.declarer().json()
    banc.tester(device["id"])
    check = banc.client_sonde.next_device_check()

    reponse = banc.client_sonde._http.post(f"/probe/v1/device-checks/{check.check_id}/report", json={"check_id": check.check_id, **rapport},
                                           headers={"Authorization": banc.client_sonde._authorization})

    assert reponse.status_code == 422
    assert banc.lire()["check"]["status"] == "running"
