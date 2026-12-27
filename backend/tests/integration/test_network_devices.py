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
from app.network_devices import checks, configurations
from app.network_devices.audit import NetworkDeviceAudit
from app.network_devices.commands import Platform
from app.network_devices.configuration import Configuration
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
from tests.sophos_api import Certificat, SophosApi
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

    sessions = {role: session_de(1, role, email=f"{role}@client.example") for role in ("admin", "analyst", "viewer")}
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


# ── Configuration ───────────────────────────────────────────────────────────

CONFIG = ("#config-version=FGT60F-7.4.8:opmode=0:vdom=0:user={qui}\r\n#conf_file_ver={compteur}\r\n"
          "config system global\r\n    set hostname \"fw-siege\"\r\n    set admintimeout {delai}\r\nend\r\n"
          "config system admin\r\n    edit \"admin\"\r\n        set password ENC SH2{secret}==\r\n    next\r\nend\r\nfw-siege # ")


def lire_configuration(banc, db, delai=5, compteur=1, reponse=None):
    """La sonde lit un équipement ; le mot de passe chiffré, le compteur et le
    lecteur changent à chaque affichage, comme sur un vrai FortiGate."""
    texte = reponse or CONFIG.format(qui=f"u{compteur}", compteur=compteur, delai=delai, secret=f"fuite{compteur}")
    console = Console(dialogue=[VERSION, ("show\n", "show\r\n" + texte)], invite="fw-siege # ")
    with SshServer([CLE], console=console) as fw:
        db.query(models.NetworkDevice).update({"ssh_port": fw.port})
        db.commit()
        banc.tester(banc.lire()["id"])
        banc.sonde()
    return console.saisies


def configurations_de(banc):
    return banc.api.get(f"/assets/devices/{banc.lire()['id']}/configurations")


def test_la_configuration_n_est_pas_lue_sans_le_demander(banc, db):
    assert banc.declarer().json()["read_configuration"] is False
    approuver_directement(db)

    assert "show\n" not in lire_configuration(banc, db)
    assert configurations_de(banc).json() == [] and banc.lire()["check"]["configuration_problem"] is None


def test_la_configuration_est_masquee_chiffree_et_comparee(banc, db):
    banc.declarer(read_configuration=True)
    approuver_directement(db)
    lire_configuration(banc, db, compteur=1)
    lire_configuration(banc, db, compteur=2)

    [une] = configurations_de(banc).json()  # rien n'a été modifié : une seule ligne, datée des deux lectures
    assert (une["lines"], une["masked"], une["platform_label"]) == (10, 1, "FortiOS (FortiGate)")
    assert une["first_read_at"] < une["last_read_at"]
    url = f"/assets/devices/{banc.lire()['id']}/configurations"
    texte = banc.api.get(f"{url}/{une['id']}").json()["text"]
    assert "set admintimeout 5" in texte and "set password <masked>" in texte
    ligne = db.query(models.NetworkDeviceConfiguration).one()
    assert "admintimeout" not in ligne.content_enc

    lire_configuration(banc, db, delai=60, compteur=3)
    derniere, premiere = configurations_de(banc).json()
    changements = banc.api.get(f"{url}/{derniere['id']}/changes", params={"since": premiere["id"]}).json()
    assert (changements["added"], changements["removed"], changements["truncated"]) == (1, 1, False)
    [bloc] = changements["hunks"]
    assert bloc["within"] == ["config system global"]
    assert [x["text"].strip() for x in bloc["lines"] if x["change"] != " "] == ["set admintimeout 5", "set admintimeout 60"]

    # Le secret n'est nulle part dans la base ni dans ce que l'API montre.
    db.expire_all()
    assert "fuite" not in json.dumps([banc.lire(), texte, changements])
    for table in models.Base.metadata.sorted_tables:
        assert "fuite" not in repr(db.execute(table.select()).fetchall())

    banc.api.delete(url.removesuffix("/configurations"))
    assert db.query(models.NetworkDeviceConfiguration).count() == 0


def test_la_configuration_est_notee_sans_que_les_constats_la_citent(banc, db):
    banc.declarer(read_configuration=True)
    approuver_directement(db)
    lire_configuration(banc, db, delai=60)
    assert banc.lire()["configuration_score"] is None  # le scan ne l'a pas encore notée
    [job_id] = banc.file.scans
    executer(banc, job_id)
    db.expire_all()

    constats = {f.plugin_id.removeprefix("network_device."): f for f in db.query(models.Finding).filter_by(job_id=job_id)}
    assert {"config.idle_timeout", "config.trusted_hosts", "config.two_factor", "config.password_policy"} <= set(constats)
    assert constats["config.idle_timeout"].severity == "medium" and "set admintimeout 5" in constats["config.idle_timeout"].remediation
    assert "Configuration, 'Logs are sent to another machine'" in constats["audit_incomplete"].description
    # Ni compte, ni valeur : les constats sont lus par tous et peuvent aller à l'IA.
    dits = " ".join(f"{f.title} {f.description} {f.evidence}" for f in constats.values() if f.plugin_id.startswith("network_device.config."))
    assert "account admin" not in dits and "60 minutes" not in dits

    # Tout le monde voit la note ; le détail est aux administrateurs.
    banc.role["role"] = "viewer"
    note = banc.lire()["configuration_score"]
    [une] = db.query(models.NetworkDeviceConfiguration)
    assert (note["score"], note["gaps"]) == (une.score, une.gap_count) and note["grade"] in "BCD"
    url = f"/assets/devices/{banc.lire()['id']}/configurations"
    assert banc.api.get(f"{url}/{une.id}/assessment").status_code == 403
    banc.role["role"] = "admin"
    detail = banc.api.get(f"{url}/{une.id}/assessment").json()
    assert (detail["score"], detail["grade"]) == (note["score"], note["grade"]) == tuple(
        banc.api.get(url).json()[0][k] for k in ("score", "grade"))
    regles = {c["id"]: c for c in detail["checks"]}
    assert regles["idle_timeout"]["places"] == ["60 minutes"] and regles["trusted_hosts"]["places"] == ["account admin"]
    assert regles["remote_logs"]["status"] == "unknown" and regles["remote_logs"]["reason"]

    # Corrigée puis relue : le constat disparaît, la note monte.
    lire_configuration(banc, db, delai=5, compteur=2)
    executer(banc, banc.file.scans[-1])
    db.expire_all()
    assert banc.lire()["configuration_score"]["score"] == note["score"] + 8
    assert not db.query(models.Finding).filter_by(job_id=banc.file.scans[-1], plugin_id="network_device.config.idle_timeout").count()

    # Désactivée : ni note, ni constat.
    banc.declarer(read_configuration=False)
    assert banc.lire()["configuration_score"] is None
    relance = ScanJobSubmission(db, banc.file).rescan(1, job_id, None)
    executer(banc, relance.id)
    assert not db.query(models.Finding).filter(models.Finding.job_id == relance.id, models.Finding.plugin_id.like("%config%")).count()


def test_un_commutateur_cisco_de_bout_en_bout(banc, db):
    """Session enregistrée sur un Catalyst 9200L : lecture, CVE, note, et aucun secret en base."""
    donnees = Path(__file__).parents[1] / "data/network_devices"
    session = json.loads((donnees / "cisco_c9200l.json").read_text())
    cas = next(c for c in json.loads((donnees / "configurations.json").read_text()) if c["source"].startswith("ios#C9200L"))
    dialogue = [*session["dialogue"], ("show running-config\n", cas["output"])]
    with SshServer([CLE], console=Console(session["greeting"], dialogue, "LAB-SW123_9200L#")) as sw:
        assert banc.declarer(ssh_port=sw.port, vendor="cisco", kind="switch", read_configuration=True).status_code == 200
        approuver_directement(db)
        banc.tester(banc.lire()["id"])
        banc.sonde()

    vu = banc.lire()
    assert (vu["identity"]["platform_label"], vu["identity"]["version"], vu["identity"]["other_vendor"]) == ("Cisco IOS XE", "17.9.4a", None)
    executer(banc, banc.file.scans[-1])
    db.expire_all()
    constats = {f.plugin_id.removeprefix("network_device."): f for f in db.query(models.Finding).filter_by(job_id=banc.file.scans[-1])}
    assert {"os_vulnerable", "config.snmp_default", "config.snmp_write"} <= set(constats)
    assert constats["os_vulnerable"].title == "Cisco IOS XE 17.9.4a has 1 known vulnerability"
    assert banc.lire()["configuration_score"]["grade"] == "E"
    [gardee] = configurations.kept(db, db.query(models.NetworkDevice).one())
    assert [s for s in cas["secrets"] if s in configurations.text_of(gardee)] == []


def test_une_configuration_refusee_est_dite_par_le_scan(banc, db):
    banc.declarer(read_configuration=True)
    approuver_directement(db)
    lire_configuration(banc, db, reponse="Unknown action 0\r\nfw-siege # ")
    executer(banc, banc.file.scans[-1])
    manque = db.query(models.Finding).filter_by(plugin_id="network_device.audit_incomplete").one()
    assert "The configuration was not read" in manque.description

    lire_configuration(banc, db, compteur=2)
    lire_configuration(banc, db, reponse="Unknown action 0\r\nfw-siege # ")
    executer(banc, banc.file.scans[-1])
    db.expire_all()
    manque = db.query(models.Finding).filter_by(plugin_id="network_device.audit_incomplete", job_id=banc.file.scans[-1]).one()
    assert "could not be read the last time: the one checked is from" in manque.description


def test_les_dix_dernieres_configurations_sont_gardees(banc, db):
    banc.declarer(read_configuration=True)
    device, now = db.query(models.NetworkDevice).one(), datetime.now(timezone.utc)
    for i in range(13):
        configurations.keep(db, device, Platform.FORTIOS, "7.4.8", Configuration(f"config a\nset b {i}", 0), now)
        db.commit()

    gardees = configurations.kept(db, device)
    assert [configurations.text_of(c)[-2:].strip() for c in gardees] == [str(i) for i in range(12, 2, -1)]


def test_seul_un_administrateur_lit_les_configurations_et_en_decide(banc, db):
    device = banc.declarer(read_configuration=True).json()
    approuver_directement(db)
    lire_configuration(banc, db)
    [une] = configurations_de(banc).json()
    url = f"/assets/devices/{device['id']}/configurations"

    for role in ("analyst", "viewer"):
        banc.role["role"] = role
        for adresse in (url, f"{url}/{une['id']}", f"{url}/{une['id']}/changes?since={une['id']}"):
            assert banc.api.get(adresse).status_code == 403
    banc.role["role"] = "analyst"
    assert banc.declarer(read_configuration=False).status_code == 403
    assert banc.declarer(kind="router").json()["read_configuration"] is True  # le reste lui est permis
    assert banc.declarer(read_configuration=True).status_code == 200

    banc.role["role"] = "admin"
    assert banc.declarer(read_configuration=False).json()["read_configuration"] is False
    assert banc.api.get(f"{url}/999").status_code == 404
    assert banc.api.get(f"{url}/{une['id']}/changes?since=999").status_code == 404


def test_un_refus_de_configuration_garde_la_version(banc, db):
    banc.declarer(read_configuration=True)
    approuver_directement(db)
    lire_configuration(banc, db, reponse="Unknown action 0\r\nfw-siege # ")

    lu = banc.lire()
    assert (lu["check"]["outcome"], lu["identity"]["version"]) == ("connected", "7.4.8")
    assert "the device refused the command" in lu["check"]["configuration_problem"]
    assert configurations_de(banc).json() == []


def rendre(banc, db, **rapport):
    """Ce que renverrait une sonde, écrit à la main."""
    banc.tester(banc.lire()["id"])
    test = banc.client_sonde.next_device_check()
    return test, {"check_id": test.check_id, "outcome": "connected", "host_key": EMPREINTE.to_dict(),
                  "identity": {"platform": "fortios", "version": "7.4.8"}, **rapport}


def test_une_sonde_ancienne_ou_un_choix_retire_entre_temps(banc, db):
    banc.declarer(read_configuration=True)
    approuver_directement(db)
    finir = lambda rapport: checks.finish(db, db.query(models.DeviceCheck).one(), rapport, datetime.now(timezone.utc))
    test, rapport = rendre(banc, db)
    assert test.read_configuration is True
    finir(rapport)
    assert "update the client's probe" in banc.lire()["check"]["configuration_problem"]

    # Masquée de nouveau à l'arrivée.
    _, rapport = rendre(banc, db, configuration={"text": "config a\n    set password fuite", "masked": 0})
    finir(rapport)
    assert "fuite" not in configurations.text_of(db.query(models.NetworkDeviceConfiguration).one())

    _, rapport = rendre(banc, db, configuration={"text": "config b", "masked": 0})
    db.query(models.NetworkDevice).update({"read_configuration": False})
    db.commit()
    db.expire_all()
    finir(rapport)
    assert db.query(models.NetworkDeviceConfiguration).count() == 1


def test_une_cle_de_plateforme_changee_est_dite(banc, db, monkeypatch):
    device = banc.declarer(read_configuration=True).json()
    ligne = db.query(models.NetworkDevice).one()
    configurations.keep(db, ligne, Platform.FORTIOS, "7.4.8", Configuration("config a", 0), datetime.now(timezone.utc))
    db.commit()
    [une] = configurations_de(banc).json()
    monkeypatch.setattr(settings, "SECRET_KEY", "une-autre-cle-de-plus-de-32-caracteres")

    reponse = banc.api.get(f"/assets/devices/{device['id']}/configurations/{une['id']}")
    assert reponse.status_code == 409 and "SECRET_KEY changed" in reponse.json()["detail"]
    # La lecture suivante, au même contenu, la répare.
    configurations.keep(db, ligne, Platform.FORTIOS, "7.4.8", Configuration("config a", 0), datetime.now(timezone.utc))
    assert configurations.text_of(db.query(models.NetworkDeviceConfiguration).one()) == "config a"


def test_une_lecture_de_configuration_a_plus_de_temps(banc, db):
    banc.declarer(read_configuration=True)
    device = db.query(models.NetworkDevice).one()
    debut = datetime.now(timezone.utc)
    db.add(models.DeviceCheck(workspace_id=1, device_id=device.id, status="running", started_at=debut))
    db.commit()

    assert checks.latest_check(db, device, debut + timedelta(seconds=400)).status == "running"
    assert checks.latest_check(db, device, debut + timedelta(seconds=460)).outcome == "no_answer"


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
    ({"vendor": "inconnu"}, 422), ({"ssh_port": 0}, 422),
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


# ── Sophos Firewall, par son API ────────────────────────────────────────────

def test_un_pare_feu_sophos_de_l_approbation_a_la_configuration(banc, db, tmp_path):
    certificat = Certificat(tmp_path)
    reglages = {"AdminSettings": "<AdminSettings><HostnameSettings><HostName>fw-siege</HostName></HostnameSettings><LoginSecurity>"
                                 "<LogoutSession>10</LogoutSession></LoginSecurity></AdminSettings>",
                "SNMPCommunity": "<SNMPCommunity><Name>fuite</Name></SNMPCommunity>"}
    with SophosApi(certificat, reglages) as fw:
        device = banc.declarer(vendor="sophos", ssh_port=fw.port, read_configuration=True).json()
        assert device["api"] is True
        banc.tester(device["id"])
        banc.sonde()
        vu = banc.lire()
        assert (vu["check"]["outcome"], vu["check"]["host_key"]) == ("host_key_unknown", certificat.empreinte.to_dict())
        assert fw.recues == []

        assert banc.approuver(device["id"], certificat.empreinte.fingerprint).status_code == 200
        banc.tester(device["id"])
        banc.sonde()

    lu = banc.lire()
    assert (lu["check"]["outcome"], lu["identity"]["version"], lu["identity"]["hostname"]) == ("connected", "22.0.x", "fw-siege")
    assert len(configurations_de(banc).json()) == 1 and "fuite" not in configurations_de(banc).text
    assert {r["secret"] for r in fw.recues} == {"bon-mdp"}

    # Passer en SSH change ce qui identifie l'équipement : à approuver de nouveau.
    ssh = banc.declarer(vendor="sophos", ssh_port=22).json()
    assert (ssh["api"], ssh["host_key"], ssh["identity"]) == (False, None, None)


def test_changer_de_type_au_meme_port_oublie_le_certificat(banc, db):
    banc.declarer(vendor="sophos", ssh_port=4444)
    approuver_directement(db)
    assert banc.declarer(vendor="sophos", ssh_port=4444).json()["host_key"]
    assert banc.declarer(vendor="sophos", ssh_port=4444, kind="switch").json()["host_key"] is None
