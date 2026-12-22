"""La sonde prend les tests de connexion, même pendant un scan, et jamais
hors de son périmètre."""
import asyncio

import pytest

from app.network_devices.assignment import DeviceCheckAssignment, DeviceCheckReport
from app.network_devices.domain import Outcome
from app.probe_agent.agent import ProbeAgent, ReportOutbox
from app.probe_agent.platform import JobGone, PlatformUnavailable, ProbeRejected
from app.probe_agent.reference import RemoteReferenceData
from app.scan_jobs.assignment import ScanAssignment
from app.scanner.target import ScanType
from tests.fakes import FakePlatform, finding


def essai(check_id=1, host="10.0.0.1", allowlist="10.0.0.0/8"):
    return DeviceCheckAssignment(check_id, 1, host, 22, allowlist)


class Sonde:
    def __init__(self, tmp_path, jobs=(), local=None, duree_du_scan=0.0):
        self.platform = FakePlatform(jobs)
        self.testes = []

        class Executor:
            ai_analysis = False

            async def execute(self, assignment, resources, progress):
                await asyncio.sleep(duree_du_scan)
                return [finding("XSS")]

        def tester(assignment):
            self.testes.append(assignment.host)
            return DeviceCheckReport(assignment.check_id, Outcome.CONNECTED)

        self.agent = ProbeAgent(self.platform, RemoteReferenceData(self.platform, tmp_path / "ref"),
                                lambda allowlist, stop: {ScanType.INTERNAL: Executor()}, ReportOutbox(tmp_path / "outbox"),
                                local, wait_seconds=0, check_device=tester, check_poll_seconds=0.02)

    def tour(self):
        return asyncio.run(self.agent.run_once())

    @property
    def resultats(self):
        return [(r.check_id, r.outcome) for r in self.platform.device_reports]


def scan():
    return ScanAssignment(job_id=20, workspace_id=1, target="10.0.0.5", scan_type="internal", allowlist="10.0.0.0/8")


def test_un_test_est_execute_et_son_resultat_envoye(tmp_path):
    s = Sonde(tmp_path, [essai()])

    assert s.tour() is True
    assert (s.testes, s.resultats) == (["10.0.0.1"], [(1, Outcome.CONNECTED)])


@pytest.mark.parametrize("assignment, local", [
    (essai(allowlist=None), None), (essai(allowlist="192.168.0.0/16"), None), (essai(allowlist="*"), "192.168.0.0/16"),
], ids=["sans allowlist", "hors allowlist du client", "hors périmètre local"])
def test_hors_perimetre_la_sonde_ne_se_connecte_pas(tmp_path, assignment, local):
    s = Sonde(tmp_path, [assignment], local)

    s.tour()

    assert (s.testes, s.resultats) == ([], [(1, Outcome.OUT_OF_SCOPE)])


def test_un_test_demande_pendant_un_scan_n_attend_pas_sa_fin(tmp_path):
    s = Sonde(tmp_path, [scan()], duree_du_scan=0.3)
    s.platform.device_checks = [essai(1), essai(2, "10.0.0.2")]

    s.tour()

    assert s.resultats == [(1, Outcome.CONNECTED), (2, Outcome.CONNECTED)]
    assert [r.failure for r in s.platform.reports] == [None]


@pytest.mark.parametrize("panne", [PlatformUnavailable("coupure"), ProbeRejected("révoquée"), RuntimeError("bug")])
def test_une_panne_du_service_des_tests_ne_touche_pas_le_scan(tmp_path, panne):
    s = Sonde(tmp_path, [scan()], duree_du_scan=0.1)
    s.platform.fail["next_device_check"] = [panne]

    s.tour()

    assert [r.failure for r in s.platform.reports] == [None]


@pytest.mark.parametrize("panne", [JobGone("fini"), PlatformUnavailable("coupure")])
def test_un_resultat_refuse_n_arrete_pas_la_sonde(tmp_path, panne):
    s = Sonde(tmp_path, [essai()])
    s.platform.fail["device_check_report"] = [panne]

    assert s.tour() is True
