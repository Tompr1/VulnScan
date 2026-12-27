"""Vocabulaire des équipements réseau : cibles admises, empreintes, messages."""
import pytest

from app.network_devices.assignment import DeviceCheckAssignment, DeviceCheckReport
from app.network_devices.domain import HostKey, Outcome, device_host
from app.scanner.target import InvalidTargetError
from tests.fakes import credential

CLE = HostKey("ssh-ed25519", "SHA256:" + "a" * 43)


@pytest.mark.parametrize("cible, hote", [
    ("192.168.1.99", "192.168.1.99"), (" fw.corp.local ", "fw.corp.local"), ("https://10.0.0.1:8443/login", "10.0.0.1"),
    ("fe80::1", "fe80::1"),
])
def test_une_machine_seule_est_admise(cible, hote):
    assert device_host(cible) == hote


@pytest.mark.parametrize("cible", ["10.0.0.0/24", "10.0.0.1,10.0.0.2", "10.0.0.1 10.0.0.2", "", "https://"])
def test_une_plage_ou_une_liste_est_refusee(cible):
    with pytest.raises(InvalidTargetError):
        device_host(cible)


def test_l_empreinte_est_celle_d_openssh():
    # ssh-keygen -lf affiche le SHA-256 en base64 sans remplissage.
    assert HostKey.of("ssh-ed25519", b"abc").fingerprint == "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"


@pytest.mark.parametrize("type_, empreinte", [("ssh-ed25519", "MD5:aa"), ("<script>", CLE.fingerprint), ("", "")])
def test_une_empreinte_malformee_est_refusee(type_, empreinte):
    with pytest.raises(ValueError):
        HostKey(type_, empreinte)


def test_l_affectation_fait_l_aller_retour_et_ne_montre_pas_le_secret():
    avant = DeviceCheckAssignment(3, 1, "10.0.0.1", 22, "10.0.0.0/8", CLE, credential(7))

    assert DeviceCheckAssignment.from_dict(avant.to_dict()) == avant
    assert credential(7).secret not in repr(avant)


def test_le_texte_d_un_equipement_est_nettoye_et_coupe():
    recu = DeviceCheckReport.from_dict({"check_id": 1, "outcome": "error", "detail": "a\x1b[31m\n" + "b" * 9000,
                                        "server_banner": "SSH\x00-2.0"})

    assert recu.detail.startswith("a[31mb") and len(recu.detail) <= 500
    assert recu.server_banner == "SSH-2.0"
    with pytest.raises(ValueError):
        DeviceCheckReport.from_dict({"check_id": 1, "outcome": "inconnu"})
    assert Outcome.HOST_KEY_CHANGED.awaits_approval and not Outcome.CONNECTED.awaits_approval
