"""
Le test de connexion contre un vrai serveur SSH : le secret ne part que vers
l'hôte approuvé, et une seule fois.
"""
import io
import socket

import paramiko
import pytest

from app.network_devices.assignment import DeviceCheckAssignment
from app.network_devices.domain import HostKey, Outcome
from app.network_devices.ssh import run_check
from app.scanner.resources import ScanCredential
from tests.ssh_server import SshServer

RSA, RSA_2 = paramiko.RSAKey.generate(2048), paramiko.RSAKey.generate(2048)
ECDSA = paramiko.ECDSAKey.generate()


def empreinte(cle):
    return HostKey.of(cle.get_name(), cle.asbytes())


def essayer(serveur, approuvee=None, secret="bon-mdp", secret_type="password", passphrase=None, credential=True):
    acces = ScanCredential(1, "fw", "audit", secret_type, secret, passphrase) if credential else None
    return run_check(DeviceCheckAssignment(9, 1, "127.0.0.1", serveur.port, "*", approuvee, acces), timeout=5)


def test_sans_cle_approuvee_on_lit_l_empreinte_sans_rien_envoyer():
    with SshServer([RSA]) as serveur:
        rapport = essayer(serveur)

        assert (rapport.check_id, rapport.outcome, rapport.host_key) == (9, Outcome.HOST_KEY_UNKNOWN, empreinte(RSA))
        assert rapport.server_banner.startswith("SSH-2.0-")
        assert serveur.attempts == []


def test_sans_constructeur_connu_on_se_connecte_sans_rien_taper():
    with SshServer([RSA]) as serveur:
        rapport = essayer(serveur, empreinte(RSA))

        assert (rapport.outcome, rapport.host_key) == (Outcome.CONNECTED, empreinte(RSA))
        assert serveur.attempts == [("audit", "bon-mdp")]
        assert (serveur.shells, serveur.commands) == (1, [])
        assert (rapport.identity, serveur.console.saisies) == (None, [])


@pytest.mark.parametrize("nouvelle", [RSA_2, ECDSA], ids=["même type", "autre type"])
def test_une_cle_qui_a_change_arrete_tout_avant_l_envoi_du_secret(nouvelle):
    with SshServer([nouvelle]) as serveur:
        rapport = essayer(serveur, empreinte(RSA))

        assert (rapport.outcome, rapport.host_key) == (Outcome.HOST_KEY_CHANGED, empreinte(nouvelle))
        assert serveur.attempts == []


@pytest.mark.parametrize("approuvee", [RSA, ECDSA], ids=["rsa", "ecdsa"])
def test_un_equipement_a_plusieurs_cles_montre_celle_qui_est_approuvee(approuvee):
    with SshServer([RSA, ECDSA]) as serveur:
        assert essayer(serveur, empreinte(approuvee)).outcome is Outcome.CONNECTED


def test_un_mauvais_mot_de_passe_n_est_essaye_qu_une_fois_et_n_est_pas_repete():
    with SshServer([RSA]) as serveur:
        rapport = essayer(serveur, empreinte(RSA), secret="mauvais-mdp")

        assert rapport.outcome is Outcome.AUTH_FAILED
        assert serveur.attempts == [("audit", "mauvais-mdp")]
        assert "mauvais-mdp" not in str(rapport.to_dict())


@pytest.mark.parametrize("secret, attendu", [("bon-mdp", Outcome.CONNECTED), ("faux", Outcome.AUTH_FAILED)])
def test_un_equipement_qui_pose_la_question_lui_meme(secret, attendu):
    with SshServer([RSA], interactive=True) as serveur:
        assert essayer(serveur, empreinte(RSA), secret=secret).outcome is attendu
        assert serveur.attempts == [("interactif", secret)]


def test_un_second_facteur_est_annonce():
    with SshServer([RSA], second_factor=True) as serveur:
        rapport = essayer(serveur, empreinte(RSA))

    assert rapport.outcome is Outcome.AUTH_FAILED
    assert "second factor" in rapport.detail


@pytest.mark.parametrize("secret_type", ["ssh_key", "SSH_KEY"])
def test_connexion_par_cle_privee(secret_type):
    texte = io.StringIO()
    RSA_2.write_private_key(texte, password="phrase")
    with SshServer([RSA], public_key=RSA_2) as serveur:
        ok = essayer(serveur, empreinte(RSA), texte.getvalue(), secret_type, "phrase")
        illisible = essayer(serveur, empreinte(RSA), "pas une clé", secret_type)

        assert (ok.outcome, illisible.outcome) == (Outcome.CONNECTED, Outcome.CREDENTIAL_UNUSABLE)
        assert "pas une clé" not in illisible.detail
        assert serveur.attempts[-1] == ("audit", "clé")


def test_sans_identifiant_personne_ne_se_connecte():
    with SshServer([RSA]) as serveur:
        assert essayer(serveur, empreinte(RSA), credential=False).outcome is Outcome.CREDENTIAL_UNUSABLE
        assert serveur.attempts == []


def test_un_compte_sans_droit_de_session_est_signale():
    with SshServer([RSA], shell=False) as serveur:
        assert essayer(serveur, empreinte(RSA)).outcome is Outcome.SESSION_REFUSED


def test_un_port_ferme_et_un_nom_inconnu():
    with socket.create_server(("127.0.0.1", 0)) as libre:
        port = libre.getsockname()[1]
    ferme = run_check(DeviceCheckAssignment(1, 1, "127.0.0.1", port, "*"), timeout=2)
    inconnu = run_check(DeviceCheckAssignment(1, 1, "fw.invalid", 22, "*"), timeout=2)

    assert (ferme.outcome, inconnu.outcome) == (Outcome.UNREACHABLE, Outcome.UNREACHABLE)
    assert "closed" in ferme.detail and "resolve" in inconnu.detail


def test_un_port_muet_qui_n_est_pas_du_ssh():
    with socket.create_server(("127.0.0.1", 0)) as muet:
        rapport = run_check(DeviceCheckAssignment(1, 1, "127.0.0.1", muet.getsockname()[1], "*"), timeout=1)

    assert (rapport.outcome, rapport.host_key) == (Outcome.NOT_SSH, None)
