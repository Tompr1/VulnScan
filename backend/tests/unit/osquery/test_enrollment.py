"""
Règles d'inscription des appareils osquery : qui entre, et dans quel état.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.osquery import keys
from app.osquery.enrollment import EnrollmentPolicy, NodeStatus, Refusal, SecretState, admit, host_identifier

MAINTENANT = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
LIBRE = EnrollmentPolicy(require_approval=False, max_devices=10)
AVEC_APPROBATION = EnrollmentPolicy(require_approval=True, max_devices=10)


def test_un_nouvel_appareil_est_actif_quand_le_client_n_exige_pas_d_approbation():
    admission = admit(None, LIBRE, counted_devices=0)

    assert admission.status is NodeStatus.ACTIVE and admission.admitted


def test_un_nouvel_appareil_attend_quand_le_client_exige_une_approbation():
    admission = admit(None, AVEC_APPROBATION, counted_devices=0)

    assert admission.status is NodeStatus.PENDING


def test_un_appareil_deja_actif_qui_se_reinscrit_attend_de_nouveau_l_approbation():
    # Qui détient le secret peut se présenter sous un identifiant connu :
    # la confiance donnée à l'ancienne inscription ne se transmet pas.
    admission = admit(NodeStatus.ACTIVE, AVEC_APPROBATION, counted_devices=3)

    assert admission.status is NodeStatus.PENDING


def test_un_appareil_deja_actif_qui_se_reinscrit_reste_actif_sans_approbation():
    assert admit(NodeStatus.ACTIVE, LIBRE, counted_devices=3).status is NodeStatus.ACTIVE


@pytest.mark.parametrize("politique", [LIBRE, AVEC_APPROBATION])
def test_un_appareil_bloque_ne_peut_pas_se_reinscrire(politique):
    admission = admit(NodeStatus.BLOCKED, politique, counted_devices=0)

    assert not admission.admitted and admission.refusal is Refusal.BLOCKED


def test_un_nouvel_appareil_est_refuse_quand_le_client_a_atteint_sa_limite():
    admission = admit(None, EnrollmentPolicy(False, max_devices=2), counted_devices=2)

    assert admission.refusal is Refusal.TOO_MANY_DEVICES


def test_un_appareil_connu_se_reinscrit_meme_quand_la_limite_est_atteinte():
    admission = admit(NodeStatus.ACTIVE, EnrollmentPolicy(False, max_devices=2), counted_devices=2)

    assert admission.status is NodeStatus.ACTIVE


def test_la_limite_laisse_entrer_jusqu_au_dernier_appareil_autorise():
    assert admit(None, EnrollmentPolicy(False, max_devices=2), counted_devices=1).admitted


def _secrets(previous_expires_at=None) -> SecretState:
    return SecretState(keys.digest("nouveau"), keys.digest("ancien"), previous_expires_at)


def test_le_secret_courant_est_accepte():
    assert _secrets().accepts("nouveau", MAINTENANT, keys.matches)


def test_l_ancien_secret_est_accepte_pendant_le_delai_de_grace():
    secrets = _secrets(previous_expires_at=MAINTENANT + timedelta(seconds=1))

    assert secrets.accepts("ancien", MAINTENANT, keys.matches)


def test_l_ancien_secret_est_refuse_a_la_fin_du_delai_de_grace():
    secrets = _secrets(previous_expires_at=MAINTENANT)

    assert not secrets.accepts("ancien", MAINTENANT, keys.matches)


def test_l_ancien_secret_sans_delai_de_grace_est_refuse():
    assert not _secrets(previous_expires_at=None).accepts("ancien", MAINTENANT, keys.matches)


@pytest.mark.parametrize("secret", [None, "", "autre", "nouveau "])
def test_un_autre_secret_est_refuse(secret):
    assert not _secrets(MAINTENANT + timedelta(days=1)).accepts(secret, MAINTENANT, keys.matches)


def test_l_identifiant_d_hote_est_normalise_en_minuscules_sans_espaces():
    assert host_identifier("  4C4C4544-0042-3510-8051-B4C04F4A4D32 ") == "4c4c4544-0042-3510-8051-b4c04f4a4d32"


@pytest.mark.parametrize("valeur", [None, "", "   ", 42, ["uuid"], "a" * 256, "uuid\x00nul", "ligne\nnouvelle"])
def test_un_identifiant_d_hote_inutilisable_est_refuse(valeur):
    assert host_identifier(valeur) is None
