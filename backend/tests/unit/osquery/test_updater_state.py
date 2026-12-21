"""
L'état du programme de mise à jour, lu dans les noms des fichiers que
osquery remonte : tout ce qui n'est pas exactement attendu est ignoré.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.osquery import keys
from app.osquery.updater import UpdaterState, read_state, without_key

MAINTENANT = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
CLE = "ab" * 32


def fichier(nom, quand=MAINTENANT):
    return {"filename": nom, "mtime": str(int(quand.timestamp()))}


def test_l_etat_complet_est_lu():
    visite, essai = MAINTENANT - timedelta(minutes=5), MAINTENANT - timedelta(days=2)

    etat = read_state([fichier(f"key_{CLE}"), fichier("check_ok_5.24.1_windows-x64", visite),
                       fichier("update_updated_5.24.1_windows-x64", essai)], MAINTENANT)

    assert etat == UpdaterState(keys.digest(CLE), "windows-x64", "ok", visite, "updated", "5.24.1", essai)


def test_un_dossier_vide_dit_que_le_programme_n_est_pas_la():
    assert read_state([], MAINTENANT) == UpdaterState()


@pytest.mark.parametrize("nom", [
    "key_court", f"key_{CLE}x", f"KEY_{CLE}", "check_ok_5.24.1_amiga", "check_pirate_5.24.1_macos", "check_ok_5.24_macos",
    "update_updated_5.24.1_macos.bak", "update_<script>_5.24.1_macos", "update_install_unknown_macos", "", "autre",
])
def test_un_nom_inattendu_est_ignore(nom):
    assert read_state([fichier(nom)], MAINTENANT) == UpdaterState()


@pytest.mark.parametrize("mtime", [None, "", "hier", "9" * 30, str(int((MAINTENANT + timedelta(days=400)).timestamp()))])
def test_une_date_impossible_devient_maintenant(mtime):
    etat = read_state([{"filename": "check_ok_5.24.1_macos", "mtime": mtime}], MAINTENANT)

    assert etat.checked_at == MAINTENANT


def test_la_cle_est_retiree_de_ce_qui_est_garde():
    visite = fichier("check_ok_5.24.1_macos")

    assert without_key([fichier(f"key_{CLE}"), fichier("key_abimee"), visite]) == [visite]
