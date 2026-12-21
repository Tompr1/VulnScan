"""
Versions des agents osquery : comparaison avec la version choisie par le
client, et lecture de la dernière version publiée par osquery.
"""
import pytest

from app.osquery.packages import VERSIONS
from app.osquery.updates import Release, agent_state, count_states, read_release, version_key


@pytest.mark.parametrize("installee, etat", [
    ("5.24.1", "up_to_date"), ("5.23.1", "outdated"), ("5.9.1", "outdated"), ("4.99.0", "outdated"),
    ("5.25.0", "ahead"), ("5.24.10", "ahead"), ("6.0.0", "ahead"),
    ("5.24.1-3-gabc123", "up_to_date"),
    (None, "unknown"), ("", "unknown"), ("inconnue", "unknown"), ("5.24", "unknown"), ("5.24.1.7", "unknown"),
])
def test_un_agent_est_compare_a_la_version_choisie(installee, etat):
    assert agent_state(installee, "5.24.1").value == etat


def test_les_versions_proposees_sont_lisibles_et_de_la_plus_recente_a_la_plus_ancienne():
    cles = [version_key(v) for v in VERSIONS]

    assert None not in cles and cles == sorted(cles, reverse=True)


def test_les_appareils_sont_comptes_par_etat():
    comptes = count_states([("5.24.1", 4), ("5.23.1", 2), ("5.22.1", 1), (None, 3)], "5.24.1")

    assert comptes == {"up_to_date": 4, "outdated": 3, "ahead": 0, "unknown": 3}


PUBLIEE = {"tag_name": "5.26.0", "prerelease": False, "draft": False, "published_at": "2027-01-15T10:00:00Z"}


def test_une_version_stable_est_lue():
    assert read_release(PUBLIEE) == Release("5.26.0", "2027-01-15T10:00:00Z")


@pytest.mark.parametrize("reponse", [
    {**PUBLIEE, "prerelease": True}, {**PUBLIEE, "draft": True}, {**PUBLIEE, "tag_name": "5.26.0-rc1"},
    {**PUBLIEE, "tag_name": "5.26.0/../../autre"}, {**PUBLIEE, "tag_name": None}, {**PUBLIEE, "tag_name": 5}, {}, [], None,
])
def test_une_preversion_ou_une_reponse_douteuse_est_ignoree(reponse):
    assert read_release(reponse) is None


@pytest.mark.parametrize("date", [None, "hier", 12])
def test_une_date_illisible_n_empeche_pas_l_annonce(date):
    assert read_release({**PUBLIEE, "published_at": date}) == Release("5.26.0", None)
