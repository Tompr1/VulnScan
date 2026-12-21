"""
Une machine, un appareil : le même ordinateur vu par osquery et par Intune se
reconnaît à son numéro de série (décision pure, sans base).
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.inventory.merging import SourceRecord, merged_into, serial_key

HIER = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
AUJOURDHUI = HIER + timedelta(days=1)


def fiche(id, source, plateforme="windows", serie="5CG1234XYZ", vu=HIER):
    return SourceRecord(id, source, plateforme, serie, vu)


@pytest.mark.parametrize("plateforme", ["windows", "macos", "linux"])
def test_sur_un_ordinateur_osquery_l_emporte_meme_vu_moins_recemment(plateforme):
    assert merged_into([fiche(1, "intune", plateforme, vu=AUJOURDHUI), fiche(2, "osquery", plateforme)]) == {1: 2}


@pytest.mark.parametrize("plateforme", ["ios", "android"])
def test_sur_un_telephone_intune_l_emporte(plateforme):
    assert merged_into([fiche(1, "intune", plateforme), fiche(2, "osquery", plateforme)]) == {2: 1}


def test_le_numero_de_serie_se_compare_sans_casse_ni_espaces():
    assert merged_into([fiche(1, "intune", serie=" 5cg1234xyz "), fiche(2, "osquery")]) == {1: 2}


def test_deux_fiches_de_la_meme_source_restent_deux_appareils():
    assert merged_into([fiche(1, "intune"), fiche(2, "intune")]) == {}


def test_deux_agents_de_meme_serie_la_fiche_intune_rejoint_le_plus_recent():
    assert merged_into([fiche(1, "intune"), fiche(2, "osquery", vu=AUJOURDHUI), fiche(3, "osquery")]) == {1: 2}


def test_un_double_demarrage_compte_deux_systemes():
    assert merged_into([fiche(1, "intune", "windows"), fiche(2, "osquery", "linux")]) == {}


@pytest.mark.parametrize("serie", [None, "", "0", "0000000000", "To Be Filled By O.E.M.", "Default  string", "None", "N/A", "--- ---"])
def test_un_faux_numero_de_serie_ne_fusionne_rien(serie):
    assert serial_key(serie) is None
    assert merged_into([fiche(1, "intune", serie=serie), fiche(2, "osquery", serie=serie)]) == {}


def test_une_date_sans_fuseau_relue_de_sqlite_se_compare():
    fiches = [fiche(1, "intune"), fiche(2, "osquery", vu=HIER.replace(tzinfo=None)), fiche(3, "osquery", vu=None)]

    assert merged_into(fiches) == {1: 2}
