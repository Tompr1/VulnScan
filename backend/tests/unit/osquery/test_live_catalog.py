"""
Le catalogue des requêtes validées : chacune est acceptée par le schéma
d'osquery pour chaque système annoncé, aucune ne lit une table sensible ni
les arguments des programmes, et la valeur saisie ne change jamais le SQL.
"""
import sqlite3

import pytest

from app.osquery import collection
from app.osquery.live import catalog
from app.osquery.live.catalog import ADDRESS, PATH, VALUE, InvalidValue, Parameter, checked_value
from app.osquery.live.sensitive import SENSITIVE_TABLES
from app.osquery.live.sql import supported_systems

EXEMPLE = {catalog.TEXT: "openssl", PATH: "/usr/bin/ssh", ADDRESS: "203.0.113.7"}
CAS = [(q, systeme) for q in catalog.QUERIES for systeme in q.sql]


def instructions(requete, valeur=None):
    return requete.statements(valeur or (EXEMPLE[requete.parameter.kind] if requete.parameter else None))


@pytest.mark.parametrize("requete, systeme", CAS, ids=[f"{q.id}-{s}" for q, s in CAS])
def test_chaque_requete_est_valide_pour_chaque_systeme_annonce(requete, systeme):
    assert systeme in supported_systems(instructions(requete)[systeme])


@pytest.mark.parametrize("requete, systeme", CAS, ids=[f"{q.id}-{s}" for q, s in CAS])
def test_aucune_requete_ne_lit_les_arguments_des_programmes(requete, systeme):
    # Un mot de passe y est souvent écrit en clair.
    assert "cmdline" not in requete.sql[systeme] and "command" not in requete.sql[systeme]


def test_les_identifiants_sont_uniques_et_la_valeur_n_est_attendue_que_si_elle_sert():
    assert len(catalog.BY_ID) == len(catalog.QUERIES)
    for requete in catalog.QUERIES:
        assert {VALUE in sql for sql in requete.sql.values()} == {requete.parameter is not None}, requete.id


@pytest.mark.parametrize("valeur", ["' OR 1=1 --", "x'); DROP TABLE users; --", "a''b", "{value}", "\\", "%"])
def test_la_valeur_saisie_reste_une_simple_chaine(valeur):
    requete = catalog.LiveQuery("t", "t", "", "", {"linux": f"SELECT {VALUE} AS v"}, Parameter("Nom"))

    lignes = sqlite3.connect(":memory:").execute(requete.statements(valeur)["linux"]).fetchall()

    assert lignes == [(valeur,)]


@pytest.mark.parametrize("parametre, valeur", [
    (Parameter("Nom"), ""), (Parameter("Nom"), None), (Parameter("Nom"), "   "), (Parameter("Nom"), "a" * 101),
    (Parameter("Nom"), "a\nb"), (Parameter("Nom"), "a\x00"), (Parameter("Chemin", PATH), "/" + "a" * 400),
    (Parameter("IP", ADDRESS), "pas-une-ip"), (Parameter("IP", ADDRESS), "10.0.0.0/8"),
])
def test_une_valeur_vide_trop_longue_ou_du_mauvais_type_est_refusee(parametre, valeur):
    with pytest.raises(InvalidValue):
        checked_value(parametre, valeur)


def test_une_adresse_est_mise_dans_la_forme_qu_osquery_utilise():
    assert checked_value(Parameter("IP", ADDRESS), " 2001:DB8:0:0::1 ") == "2001:db8::1"


def test_la_collecte_reguliere_n_utilise_aucune_table_desactivee_dans_l_agent():
    # Sinon l'inventaire s'arrêterait en silence avec le nouvel installateur.
    config = collection.agent_config(True, 3600)
    texte = str(config).lower()

    assert [t for t in SENSITIVE_TABLES if f"from {t}" in texte or f"join {t}" in texte] == []
    assert "from programs" in texte  # garde-fou : on lit bien les requêtes
