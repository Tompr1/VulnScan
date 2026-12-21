"""
Secrets, identifiants publics et lecture défensive de ce qu'envoie osquery.
"""
import re

from app.osquery import keys
from app.osquery.protocol import HostFacts, invalid


def test_un_identifiant_public_n_a_que_des_lettres_et_des_chiffres():
    identifiants = {keys.new_public_id() for _ in range(200)}

    assert len(identifiants) == 200
    assert all(re.fullmatch(r"[A-Za-z0-9]{22}", i) for i in identifiants)


def test_un_secret_ne_commence_jamais_par_un_tiret():
    assert not any(keys.new_secret().startswith("-") for _ in range(500))


def test_un_secret_se_compare_a_son_empreinte():
    secret = keys.new_secret()

    assert keys.matches(secret, keys.digest(secret))
    assert not keys.matches(secret + "x", keys.digest(secret))
    assert not keys.matches(secret, None) and not keys.matches(None, keys.digest(secret))


def test_les_informations_de_l_hote_sont_lues_dans_les_tables_d_osquery():
    details = {
        "system_info": {"hostname": "PC-COMPTA-01", "uuid": "4C4C4544-0042", "hardware_serial": "5CG1234XYZ"},
        "os_version": {"name": "Microsoft Windows 11 Pro", "version": "10.0.26100", "platform": "windows"},
        "osquery_info": {"version": "5.24.1"},
    }

    faits = HostFacts.of(details)

    assert faits == HostFacts("PC-COMPTA-01", "4C4C4544-0042", "5CG1234XYZ", "windows", "Microsoft Windows 11 Pro",
                              "10.0.26100", "5.24.1")


def test_des_informations_mal_formees_ne_donnent_rien_plutot_qu_une_erreur():
    faits = HostFacts.of({"system_info": ["pas", "un", "objet"], "os_version": {"name": {"imbrique": 1}, "version": True},
                          "osquery_info": None})

    assert faits == HostFacts()
    assert HostFacts.of("pas un objet") == HostFacts()


def test_une_valeur_trop_longue_est_coupee_et_les_caracteres_de_controle_retires():
    faits = HostFacts.of({"system_info": {"hostname": "pc\x00-" + "x" * 1000, "uuid": 12345}})

    assert faits.hostname == ("pc-" + "x" * 1000)[:255]
    assert faits.hardware_uuid == "12345"


def test_la_reponse_de_refus_demande_a_osquery_de_se_reinscrire():
    assert invalid("wrong_secret") == {"node_invalid": True, "error": "wrong_secret"}
