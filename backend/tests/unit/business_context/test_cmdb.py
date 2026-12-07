"""Import d'une CMDB : lecture des exports CSV et Excel (GLPI, ServiceNow,
tableur), colonnes devinées, valeurs comprises en français et en anglais,
et rapprochement avec les cibles et appareils connus."""

import io

import pytest
from openpyxl import Workbook

from app.business_context.cmdb import (
    ASCENDING,
    DESCENDING,
    MAX_ROWS,
    Candidate,
    CmdbFileError,
    CmdbRecord,
    Table,
    check_mapping,
    device_keys,
    guess_mapping,
    guess_scale,
    match,
    parse_addresses,
    parse_criticality,
    parse_environment,
    parse_exposure,
    parse_records,
    read_table,
    record_keys,
    target_keys,
)
from app.business_context.domain import Environment, Exposure, Subject, SubjectKind


def xlsx(*rows):
    workbook = Workbook()
    for row in rows:
        workbook.active.append(list(row))
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


# ── Lecture des fichiers ──────────────────────────────────────────────────────

def test_un_export_glpi_en_point_virgule_et_windows_1252_est_lu():
    contenu = "Nom;Criticité;Adresse IP\nSRV-DC01;Très haute;10.0.0.10\n".encode("cp1252")

    table = read_table("glpi.csv", contenu)

    assert table == Table(("Nom", "Criticité", "Adresse IP"), (("SRV-DC01", "Très haute", "10.0.0.10"),))


def test_un_csv_utf8_avec_bom_et_lignes_vides_est_lu():
    contenu = "﻿name,ip\n\n,\nerp,10.0.0.5\n".encode("utf-8")

    assert read_table("x.csv", contenu).rows == (("erp", "10.0.0.5"),)


def test_les_lignes_courtes_sont_completees_et_les_longues_coupees():
    table = read_table("x.csv", b"a,b\n1\n2,3,4\n")

    assert table.rows == (("1", ""), ("2", "3"))


def test_un_en_tete_vide_prend_un_nom_de_colonne():
    assert read_table("x.csv", b"name,,ip\nerp,x,10.0.0.5\n").headers == ("name", "Column 2", "ip")


def test_la_premiere_feuille_d_un_excel_est_lue_et_les_nombres_restent_entiers():
    table = read_table("cmdb.xlsx", xlsx(["Name", "Criticality"], ["ERP", 4.0], [None, None], ["Paie", 3]))

    assert table == Table(("Name", "Criticality"), (("ERP", "4"), ("Paie", "3")))


def test_un_excel_est_reconnu_meme_mal_nomme():
    assert read_table("export.csv", xlsx(["Name"], ["ERP"])).rows == (("ERP",),)


@pytest.mark.parametrize(
    ("nom", "contenu", "message"),
    [
        ("x.csv", b"", "empty"),
        ("x.csv", b"   \n", "empty"),
        ("x.xls", b"\xd0\xcf\x11\xe0 old excel", ".xls"),
        ("x.xlsx", b"PK\x03\x04 broken", "cannot be read"),
        ("x.csv", b"a" * (5 * 1024 * 1024 + 1), "larger than 5 MB"),
        ("x.csv", ("name\n" + "x\n" * (MAX_ROWS + 1)).encode(), "more than"),
    ],
)
def test_un_fichier_illisible_est_refuse_avec_une_raison(nom, contenu, message):
    with pytest.raises(CmdbFileError, match=message):
        read_table(nom, contenu)


# ── Colonnes devinées ─────────────────────────────────────────────────────────

def test_les_colonnes_d_un_export_glpi_sont_reconnues():
    entetes = ("Nom", "Entité", "Statut", "Numéro de série", "Système d'exploitation - Nom", "Réseau - Adresse IP",
               "Criticité", "Technicien en charge", "Environnement")

    assert guess_mapping(entetes) == {
        "name": 0, "address": 5, "serial": 3, "criticality": 6, "environment": 8, "exposure": None,
        "business_service": None, "owner": 7,
    }


def test_les_colonnes_d_un_export_servicenow_sont_reconnues():
    entetes = ("name", "ip_address", "serial_number", "business_criticality", "used_for", "managed_by", "u_application")

    assert guess_mapping(entetes) == {
        "name": 0, "address": 1, "serial": 2, "criticality": 3, "environment": 4, "exposure": None,
        "business_service": 6, "owner": 5,
    }


def test_une_colonne_ne_sert_qu_une_fois():
    assert guess_mapping(("Name", "Name"))["name"] == 0


def test_un_en_tete_exact_l_emporte_sur_la_fin_d_un_autre():
    colonnes = guess_mapping(("Service name",))

    assert (colonnes["business_service"], colonnes["name"]) == (0, None)


def test_seuls_les_derniers_mots_entiers_d_un_en_tete_comptent():
    assert guess_mapping(("Username", "Élément - Name"))["name"] == 1


def test_la_correspondance_choisie_doit_designer_des_colonnes_du_fichier():
    assert check_mapping({"address": 1, "inconnu": 3}, 2)["address"] == 1
    for mauvaise in ({"name": 2}, {"name": -1}, {"name": "0"}, {"name": True}):
        with pytest.raises(CmdbFileError, match="not in the file"):
            check_mapping(mauvaise, 2)
    with pytest.raises(CmdbFileError, match="name, the IP address or the serial"):
        check_mapping({"criticality": 0}, 2)
    assert check_mapping({"serial": 0}, 2)["serial"] == 0


# ── Valeurs ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("valeur", "echelle", "criticite"),
    [
        ("5", ASCENDING, 5), ("1", ASCENDING, 1), ("4.0", ASCENDING, 4), ("1", DESCENDING, 5), ("4", DESCENDING, 2),
        ("Très haute", ASCENDING, 5), ("Very high", ASCENDING, 5), ("Haute", ASCENDING, 4), ("high", ASCENDING, 4),
        ("Moyenne", ASCENDING, 3), ("Faible", ASCENDING, 2), ("Très basse", ASCENDING, 1), ("Vital", ASCENDING, 5),
        ("Critique", ASCENDING, 5), ("1 - most critical", ASCENDING, 5), ("2 - somewhat critical", ASCENDING, 4),
        ("3 - less critical", ASCENDING, 3), ("4 - not critical", ASCENDING, 2), ("3 - Moyenne", DESCENDING, 3),
        ("", ASCENDING, None), ("9", ASCENDING, None), ("P1", ASCENDING, None), ("bientôt", ASCENDING, None),
    ],
)
def test_la_criticite_se_lit_en_chiffres_et_en_mots(valeur, echelle, criticite):
    assert parse_criticality(valeur, echelle) == criticite


def test_l_echelle_inversee_de_servicenow_est_reconnue():
    assert guess_scale(["", "2 - somewhat critical"]) == DESCENDING
    assert guess_scale(["1", "5", "haute"]) == ASCENDING


@pytest.mark.parametrize(
    ("valeur", "environnement"),
    [("Production", Environment.PRODUCTION), ("PRD", Environment.PRODUCTION), ("Préproduction", Environment.STAGING),
     ("Recette", Environment.STAGING), ("UAT", Environment.STAGING), ("Développement", Environment.TEST),
     ("Test", Environment.TEST), ("", None), ("bureautique", None)],
)
def test_l_environnement_se_lit_en_francais_et_en_anglais(valeur, environnement):
    assert parse_environment(valeur) is environnement


@pytest.mark.parametrize(
    ("valeur", "exposition"),
    [("DMZ", Exposure.INTERNET), ("Exposé Internet", Exposure.INTERNET), ("LAN", Exposure.INTERNAL),
     ("Interne", Exposure.INTERNAL), ("Isolé", Exposure.ISOLATED), ("OT / SCADA", Exposure.ISOLATED), ("", None),
     ("bâtiment B", None)],
)
def test_l_exposition_se_lit_en_francais_et_en_anglais(valeur, exposition):
    assert parse_exposure(valeur) is exposition


def test_toutes_les_adresses_ip_d_une_cellule_sont_lues():
    assert parse_addresses("10.0.0.5, 10.0.0.6\n[fe80::1] 10.0.0.5 nope 300.1.1.1") == ("10.0.0.5", "10.0.0.6", "fe80::1")


def test_chaque_ligne_devient_un_element_avec_ses_problemes():
    table = Table(
        ("Nom", "IP", "Criticité", "Env", "Expo", "Service", "Resp"),
        (
            ("SRV-ERP", "10.0.0.5", "Haute", "Prod", "LAN", "ERP", "DAF"),
            ("", "", "Haute", "", "", "", ""),
            ("10.0.0.9", "", "bizarre", "jamais", "ailleurs", "", ""),
        ),
    )

    lu = parse_records(table, guess_mapping(table.headers) | {"exposure": 4, "owner": 6}, ASCENDING)

    assert lu.records == (
        CmdbRecord(row=1, name="SRV-ERP", addresses=("10.0.0.5",), criticality=4, environment=Environment.PRODUCTION,
                   exposure=Exposure.INTERNAL, business_service="ERP", owner="DAF"),
        CmdbRecord(row=3, name="10.0.0.9", addresses=("10.0.0.9",), problems=(
            'Criticality "bizarre" not understood.', 'Environment "jamais" not understood.',
            'Exposure "ailleurs" not understood.',
        )),
    )
    assert lu.skipped == ("Row 2: no name, IP address or serial number.",)


# ── Rapprochement ─────────────────────────────────────────────────────────────

CIBLE_IP = Subject(SubjectKind.TARGET, 1)
CIBLE_NOM = Subject(SubjectKind.TARGET, 2)
APPAREIL = Subject(SubjectKind.DEVICE, 3)


def candidats():
    return [
        Candidate(CIBLE_IP, frozenset(target_keys("https://10.0.0.5:8443/login"))),
        Candidate(CIBLE_NOM, frozenset(target_keys("srv-dc01.corp.local"))),
        Candidate(APPAREIL, frozenset(device_keys("PC-COMPTA", "SN-42"))),
    ]


def test_une_ip_un_nom_court_ou_un_numero_de_serie_reconnaissent_un_sujet():
    elements = [
        CmdbRecord(row=1, name="erp", addresses=("10.0.0.5",)),
        CmdbRecord(row=2, name="SRV-DC01"),
        CmdbRecord(row=3, name="poste", serial="sn-42"),
        CmdbRecord(row=4, name="jamais-scanne", addresses=("10.9.9.9",)),
    ]

    correspondances = match(elements, candidats())

    assert correspondances.by_record == {0: (CIBLE_IP,), 1: (CIBLE_NOM,), 2: (APPAREIL,)}


def test_un_nom_court_partage_par_deux_elements_ne_reconnait_rien():
    elements = [CmdbRecord(row=1, name="srv-dc01.site-a.local"), CmdbRecord(row=2, name="srv-dc01.site-b.local")]

    assert match(elements, candidats()).by_subject == {}


def test_le_nom_complet_reconnait_meme_quand_le_nom_court_est_partage():
    elements = [CmdbRecord(row=1, name="srv-dc01.corp.local"), CmdbRecord(row=2, name="srv-dc01.autre.local")]

    assert match(elements, candidats()).by_subject == {CIBLE_NOM: 0}


def test_un_sujet_revendique_deux_fois_va_a_la_cle_la_plus_sure_puis_au_plus_critique():
    par_nom = CmdbRecord(row=1, name="srv-dc01", criticality=5)
    par_ip = CmdbRecord(row=2, name="autre", addresses=("10.0.0.5",), criticality=2)
    aussi_par_ip = CmdbRecord(row=3, name="encore", addresses=("10.0.0.5",), criticality=4)
    candidat = [Candidate(CIBLE_IP, frozenset({"ip:10.0.0.5", "name:srv-dc01"}))]

    assert match([par_nom, par_ip], candidat).by_subject == {CIBLE_IP: 1}
    assert match([par_ip, aussi_par_ip], candidat).by_subject == {CIBLE_IP: 1}


def test_un_nom_qui_est_une_adresse_ne_donne_pas_de_nom_court():
    assert record_keys(CmdbRecord(row=1, name="10.0.0.5")) == set()


@pytest.mark.parametrize(
    ("cible", "cles"),
    [("10.0.0.5", {"ip:10.0.0.5"}), ("[fe80::1]:443", {"ip:fe80::1"}), ("srv-web", {"name:srv-web"}),
     ("https://Intranet.Corp.local/", {"name:intranet", "fqdn:intranet.corp.local"}), ("", set())],
)
def test_ce_qui_reconnait_une_cible(cible, cles):
    assert target_keys(cible) == cles
