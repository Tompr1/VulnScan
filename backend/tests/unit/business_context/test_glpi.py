"""Connecteur GLPI : session, entité, colonnes de recherche, pages
d'éléments, erreurs expliquées, adresses refusées, et lecture d'un GLPI en
table de CMDB."""

import httpx
import pytest

from app.business_context import cmdb_connector
from app.business_context.cmdb_connector import ConnectorError, clean_mapping, read
from app.business_context.glpi import (
    Column,
    GlpiClient,
    GlpiError,
    GlpiSettings,
    api_url,
    cell,
    check_host,
    label_columns,
)
from tests.fakes import FakeGlpi, glpi_options

ORDINATEUR = glpi_options(
    ("Caractéristiques", {1: "Nom", 2: "ID", 5: "Numéro de série", 24: "Technicien en charge du matériel",
                          76670: "Criticité"}),
    ("Réseau", {126: "IP"}),
    ("Système d'exploitation", {45: "Nom"}),
)
RESEAU = glpi_options(("Caractéristiques", {1: "Nom", 2: "ID", 5: "Numéro de série", 76671: "Criticité"}),
                      ("Réseau", {126: "IP"}))
DC = {1: "SRV-DC01", 2: 12, 5: "SN1", 24: "jdupont", 76670: "Très haute", 126: "10.0.0.10$#$3$$##$$fe80::1$#$4",
      45: "Windows Server"}
SWITCH = {1: "SW-CORE", 2: 7, 5: "SN9", 76671: "Haute", 126: ["10.0.0.254"]}


def glpi(**changes):
    return FakeGlpi(options={"Computer": ORDINATEUR, "NetworkEquipment": RESEAU},
                    items={"Computer": [DC], "NetworkEquipment": [SWITCH]}, **changes)


def resolu(*adresses):
    return lambda host, port: [(2, 1, 6, "", (a, 0)) for a in adresses]


# ── Adresse ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("saisie", "url"),
    [
        ("glpi.client.fr", "https://glpi.client.fr/apirest.php"),
        ("https://glpi.client.fr/", "https://glpi.client.fr/apirest.php"),
        ("http://10.0.0.8/glpi", "http://10.0.0.8/glpi/apirest.php"),
        ("https://x.fr/glpi/apirest.php/initSession?a=1", "https://x.fr/glpi/apirest.php"),
    ],
)
def test_l_adresse_de_l_api_se_deduit_de_ce_qui_est_saisi(saisie, url):
    assert api_url(saisie) == url


@pytest.mark.parametrize("saisie", ["", "ftp://glpi.fr", "https://"])
def test_une_adresse_qui_n_est_pas_web_est_refusee(saisie):
    with pytest.raises(GlpiError, match="address of GLPI"):
        api_url(saisie)


@pytest.mark.parametrize("adresse", ["127.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0", "fe80::1%eth0"])
def test_une_adresse_de_la_plateforme_elle_meme_est_refusee(adresse):
    with pytest.raises(GlpiError, match="does not call"):
        check_host("https://glpi.client.fr/apirest.php", resolu("10.0.0.8", adresse))


def test_un_glpi_sur_le_reseau_prive_du_client_est_permis():
    check_host("https://glpi.client.fr/apirest.php", resolu("10.0.0.8", "192.168.1.2"))


def test_un_nom_qui_ne_se_resout_pas_est_explique():
    def introuvable(host, port):
        raise OSError("nope")

    with pytest.raises(GlpiError, match="does not resolve"):
        check_host("https://glpi.inconnu/apirest.php", introuvable)


def test_aucun_appel_n_est_fait_vers_une_adresse_refusee():
    faux = glpi()
    client = GlpiClient(GlpiSettings(FakeGlpi.URL, FakeGlpi.USER_TOKEN),
                        http=httpx.Client(transport=httpx.MockTransport(faux)), resolve=resolu("127.0.0.1"))

    with pytest.raises(GlpiError):
        with client:
            pass
    assert faux.requests == []


# ── Session ───────────────────────────────────────────────────────────────────

def test_la_session_s_ouvre_avec_les_jetons_se_limite_a_l_entite_et_se_ferme():
    faux = glpi(app_token_required=True)

    with faux.client(app_token=FakeGlpi.APP_TOKEN, entity_id=4) as client:
        client.columns("Computer")

    assert faux.entity == {"entities_id": 4, "is_recursive": True}
    assert faux.killed
    assert all(r.headers["App-Token"] == FakeGlpi.APP_TOKEN for r in faux.requests)


def test_l_entite_racine_d_id_0_est_bien_choisie():
    faux = glpi()

    with faux.client(entity_id=0):
        pass

    assert faux.entity == {"entities_id": 0, "is_recursive": True}


def test_sans_entite_la_session_garde_celles_de_l_utilisateur():
    faux = glpi()

    with faux.client():
        pass

    assert faux.entity is None


@pytest.mark.parametrize(
    ("changement", "erreurs", "message"),
    [
        ({"user_token": "faux"}, {}, "refused the user token"),
        ({"app_token": "faux"}, {}, "refused the App-Token"),
        ({}, {"initSession": (400, ["ERROR_NOT_ALLOWED_IP", "x"])}, "IP range of the API client"),
        ({}, {"initSession": (404, "<html>")}, "No GLPI API at this address"),
        ({}, {"initSession": (500, {"secret": "do not repeat"})}, "GLPI answered HTTP 500."),
        ({}, {"initSession": (400, ["proxy", "do not repeat"])}, "GLPI answered HTTP 400."),
        ({}, {"initSession": (400, ["ERROR_SOMETHING", "<b>Quota</b> reached"])}, "ERROR_SOMETHING: Quota reached"),
        ({"entity_id": 99}, {"changeActiveEntities": (400, ["ERROR", "no"])}, "refused the entity"),
        ({}, {"initSession": (200, {"no": "token"})}, "opened no session"),
    ],
)
def test_un_refus_de_glpi_dit_quoi_corriger(changement, erreurs, message):
    faux = FakeGlpi(options={"Computer": ORDINATEUR}, app_token_required="app_token" in changement, errors=erreurs)
    reglages = {"user_token": FakeGlpi.USER_TOKEN, **changement}
    client = faux.client(GlpiSettings(FakeGlpi.URL, **reglages))

    with pytest.raises(GlpiError, match=message) as erreur:
        with client:
            pass
    assert "do not repeat" not in str(erreur.value)


def test_un_type_inconnu_ou_sans_droit_est_explique():
    faux = glpi(errors={"listSearchOptions/Phone": (403, ["ERROR_RIGHT_MISSING", "x"])})

    with faux.client() as client:
        with pytest.raises(GlpiError, match="does not know Printer"):
            client.columns("Printer")
        with pytest.raises(GlpiError, match="cannot read Phone"):
            client.columns("Phone")


@pytest.mark.parametrize(
    ("panne", "message"),
    [(httpx.ConnectTimeout("x"), "did not answer"), (httpx.ConnectError("x"), "Cannot reach GLPI at glpi.msp.example")],
)
def test_un_glpi_injoignable_est_explique(panne, message):
    def leve(request):
        raise panne

    client = GlpiClient(GlpiSettings(FakeGlpi.URL, "t"), http=httpx.Client(transport=httpx.MockTransport(leve)),
                        resolve=resolu("10.0.0.8"))

    with pytest.raises(GlpiError, match=message):
        with client:
            pass


def test_une_reponse_qui_n_est_pas_du_json_est_expliquee():
    client = GlpiClient(GlpiSettings(FakeGlpi.URL, "t"),
                        http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>"))),
                        resolve=resolu("10.0.0.8"))

    with pytest.raises(GlpiError, match="not JSON"):
        with client:
            pass


# ── Colonnes et valeurs ───────────────────────────────────────────────────────

def test_les_colonnes_portent_le_libelle_des_exports_de_glpi():
    options = {**ORDINATEUR, "9": {"name": "Caché", "nodisplay": True}, "10": {"name": "  "}, "x": {"name": "pas un id"}}
    options["99"] = {"name": "IP"}  # dans le groupe Système d'exploitation, dernier ouvert
    options["100"] = {"name": "Nom"}  # doublon du libellé « Système d'exploitation - Nom »

    assert label_columns(options) == [
        Column(1, "Nom"), Column(2, "ID"), Column(5, "Numéro de série"), Column(24, "Technicien en charge du matériel"),
        Column(76670, "Criticité"), Column(126, "Réseau - IP"), Column(45, "Système d'exploitation - Nom"),
        Column(99, "Système d'exploitation - IP"), Column(100, "Système d'exploitation - Nom (100)"),
    ]


@pytest.mark.parametrize(
    ("valeur", "texte"),
    [
        (None, ""), (12, "12"), ("SRV", "SRV"), ("10.0.0.1$#$3$$##$$10.0.0.2$#$4", "10.0.0.1\n10.0.0.2"),
        (["a", None, "b"], "a\nb"), ("<a href='x'>Dupont &amp; fils</a>", "Dupont & fils"), ("$$##$$", ""),
    ],
)
def test_une_valeur_de_la_recherche_devient_du_texte(valeur, texte):
    assert cell(valeur) == texte


def test_les_elements_sont_lus_page_par_page():
    faux = FakeGlpi(options={"Computer": ORDINATEUR}, items={"Computer": [{1: f"pc{i}", 2: i} for i in range(1201)]})

    with faux.client() as client:
        lus, total = client.rows("Computer", [1, 2])

    assert (len(lus), total, lus[1200]) == (1201, 1201, {1: "pc1200", 2: "1200"})
    assert [r.url.params["range"] for r in faux.searches()] == ["0-499", "500-999", "1000-1499"]


def test_un_apercu_ne_lit_que_les_premiers_elements():
    faux = FakeGlpi(options={"Computer": ORDINATEUR}, items={"Computer": [{1: f"pc{i}"} for i in range(30)]})

    with faux.client() as client:
        lus, total = client.rows("Computer", [1], limit=5)

    assert (len(lus), total) == (5, 30)
    assert [r.url.params["range"] for r in faux.searches()] == ["0-4"]


def test_un_type_sans_element_donne_une_liste_vide():
    faux = FakeGlpi(options={"Computer": ORDINATEUR}, items={"Computer": []},
                    errors={"search/Computer": (400, ["ERROR_RANGE_EXCEED_TOTAL", "x"])})

    with faux.client() as client:
        assert client.rows("Computer", [1]) == ([], 0)


# ── Lecture en table de CMDB ──────────────────────────────────────────────────

def test_les_colonnes_sont_devinees_et_chaque_type_donne_ses_elements():
    faux = glpi()

    with faux.client() as client:
        lecture, correspondance = read(client, ("Computer", "NetworkEquipment"), None)

    assert correspondance == {
        "name": "Nom", "address": "Réseau - IP", "serial": "Numéro de série", "criticality": "Criticité",
        "environment": None, "exposure": None, "business_service": None, "owner": "Technicien en charge du matériel",
    }
    assert lecture.table.headers == ("Nom", "Réseau - IP", "Numéro de série", "Criticité",
                                     "Technicien en charge du matériel", "GLPI item")
    assert lecture.table.rows == (
        ("SRV-DC01", "10.0.0.10\nfe80::1", "SN1", "Très haute", "jdupont", "Computers #12"),
        ("SW-CORE", "10.0.0.254", "SN9", "Haute", "", "Network devices #7"),
    )
    assert lecture.totals == {"Computer": 1, "NetworkEquipment": 1}


def test_seules_les_colonnes_choisies_sont_demandees_a_glpi():
    faux = glpi()

    with faux.client() as client:
        read(client, ("Computer",), {"name": "Nom", "criticality": "Criticité"})

    demandees = [v for k, v in faux.searches()[0].url.params.multi_items() if k.startswith("forcedisplay")]
    assert demandees == ["1", "76670", "2"]


def test_une_colonne_disparue_de_glpi_est_signalee():
    with glpi().client() as client:
        with pytest.raises(ConnectorError, match="no column Ancienne any more"):
            read(client, ("Computer",), {"name": "Ancienne"})


def test_un_type_sans_aucune_colonne_choisie_est_saute():
    faux = FakeGlpi(options={"Computer": ORDINATEUR, "Printer": glpi_options(("Caractéristiques", {3: "Lieu"}))},
                    items={"Computer": [DC], "Printer": [{3: "Hall"}]})

    with faux.client() as client:
        lecture, _ = read(client, ("Computer", "Printer"), {"name": "Nom"})

    assert lecture.totals == {"Computer": 1, "Printer": 0}
    assert [r.url.path.rsplit("/", 1)[-1] for r in faux.searches()] == ["Computer"]


def test_un_glpi_trop_grand_demande_de_restreindre(monkeypatch):
    monkeypatch.setattr(cmdb_connector, "MAX_ROWS", 1)

    with glpi().client() as client:
        with pytest.raises(ConnectorError, match="more than 1 items"):
            read(client, ("Computer", "NetworkEquipment"), {"name": "Nom"})


def test_la_correspondance_envoyee_est_verifiee():
    assert clean_mapping(None) is None
    assert clean_mapping({"serial": " Numéro de série ", "owner": "", "autre": "x"})["serial"] == "Numéro de série"
    for mauvaise, message in (([], "must be an object"), ({"name": 3}, "must be a label"),
                              ({"criticality": "Criticité"}, "name, the IP address or the serial")):
        with pytest.raises(ConnectorError, match=message):
            clean_mapping(mauvaise)
