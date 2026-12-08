"""Les serveurs et URLs d'un service, tapés un par ligne : ce qui devient
une cible, ce qui est refusé (une plage est une zone réseau)."""

import pytest

from app.business_context.service_targets import clean_target, parse_targets


@pytest.mark.parametrize(
    ("saisie", "cible"),
    [
        ("192.168.3.254", "192.168.3.254"),
        (" 10.0.0.5 ", "10.0.0.5"),
        ("10.0.0.5/32", "10.0.0.5"),
        ("10.0.0.5:8443", "10.0.0.5:8443"),
        ("FE80:0:0::1", "fe80::1"),
        ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ("SRV-ERP-01", "srv-erp-01"),
        ("erp.corp.local", "erp.corp.local"),
        ("erp.corp.local:8080", "erp.corp.local:8080"),
        ("https://erp.corp.local/Login", "https://erp.corp.local/Login"),
        ("http://10.0.0.5:8080/", "http://10.0.0.5:8080/"),
    ],
)
def test_un_serveur_ou_une_url_devient_une_cible(saisie, cible):
    assert clean_target(saisie) == (cible, None)


@pytest.mark.parametrize(
    "saisie",
    ["serveur ERP", "300.1.1.1", "ftp://erp.corp.local", "https://", "https://erp:abc/", "-erp", "erp..corp",
     "erp.corp.local:http", "x" * 256, ".".join(["a"] * 130), "https://erp.corp.local/a b", "https://-erp/", "a_b$c"],
)
def test_ce_qui_n_est_ni_un_serveur_ni_une_url_est_refuse(saisie):
    assert clean_target(saisie) == (None, "invalid")


@pytest.mark.parametrize("saisie", ["10.0.0.0/24", "2001:db8::/64"])
def test_une_plage_est_refusee_comme_plage(saisie):
    assert clean_target(saisie) == (None, "range")


def test_les_lignes_vides_et_les_doublons_sont_ignores_dans_l_ordre_tape():
    lues = parse_targets(["erp.corp.local", "", "  ", "10.0.0.5", "ERP.corp.local", "10.0.0.5/32"])

    assert (lues.targets, lues.invalid, lues.ranges, lues.problem) == (("erp.corp.local", "10.0.0.5"), (), (), None)


def test_le_probleme_cite_les_lignes_refusees():
    lues = parse_targets(["erp", "serveur ERP", "10.0.0.0/24", *[f"a b{i}" for i in range(6)]])

    assert lues.targets == ("erp",)
    assert lues.problem == ("Not a server or a URL: serveur ERP, a b0, a b1, a b2, a b3 and 2 more. "
                            "A range is a network zone, not a server: 10.0.0.0/24.")
