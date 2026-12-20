"""
L'adresse retenue (journal d'activité, limite de connexions) est celle du
navigateur derrière Caddy, jamais celle qu'un client prétend avoir.
"""
import pytest
from fastapi import Request

from app.core.config import settings
from app.core.net import client_ip

CADDY, NAVIGATEUR = "172.18.0.7", "203.0.113.9"


@pytest.fixture(autouse=True)
def proxys(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "127.0.0.0/8,::1/128,172.16.0.0/12")


def requete(pair, forwarded=None):
    entetes = [(b"x-forwarded-for", forwarded.encode())] if forwarded is not None else []
    return Request({"type": "http", "client": (pair, 1234) if pair else None, "headers": entetes})


@pytest.mark.parametrize("pair, forwarded, attendue", [
    (CADDY, NAVIGATEUR, NAVIGATEUR),
    (CADDY, "192.168.2.40", "192.168.2.40"),
    (CADDY, f"1.2.3.4, {NAVIGATEUR}", NAVIGATEUR),
    (CADDY, f"{NAVIGATEUR}, 172.18.0.3", NAVIGATEUR),
    (CADDY, "pas-une-adresse", CADDY),
    (CADDY, None, CADDY),
    (NAVIGATEUR, "1.2.3.4", NAVIGATEUR),
    (None, "1.2.3.4", "unknown"),
], ids=["derrière Caddy", "poste du réseau local", "adresse inventée en tête", "deux proxys", "en-tête illisible",
        "sans en-tête", "connexion directe qui ment", "pair inconnu"])
def test_l_adresse_retenue_est_celle_vue_par_le_dernier_proxy_de_confiance(pair, forwarded, attendue):
    assert client_ip(requete(pair, forwarded)) == attendue
