"""
Limites de la passerelle des agents, tenues en mémoire du processus.
"""
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.osquery.limits import BodyLimit, SlidingWindow
from tests.fakes import FakeClock


def test_la_fenetre_refuse_au_dela_de_la_limite_puis_accepte_quand_elle_glisse():
    horloge = FakeClock()
    fenetre = SlidingWindow(limit=2, window=60, clock=horloge.monotonic)

    premiers = [fenetre.allow("10.0.0.1") for _ in range(3)]
    horloge.advance(60)
    apres = fenetre.allow("10.0.0.1")

    assert premiers == [True, True, False]
    assert apres is True


def test_chaque_adresse_a_sa_propre_fenetre():
    fenetre = SlidingWindow(limit=1, window=60, clock=FakeClock().monotonic)

    assert fenetre.allow("10.0.0.1") and fenetre.allow("10.0.0.2")
    assert not fenetre.allow("10.0.0.1")


def test_un_flot_de_nouvelles_adresses_ne_garde_que_les_plus_recentes():
    fenetre = SlidingWindow(limit=1, window=60, clock=FakeClock().monotonic, max_keys=2)

    for adresse in ("a", "b", "c"):
        fenetre.allow(adresse)

    assert fenetre.allow("a")  # oubliée : elle repart de zéro
    assert not fenetre.allow("c")


def _application(max_bytes: int) -> TestClient:
    app = FastAPI()
    app.add_middleware(BodyLimit, max_bytes=max_bytes)

    @app.post("/echo")
    async def echo(request: Request):
        return {"size": len(await request.body())}

    return TestClient(app)


def test_un_corps_trop_gros_annonce_est_refuse():
    reponse = _application(10).post("/echo", content=b"x" * 11)

    assert reponse.status_code == 413


def test_un_corps_trop_gros_envoye_par_morceaux_est_refuse():
    def morceaux():
        yield b"x" * 6
        yield b"x" * 6

    reponse = _application(10).post("/echo", content=morceaux())

    assert reponse.status_code == 413


def test_un_corps_a_la_limite_passe():
    reponse = _application(10).post("/echo", content=b"x" * 10)

    assert reponse.status_code == 200 and reponse.json() == {"size": 10}
