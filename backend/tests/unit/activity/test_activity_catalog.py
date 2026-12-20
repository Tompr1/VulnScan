"""
Le catalogue nomme toutes les actions de l'API : une nouvelle route qui
modifie quelque chose fait échouer ces tests tant qu'elle n'y est pas.
"""
import re

import pytest
from fastapi.routing import APIRoute

from app.activity.catalog import ACTIONS, BACKGROUND_ACTIONS, UNKNOWN, UNRECORDED, action_of
from app.main import app

ROUTES = {(method, route.path): route for route in app.routes if isinstance(route, APIRoute) for method in route.methods}
QUI_MODIFIENT = {cle for cle in ROUTES if cle[0] in ("POST", "PUT", "PATCH", "DELETE")}


def test_chaque_route_qui_modifie_quelque_chose_a_un_nom_d_action():
    oubliees = QUI_MODIFIENT - set(ACTIONS) - UNRECORDED

    assert not oubliees, f"À nommer dans app/activity/catalog.py : {sorted(oubliees)}"


def test_le_catalogue_ne_nomme_que_des_routes_qui_existent():
    assert (set(ACTIONS) | UNRECORDED) <= set(ROUTES)


def test_une_action_n_est_pas_a_la_fois_nommee_et_ignoree():
    assert not set(ACTIONS) & UNRECORDED


def test_un_code_designe_une_seule_action():
    par_code = {}
    for action in (*ACTIONS.values(), *BACKGROUND_ACTIONS, UNKNOWN):
        par_code.setdefault(action.code, set()).add((action.label, action.category, action.subject))

    assert all(len(sens) == 1 for sens in par_code.values())


@pytest.mark.parametrize("cle, action", ACTIONS.items(), ids=lambda v: " ".join(v) if isinstance(v, tuple) else "")
def test_une_action_est_lisible_et_designe_des_parametres_de_sa_route(cle, action):
    assert re.fullmatch(r"[a-z_]+\.[a-z_]+", action.code) and len(action.code) <= 64
    assert action.label and len(action.subject) <= 40
    assert all("{%s}" % nom in cle[1] for nom in action.subject_params)
    assert action.subject or not action.subject_params


def test_les_appels_de_routine_des_sondes_et_les_lectures_ne_sont_pas_retenus():
    assert action_of("POST", "/probe/v1/heartbeat") is None
    assert action_of("GET", "/scan/jobs") is None
    assert action_of("GET", None) is None


def test_une_modification_a_une_adresse_inconnue_est_retenue():
    assert action_of("POST", None) is UNKNOWN
    assert action_of("DELETE", "/scan/jobs") is UNKNOWN
