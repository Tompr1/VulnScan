"""
Déploiement prudent d'une version d'osquery : quand s'arrêter, quand passer
des pilotes au reste du parc, combien d'appareils à la fois.
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.osquery.rollout import (
    Device, UpdatesStopped, at_once, failed_recently, failure, failures_since, failures_to_stop, in_progress, must_stop,
    pilots_are_fine, program_silent, visits_alone,
)

MAINTENANT = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
V, AVANT = "5.24.1", "5.23.1"


def il_y_a(**duree):
    return MAINTENANT - timedelta(**duree)


def poste(id=1, version=AVANT, **champs):
    return Device(id=id, name=f"PC-{id}", osquery_version=version, **{"last_seen_at": MAINTENANT, **champs})


def en_echec(id=1, raison="install", quand=None, **champs):
    return poste(id, result=raison, result_version=V, result_at=quand or il_y_a(minutes=5), **champs)


# ── Échecs ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raison", ["digest", "signature", "install", "start"])
def test_un_echec_annonce_par_le_programme_compte(raison):
    assert failure(en_echec(raison=raison), V).reason == raison


@pytest.mark.parametrize("appareil", [
    poste(),
    en_echec(raison="updated"),
    en_echec(raison="download"),                       # le réseau, pas la version
    en_echec(version=V),                               # il a fini par y passer
    poste(result="install", result_version=AVANT, result_at=il_y_a(minutes=5)),
])
def test_ce_qui_n_est_pas_un_echec_de_la_version(appareil):
    assert failure(appareil, V) is None


def test_un_osquery_muet_alors_que_son_programme_appelle_est_un_echec():
    muet = poste(sent_version=V, sent_at=il_y_a(hours=2), last_seen_at=il_y_a(hours=2), program_seen_at=il_y_a(minutes=2),
                 visits_alone=2)

    trouve = failure(muet, V)

    assert (trouve.reason, trouve.at) == ("silent", il_y_a(hours=2))


@pytest.mark.parametrize("champs", [
    {"program_seen_at": il_y_a(hours=2)},                                                  # éteint : les deux se taisent
    {"program_seen_at": None},
    {"last_seen_at": il_y_a(minutes=20)},                                                  # muet depuis peu
    {"visits_alone": 1},                                                                   # tout juste réveillé
    {"sent_version": AVANT},
    {"sent_at": None},
])
def test_un_appareil_eteint_ou_qui_repond_n_est_pas_un_echec(champs):
    appareil = poste(**{"sent_version": V, "sent_at": il_y_a(hours=2), "last_seen_at": il_y_a(hours=2),
                        "program_seen_at": il_y_a(minutes=2), "visits_alone": 2, **champs})

    assert failure(appareil, V) is None


@pytest.mark.parametrize("avant, entendu, compte, attendu", [
    (None, None, None, 0),                                     # sa première visite
    (il_y_a(minutes=5), il_y_a(minutes=1), 4, 0),              # osquery a appelé entre-temps
    (il_y_a(minutes=5), il_y_a(minutes=6), None, 1),
    (il_y_a(minutes=5), il_y_a(minutes=20), 2, 3),
    (il_y_a(minutes=5), None, 1, 2),
])
def test_les_visites_sans_nouvelles_d_osquery_se_comptent_a_la_suite(avant, entendu, compte, attendu):
    assert visits_alone(SimpleNamespace(updater_seen_at=avant, last_seen_at=entendu, updater_visits_alone=compte)) == attendu


def test_les_echecs_deja_vus_par_un_administrateur_ne_comptent_plus():
    appareils = [en_echec(1, quand=il_y_a(hours=3)), en_echec(2, quand=il_y_a(hours=1)), poste(3)]

    assert [f.device_id for f in failures_since(appareils, V, il_y_a(hours=2))] == [2]


@pytest.mark.parametrize("age, attendu", [(timedelta(hours=22), True), (timedelta(hours=23), False)])
def test_un_appareil_qui_vient_d_echouer_attend_le_lendemain(age, attendu):
    assert failed_recently(en_echec(raison="download", quand=MAINTENANT - age), V, MAINTENANT) is attendu


# ── Arrêt ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("parc, seuil", [(1, 1), (5, 1), (6, 2), (10, 2), (11, 3), (500, 3)])
def test_le_seuil_d_arret_suit_la_taille_du_parc(parc, seuil):
    assert failures_to_stop(parc) == seuil


def test_le_deploiement_s_arrete_au_troisieme_echec():
    parc = [en_echec(i) for i in range(2)] + [poste(i) for i in range(2, 50)]

    avant = must_stop(parc, V, True, il_y_a(days=1))
    apres = must_stop([*parc, en_echec(50)], V, True, il_y_a(days=1))

    assert (avant, apres) == (False, True)


@pytest.mark.parametrize("pilote, ouvert, arret", [(True, False, True), (True, True, False), (False, False, False)])
def test_un_seul_pilote_en_echec_suffit_tant_que_les_autres_attendent(pilote, ouvert, arret):
    parc = [en_echec(0, pilot=pilote)] + [poste(i) for i in range(1, 50)]

    assert must_stop(parc, V, ouvert, il_y_a(days=1)) is arret


# ── Pilotes ──────────────────────────────────────────────────────────────────

def pilote(id=1, depuis=timedelta(days=1), **champs):
    return poste(id, version=V, pilot=True, result="updated", result_version=V, result_at=MAINTENANT - depuis, **champs)


def test_un_pilote_qui_tourne_depuis_un_jour_ouvre_au_reste_du_parc():
    assert pilots_are_fine([pilote(), poste(2)], V, MAINTENANT)


@pytest.mark.parametrize("appareils", [
    [],
    [poste(1)],                                                       # pas un pilote
    [pilote(depuis=timedelta(hours=23))],
    [pilote(depuis=timedelta(days=3), last_seen_at=il_y_a(days=2, hours=1))],  # plus de nouvelles avant la fin du jour d'essai
    [pilote(1), poste(2, pilot=True)],                                # un autre pilote, allumé, est encore en retard
    [poste(1, pilot=True)],
])
def test_le_reste_du_parc_attend(appareils):
    assert not pilots_are_fine(appareils, V, MAINTENANT)


@pytest.mark.parametrize("autre", [
    poste(2, pilot=True, last_seen_at=il_y_a(days=2)), poste(2, pilot=True, last_seen_at=None), poste(2, pilot=True, has_program=False),
])
def test_un_pilote_eteint_ou_sans_programme_ne_bloque_pas_les_autres(autre):
    assert pilots_are_fine([pilote(), autre], V, MAINTENANT)


def test_un_pilote_mis_a_jour_a_la_main_compte():
    assert pilots_are_fine([poste(1, version=V, pilot=True)], V, MAINTENANT)


# ── Nombre à la fois ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("parc, places", [(1, 5), (50, 5), (51, 6), (300, 30)])
def test_le_nombre_a_la_fois_suit_la_taille_du_parc(parc, places):
    assert at_once(parc) == places


@pytest.mark.parametrize("champs, attendu", [
    ({"sent_version": V, "sent_at": il_y_a(hours=5)}, True), ({"sent_version": V, "sent_at": il_y_a(hours=6)}, False),
    ({"sent_version": AVANT, "sent_at": il_y_a(hours=1)}, False), ({}, False),
    ({"sent_version": V, "sent_at": il_y_a(hours=1), "version": V}, False),
])
def test_une_mise_a_jour_en_cours_prend_une_place(champs, attendu):
    assert in_progress(poste(**champs), V, MAINTENANT) is attendu


def test_l_alerte_nomme_les_appareils_et_reste_courte():
    echecs = tuple(failure(en_echec(i), V) for i in range(12))

    alerte = UpdatesStopped("Cabinet", V, echecs, behind=40)

    assert "PC-0 (install)" in alerte.lines[0] and "PC-11" not in alerte.lines[0] and "and 2 more" in alerte.lines[0]
    assert "40" in alerte.lines[1] and len(alerte.webhook_payload()["failures"]) == 12


@pytest.mark.parametrize("cle, vu, visite, muet", [
    ("k", MAINTENANT, None, True),                                 # la tâche planifiée n'a jamais tourné
    ("k", MAINTENANT, MAINTENANT - timedelta(hours=3), True),      # elle ne tourne plus
    ("k", MAINTENANT, MAINTENANT - timedelta(minutes=70), False),  # ancien installateur : une visite par heure
    ("k", MAINTENANT - timedelta(days=1), None, False),            # éteint peu après son installation
    (None, MAINTENANT, None, False),                               # pas de programme du tout
])
def test_un_programme_de_mise_a_jour_muet_se_voit(cle, vu, visite, muet):
    ligne = SimpleNamespace(updater_key_hash=cle, last_seen_at=vu, updater_seen_at=visite,
                            last_enrolled_at=MAINTENANT - timedelta(days=1, minutes=5))

    assert program_silent(ligne) is muet
