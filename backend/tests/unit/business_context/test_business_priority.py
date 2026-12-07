"""Priorité métier P1-P4 : sévérité croisée avec la criticité, l'exposition
et l'environnement de ce que le constat touche."""

import pytest

from app.business_context.domain import (
    UNKNOWN,
    ContextValues,
    EffectiveContext,
    Environment,
    Exposure,
)
from app.business_context.priority import (
    Priority,
    client_sla_days,
    decide,
    invalid_sla_overrides,
    parse_sla_overrides,
    policy_summary,
)
from app.risk.severity import Severity


def contexte(sla=None, **valeurs) -> EffectiveContext:
    return EffectiveContext(ContextValues(**valeurs), sla_overrides=sla or {})


@pytest.mark.parametrize(
    ("severite", "attendue"),
    [(Severity.CRITICAL, "P1"), (Severity.HIGH, "P2"), (Severity.MEDIUM, "P3"), (Severity.LOW, "P4")],
)
def test_sans_contexte_metier_la_priorite_suit_la_severite(severite, attendue):
    decision = decide(severite, UNKNOWN)

    assert decision.priority == attendue
    assert "unknown, default" in decision.reasons[0]


@pytest.mark.parametrize(
    ("severite", "par_criticite"),
    [
        (Severity.CRITICAL, ["P2", "P2", "P1", "P1", "P1"]),
        (Severity.HIGH, ["P3", "P3", "P2", "P2", "P1"]),
        (Severity.MEDIUM, ["P4", "P4", "P3", "P3", "P2"]),
        (Severity.LOW, ["P4", "P4", "P4", "P4", "P3"]),
    ],
)
def test_la_criticite_deplace_la_priorite_selon_la_matrice(severite, par_criticite):
    obtenues = [decide(severite, contexte(criticality=c)).priority.value for c in range(1, 6)]

    assert obtenues == par_criticite


def test_un_constat_informatif_n_a_pas_de_priorite_et_garde_une_revue_annuelle():
    decision = decide(Severity.INFO, contexte(criticality=5, exposure=Exposure.INTERNET))

    assert (decision.priority, decision.sla_days) == (None, 365)


def test_l_exposition_internet_rend_plus_urgent_d_un_cran():
    decision = decide(Severity.HIGH, contexte(criticality=3, exposure=Exposure.INTERNET))

    assert decision.priority is Priority.P1
    assert "Exposed to the internet: more urgent." in decision.reasons


def test_un_reseau_isole_rend_moins_urgent_d_un_cran():
    assert decide(Severity.HIGH, contexte(criticality=3, exposure=Exposure.ISOLATED)).priority is Priority.P3


@pytest.mark.parametrize("environnement", [Environment.TEST, Environment.STAGING])
def test_hors_production_le_constat_est_moins_urgent(environnement):
    assert decide(Severity.HIGH, contexte(environment=environnement)).priority is Priority.P3


def test_le_reseau_interne_et_la_production_ne_changent_rien():
    contexte_neutre = contexte(exposure=Exposure.INTERNAL, environment=Environment.PRODUCTION)

    assert decide(Severity.HIGH, contexte_neutre).priority is Priority.P2


def test_exposition_et_environnement_ne_deplacent_jamais_de_plus_d_un_cran():
    isole_de_test = contexte(criticality=3, exposure=Exposure.ISOLATED, environment=Environment.TEST)

    assert decide(Severity.CRITICAL, isole_de_test).priority is Priority.P2


def test_les_crans_se_compensent():
    expose_de_test = contexte(exposure=Exposure.INTERNET, environment=Environment.TEST)

    assert decide(Severity.HIGH, expose_de_test).priority is Priority.P2


def test_la_priorite_reste_bornee_entre_p1_et_p4():
    assert decide(Severity.CRITICAL, contexte(criticality=5, exposure=Exposure.INTERNET)).priority is Priority.P1
    assert decide(Severity.LOW, contexte(criticality=1, environment=Environment.TEST)).priority is Priority.P4


@pytest.mark.parametrize(("priorite", "jours"), [("P1", 2), ("P2", 7), ("P3", 30), ("P4", 90)])
def test_le_delai_de_remediation_suit_la_priorite(priorite, jours):
    severite = {"P1": Severity.CRITICAL, "P2": Severity.HIGH, "P3": Severity.MEDIUM, "P4": Severity.LOW}[priorite]

    assert decide(severite, UNKNOWN).sla_days == jours


def test_un_delai_fixe_sur_l_asset_remplace_celui_de_la_priorite():
    decision = decide(Severity.HIGH, contexte(sla={"P2": 3}))

    assert (decision.priority, decision.sla_days) == (Priority.P2, 3)
    assert "Deadline set on the asset: 3 days for P2." in decision.reasons


def test_un_delai_pour_une_autre_priorite_ne_s_applique_pas():
    assert decide(Severity.HIGH, contexte(sla={"P1": 1})).sla_days == 7


def test_les_delais_par_priorite_sont_lus_en_ignorant_le_reste():
    brut = {"P1": 1, "p3": 45, "critical": 2, "P2": "7", "P4": 0, "P5": 3, "P2 ": True}

    assert parse_sla_overrides(brut) == {"P1": 1, "P3": 45}
    assert invalid_sla_overrides(brut) == ["critical", "P2", "P4", "P5", "P2 "]


def test_des_delais_illisibles_ne_donnent_aucun_delai():
    assert parse_sla_overrides(["P1", 2]) == {}
    assert parse_sla_overrides(None) == {}


def test_la_politique_decrit_la_matrice_et_les_delais():
    politique = policy_summary()

    assert politique["matrix"]["high"] == ["P3", "P3", "P2", "P2", "P1"]
    assert politique["sla_days"] == {"P1": 2, "P2": 7, "P3": 30, "P4": 90}
    assert politique["exposure_steps"] == {"internet": -1, "internal": 0, "isolated": 1}
    assert politique["default_criticality"] == 3


@pytest.mark.parametrize(("brut", "attendue"), [("p2", Priority.P2), (" P4 ", Priority.P4), ("P0", None), (2, None)])
def test_une_priorite_est_lue_sans_tenir_compte_de_la_casse(brut, attendue):
    assert Priority.parse(brut) is attendue


# ── Délais de la politique SLA du client ─────────────────────────────────────

def test_le_delai_du_client_remplace_le_delai_par_defaut():
    decision = decide(Severity.HIGH, EffectiveContext(client_sla_days={"P2": 10}))

    assert decision.sla_days == 10
    assert "Deadline of the client's SLA policy: 10 days for P2." in decision.reasons


def test_le_delai_de_l_asset_l_emporte_sur_celui_du_client():
    contexte_client = EffectiveContext(sla_overrides={"P2": 3}, client_sla_days={"P2": 10})

    assert decide(Severity.HIGH, contexte_client).sla_days == 3


def test_un_delai_du_client_egal_au_defaut_n_est_pas_explique():
    decision = decide(Severity.HIGH, EffectiveContext(client_sla_days={"P2": 7}))

    assert (decision.sla_days, decision.reasons[1:]) == (7, ())


def test_le_client_fixe_la_revue_des_constats_sans_priorite():
    assert decide(Severity.INFO, EffectiveContext(client_sla_days={"none": 180})).sla_days == 180


def test_la_politique_sla_du_client_est_lue_par_priorite_ou_par_ancienne_severite():
    politique = {"policies": [
        {"priority": "P1", "sev": "critical", "days": 1},
        {"sev": "high", "days": 10},              # enregistrée avant les priorités
        {"sev": "INFO", "days": 200},
        {"priority": "P3", "days": 0},            # hors bornes
        {"priority": "P4", "days": "90"},         # pas un entier
        {"sev": "inconnue", "days": 5},
        {"priority": "P4", "sev": "medium", "days": 120},  # la priorité nommée l'emporte
        "illisible",
    ]}

    assert client_sla_days(politique) == {"P1": 1, "P2": 10, "none": 200, "P4": 120}


@pytest.mark.parametrize("brut", [None, {}, {"policies": "x"}, []])
def test_une_politique_sla_illisible_ne_donne_aucun_delai(brut):
    assert client_sla_days(brut) == {}
