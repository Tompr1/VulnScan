"""Contexte métier : résolution par sujet le plus précis, puis par source
(personne > CMDB > déduction), les suggestions non validées ne comptant pas."""

import pytest

from app.business_context.domain import (
    ContextEntry,
    ContextSource,
    ContextStatus,
    ContextValues,
    Environment,
    Exposure,
    Origin,
    Subject,
    SubjectKind,
    resolve,
)

CIBLE = Subject(SubjectKind.TARGET, 1)
ASSET = Subject(SubjectKind.ASSET, 10)
DOSSIER = Subject(SubjectKind.ASSET, 20)


def dit(sujet, source=ContextSource.MANUAL, statut=ContextStatus.VALIDATED, **valeurs):
    return ContextEntry(sujet, source, ContextValues(**valeurs), statut)


def par_sujet(*entrees):
    resultat = {}
    for entree in entrees:
        resultat.setdefault(entree.subject, []).append(entree)
    return resultat


def test_un_sujet_dont_personne_n_a_parle_a_la_criticite_moyenne():
    contexte = resolve([CIBLE, ASSET], {})

    assert (contexte.criticality, contexte.is_known, contexte.origins) == (3, False, {})


def test_le_sujet_le_plus_precis_l_emporte_sur_ses_dossiers():
    entrees = par_sujet(dit(DOSSIER, criticality=2), dit(CIBLE, criticality=5))

    contexte = resolve([CIBLE, ASSET, DOSSIER], entrees)

    assert contexte.criticality == 5
    assert contexte.origins["criticality"] == Origin(CIBLE, ContextSource.MANUAL)


def test_un_champ_absent_du_sujet_est_herite_de_son_dossier():
    entrees = par_sujet(dit(CIBLE, criticality=5), dit(DOSSIER, environment=Environment.TEST, owner="DSI"))

    contexte = resolve([CIBLE, ASSET, DOSSIER], entrees)

    assert (contexte.criticality, contexte.values.environment, contexte.values.owner) == (5, Environment.TEST, "DSI")
    assert contexte.origins["environment"] == Origin(DOSSIER, ContextSource.MANUAL)


def test_sur_un_meme_sujet_la_personne_l_emporte_sur_la_cmdb_qui_l_emporte_sur_la_deduction():
    entrees = par_sujet(
        dit(ASSET, ContextSource.INFERRED, criticality=2, exposure=Exposure.INTERNET, business_service="deviné"),
        dit(ASSET, ContextSource.CMDB, criticality=3, business_service="ERP"),
        dit(ASSET, ContextSource.MANUAL, criticality=4),
    )

    contexte = resolve([ASSET], entrees)

    assert (contexte.criticality, contexte.values.business_service, contexte.values.exposure) == (
        4, "ERP", Exposure.INTERNET,
    )
    assert {nom: origine.source for nom, origine in contexte.origins.items()} == {
        "criticality": ContextSource.MANUAL,
        "business_service": ContextSource.CMDB,
        "exposure": ContextSource.INFERRED,
    }


def test_une_suggestion_non_validee_ne_compte_pas():
    entrees = par_sujet(dit(CIBLE, ContextSource.INFERRED, ContextStatus.SUGGESTED, criticality=5))

    assert resolve([CIBLE], entrees).criticality == 3


def test_les_delais_fournis_sont_repris_tels_quels():
    assert resolve([ASSET], {}, {"P1": 1}).sla_overrides == {"P1": 1}


@pytest.mark.parametrize("criticite", [0, 6])
def test_une_criticite_hors_de_1_a_5_est_refusee(criticite):
    with pytest.raises(ValueError):
        ContextValues(criticality=criticite)


def test_un_texte_trop_long_est_refuse():
    with pytest.raises(ValueError):
        ContextValues(owner="x" * 256)


def test_des_valeurs_toutes_absentes_sont_vides():
    assert ContextValues().is_empty
    assert not ContextValues(owner="DSI").is_empty


def test_la_personne_est_la_source_la_plus_forte():
    assert [s.rank for s in (ContextSource.MANUAL, ContextSource.CMDB, ContextSource.INFERRED)] == [0, 1, 2]
