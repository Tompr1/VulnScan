"""Le sujet que touche un constat : la cible de son job dans son asset, puis
l'asset et ses dossiers ; sans asset, la cible la plus critique du client ;
un appareil ou un compte pour les audits d'inventaire et d'annuaire."""

import pytest

from app.business_context.domain import (
    ContextEntry,
    ContextSource,
    ContextValues,
    Exposure,
    Subject,
    SubjectKind,
)
from app.business_context.index import AssetNode, ContextIndex, FindingSubject, TargetNode

RACINE, SERVEURS, POSTES = 1, 2, 3
CIBLE_ERP, CIBLE_POSTE = 11, 12


def manuel(genre, ident, **valeurs):
    return ContextEntry(Subject(genre, ident), ContextSource.MANUAL, ContextValues(**valeurs))


def index(*entrees, assets=None, cibles=None):
    return ContextIndex(
        entries=entrees,
        assets=assets if assets is not None else [
            AssetNode(RACINE), AssetNode(SERVEURS, RACINE), AssetNode(POSTES, RACINE),
        ],
        targets=cibles if cibles is not None else [
            TargetNode(CIBLE_ERP, SERVEURS, "10.0.0.5"), TargetNode(CIBLE_POSTE, POSTES, "10.0.0.5"),
        ],
    )


def test_un_constat_de_scan_herite_du_dossier_de_son_asset():
    contexts = index(manuel(SubjectKind.ASSET, RACINE, criticality=4))

    contexte = contexts.context_for(FindingSubject("srv.example", asset_id=SERVEURS))

    assert contexte.criticality == 4


def test_la_cible_enregistree_dans_l_asset_du_job_est_la_plus_precise():
    contexts = index(
        manuel(SubjectKind.ASSET, SERVEURS, criticality=2),
        manuel(SubjectKind.TARGET, CIBLE_ERP, criticality=5),
    )

    assert contexts.context_for(FindingSubject(" 10.0.0.5 ", asset_id=SERVEURS)).criticality == 5


def test_la_cible_est_reconnue_sans_tenir_compte_de_la_casse():
    contexts = index(
        manuel(SubjectKind.TARGET, 7, criticality=5),
        cibles=[TargetNode(7, SERVEURS, "ERP.corp.local")],
    )

    assert contexts.context_for(FindingSubject("erp.CORP.local", asset_id=SERVEURS)).criticality == 5


@pytest.mark.parametrize(("serveurs", "postes"), [(5, 2), (2, 5)])
def test_sans_asset_la_cible_la_plus_critique_du_client_compte(serveurs, postes):
    contexts = index(
        manuel(SubjectKind.ASSET, SERVEURS, criticality=serveurs),
        manuel(SubjectKind.ASSET, POSTES, criticality=postes),
    )

    assert contexts.context_for(FindingSubject("10.0.0.5")).criticality == 5


def test_sans_asset_ni_cible_connue_le_contexte_est_inconnu():
    contexts = index(manuel(SubjectKind.ASSET, RACINE, criticality=5))

    contexte = contexts.context_for(FindingSubject("192.0.2.1"))

    assert (contexte.criticality, contexte.is_known) == (3, False)


def test_un_constat_d_appareil_prend_le_contexte_de_l_appareil():
    contexts = index(
        manuel(SubjectKind.DEVICE, 40, exposure=Exposure.INTERNET),
        manuel(SubjectKind.ASSET, SERVEURS, criticality=1),
    )

    contexte = contexts.context_for(FindingSubject("intune", asset_id=SERVEURS, device_id=40))

    assert (contexte.values.exposure, contexte.criticality) == (Exposure.INTERNET, 3)


def test_un_constat_de_compte_prend_le_contexte_du_compte():
    contexts = index(manuel(SubjectKind.ACCOUNT, 50, criticality=5))

    assert contexts.context_for(FindingSubject("entra", account_id=50)).criticality == 5


def test_le_delai_de_l_asset_le_plus_proche_l_emporte_et_les_autres_completent():
    contexts = index(assets=[
        AssetNode(RACINE, sla_overrides={"P1": 1, "P2": 5}),
        AssetNode(SERVEURS, RACINE, sla_overrides={"P2": 3}),
    ])

    contexte = contexts.context_for(FindingSubject("srv", asset_id=SERVEURS))

    assert contexte.sla_overrides == {"P2": 3, "P1": 1}


def test_un_cycle_de_dossiers_ne_boucle_pas():
    contexts = index(manuel(SubjectKind.ASSET, 2, criticality=4), assets=[AssetNode(1, 2), AssetNode(2, 1)])

    assert contexts.chain_of(Subject(SubjectKind.ASSET, 1)) == [
        Subject(SubjectKind.ASSET, 1), Subject(SubjectKind.ASSET, 2),
    ]
    assert contexts.context_for(FindingSubject("x", asset_id=1)).criticality == 4


def test_la_chaine_d_une_cible_remonte_son_asset_et_ses_dossiers():
    contexts = index()

    assert contexts.chain_of(Subject(SubjectKind.TARGET, CIBLE_ERP)) == [
        Subject(SubjectKind.TARGET, CIBLE_ERP), Subject(SubjectKind.ASSET, SERVEURS), Subject(SubjectKind.ASSET, RACINE),
    ]


def test_le_contexte_d_un_sujet_herite_de_ses_parents():
    contexts = index(manuel(SubjectKind.ASSET, RACINE, owner="DSI"))

    assert contexts.context_of(Subject(SubjectKind.TARGET, CIBLE_ERP)).values.owner == "DSI"
    assert contexts.context_of(Subject(SubjectKind.DEVICE, 99)).is_known is False


def test_les_entrees_d_un_sujet_sont_listees():
    entree = manuel(SubjectKind.ASSET, RACINE, owner="DSI")

    assert index(entree).entries_of(Subject(SubjectKind.ASSET, RACINE)) == [entree]
    assert index(entree).entries_of(Subject(SubjectKind.ASSET, SERVEURS)) == []
