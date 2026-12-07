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
from app.business_context.index import AssetNode, ContextIndex, FindingSubject, TargetNode, ZoneNode, target_network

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


# ── Zones réseau ──────────────────────────────────────────────────────────────

DMZ, LAN, SERVEURS_PROD = 31, 32, 33


def avec_zones(*entrees, cibles=None):
    return ContextIndex(
        entries=entrees,
        assets=[AssetNode(RACINE), AssetNode(SERVEURS, RACINE)],
        targets=cibles or [],
        zones=[ZoneNode(LAN, "10.0.0.0/8"), ZoneNode(SERVEURS_PROD, "10.1.0.0/16"), ZoneNode(DMZ, "192.168.10.0/24"),
               ZoneNode(99, "pas un réseau")],
    )


@pytest.mark.parametrize(
    ("cible", "reseau"),
    [
        ("10.1.2.3", "10.1.2.3/32"),
        (" 10.1.2.0/24 ", "10.1.2.0/24"),
        ("10.1.2.3:8443", "10.1.2.3/32"),
        ("https://10.1.2.3:8443/login", "10.1.2.3/32"),
        ("http://[2001:db8::1]:8080/", "2001:db8::1/128"),
        ("[2001:db8::1]:22", "2001:db8::1/128"),
        ("2001:db8::/64", "2001:db8::/64"),
        ("erp.corp.local", None),
        ("https://erp.corp.local/", None),
        ("", None),
        ("http://[::1", None),
    ],
)
def test_l_adresse_d_une_cible_est_lue_sous_toutes_ses_formes(cible, reseau):
    obtenu = target_network(cible)

    assert (str(obtenu) if obtenu else None) == reseau


def test_une_cible_dans_une_zone_herite_de_son_contexte():
    contexts = avec_zones(manuel(SubjectKind.ZONE, DMZ, exposure=Exposure.INTERNET))

    assert contexts.context_for(FindingSubject("192.168.10.20")).values.exposure is Exposure.INTERNET


def test_la_zone_la_plus_etroite_l_emporte_et_la_plus_large_complete():
    contexts = avec_zones(
        manuel(SubjectKind.ZONE, LAN, criticality=2, owner="Réseau"),
        manuel(SubjectKind.ZONE, SERVEURS_PROD, criticality=4),
    )

    contexte = contexts.context_for(FindingSubject("10.1.2.3"))

    assert (contexte.criticality, contexte.values.owner) == (4, "Réseau")
    assert contexte.origins["criticality"].subject == Subject(SubjectKind.ZONE, SERVEURS_PROD)


def test_le_dossier_de_l_asset_l_emporte_sur_la_zone():
    contexts = avec_zones(
        manuel(SubjectKind.ZONE, SERVEURS_PROD, criticality=4, exposure=Exposure.INTERNAL),
        manuel(SubjectKind.ASSET, SERVEURS, criticality=2),
    )

    contexte = contexts.context_for(FindingSubject("10.1.2.3", asset_id=SERVEURS))

    assert (contexte.criticality, contexte.values.exposure) == (2, Exposure.INTERNAL)


def test_une_plage_scannee_n_herite_que_des_zones_qui_la_contiennent_entiere():
    contexts = avec_zones(
        manuel(SubjectKind.ZONE, LAN, criticality=2),
        manuel(SubjectKind.ZONE, SERVEURS_PROD, criticality=5),
    )

    assert contexts.context_for(FindingSubject("10.1.0.0/24")).criticality == 5
    assert contexts.context_for(FindingSubject("10.0.0.0/9")).criticality == 2


def test_un_nom_d_hote_ou_une_adresse_hors_zone_n_herite_d_aucune_zone():
    contexts = avec_zones(manuel(SubjectKind.ZONE, LAN, criticality=5))

    assert contexts.context_for(FindingSubject("erp.corp.local")).is_known is False
    assert contexts.context_for(FindingSubject("172.16.0.1")).is_known is False
    assert contexts.context_for(FindingSubject("2001:db8::1")).is_known is False


def test_une_cible_enregistree_herite_de_son_asset_puis_de_sa_zone():
    contexts = avec_zones(
        manuel(SubjectKind.ZONE, DMZ, exposure=Exposure.INTERNET),
        cibles=[TargetNode(7, SERVEURS, "192.168.10.5")],
    )

    assert contexts.chain_of(Subject(SubjectKind.TARGET, 7)) == [
        Subject(SubjectKind.TARGET, 7), Subject(SubjectKind.ASSET, SERVEURS), Subject(SubjectKind.ASSET, RACINE),
        Subject(SubjectKind.ZONE, DMZ),
    ]
    assert contexts.context_for(FindingSubject("192.168.10.5")).values.exposure is Exposure.INTERNET


def test_une_zone_herite_des_zones_qui_la_contiennent():
    contexts = avec_zones(manuel(SubjectKind.ZONE, LAN, owner="Réseau"))

    assert contexts.chain_of(Subject(SubjectKind.ZONE, SERVEURS_PROD)) == [
        Subject(SubjectKind.ZONE, SERVEURS_PROD), Subject(SubjectKind.ZONE, LAN),
    ]
    assert contexts.context_of(Subject(SubjectKind.ZONE, SERVEURS_PROD)).values.owner == "Réseau"
    assert contexts.chain_of(Subject(SubjectKind.ZONE, 404)) == [Subject(SubjectKind.ZONE, 404)]


def test_un_appareil_n_herite_d_aucune_zone():
    contexts = avec_zones(manuel(SubjectKind.ZONE, LAN, criticality=5))

    assert contexts.context_for(FindingSubject("10.1.2.3", device_id=40)).is_known is False
