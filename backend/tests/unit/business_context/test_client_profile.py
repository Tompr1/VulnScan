"""Profil métier d'un client : CMDB ou non, secteur, réglementations, et où
en est la mise en place de son contexte métier."""

from datetime import datetime, timezone

import pytest

from app.business_context.profile import ClientProfile, CmdbTool, Onboarding, Regulation, Sector


def test_un_client_jamais_interroge_est_en_attente_sans_rien_de_connu():
    profil = ClientProfile.from_json({})

    assert profil == ClientProfile()
    assert profil.to_json() == {
        "onboarding": "pending", "has_cmdb": None, "cmdb_tool": None, "sector": None, "regulations": [],
        "updated_at": None,
    }


def test_un_profil_enregistre_est_relu_a_l_identique():
    profil = ClientProfile(
        onboarding=Onboarding.DONE, has_cmdb=True, cmdb_tool=CmdbTool.GLPI, sector=Sector.HEALTH,
        regulations=(Regulation.HDS, Regulation.NIS2_IMPORTANT), updated_at=datetime(2026, 12, 7, tzinfo=timezone.utc),
    )

    assert ClientProfile.from_json(profil.to_json()) == profil


@pytest.mark.parametrize("brut", [None, [], "texte", {"onboarding": "fini", "sector": 3, "regulations": "hds"}])
def test_un_profil_illisible_redevient_un_profil_en_attente(brut):
    assert ClientProfile.from_json(brut) == ClientProfile()


def test_les_valeurs_inconnues_d_un_profil_sont_ignorees_une_a_une():
    profil = ClientProfile.from_json({
        "onboarding": "skipped", "has_cmdb": "oui", "cmdb_tool": "glpi",
        "regulations": ["hds", "inconnue", "hds", "pci_dss"], "updated_at": "hier",
    })

    assert profil == ClientProfile(onboarding=Onboarding.SKIPPED, regulations=(Regulation.HDS, Regulation.PCI_DSS))


def test_un_outil_de_cmdb_sans_cmdb_est_refuse():
    with pytest.raises(ValueError):
        ClientProfile(has_cmdb=False, cmdb_tool=CmdbTool.GLPI)


def test_dire_que_le_client_n_a_pas_de_cmdb_oublie_l_outil():
    avec_glpi = ClientProfile(has_cmdb=True, cmdb_tool=CmdbTool.GLPI)

    assert avec_glpi.with_changes(has_cmdb=False) == ClientProfile(has_cmdb=False)
    assert avec_glpi.with_changes(has_cmdb=None) == ClientProfile()


def test_changer_un_autre_champ_garde_l_outil_de_cmdb():
    avec_glpi = ClientProfile(has_cmdb=True, cmdb_tool=CmdbTool.GLPI)

    assert avec_glpi.with_changes(sector=Sector.PUBLIC).cmdb_tool is CmdbTool.GLPI


def test_les_reglementations_en_double_ne_comptent_qu_une_fois():
    profil = ClientProfile().with_changes(regulations=[Regulation.DORA, Regulation.DORA, Regulation.ISO27001])

    assert profil.regulations == (Regulation.DORA, Regulation.ISO27001)


def test_un_outil_enregistre_sans_cmdb_est_oublie_a_la_relecture():
    assert ClientProfile.from_json({"has_cmdb": False, "cmdb_tool": "glpi"}) == ClientProfile(has_cmdb=False)
