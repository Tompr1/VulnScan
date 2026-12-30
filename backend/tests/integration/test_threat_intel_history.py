"""
Threat Intel et CVE anciennes : le dataset NVD ne couvre que 120 jours. Une
CVE plus ancienne, cherchée par son identifiant, est lue dans l'historique NVD
complet de la base ; une CVE du dataset garde le comportement habituel.
"""
from datetime import date, datetime, timezone

import pytest

from app.db import models
from app.threat_intel import aggregator

pytestmark = pytest.mark.integration

ANCIENNE, KEV_SEULE, RECENTE = "CVE-2024-20721", "CVE-2026-33824", "CVE-2026-50000"


@pytest.fixture
def catalogue(db):
    db.add_all([
        models.CveEntry(cve_id=ANCIENNE, summary="Acrobat pour Edge", severity="medium", cvss=5.5,
                        references_json='["https://msrc.example/20721"]'),
        models.CveEntry(cve_id=KEV_SEULE, summary="Double free IKE", severity="critical", cvss=9.8),
        models.CveEntry(cve_id=RECENTE, summary="Version de l'historique", severity="critical", cvss=9.9),
    ])
    db.flush()
    db.add_all([
        models.CveCpeMatch(cve_id=ANCIENNE, part="a", vendor="microsoft", product="edge_chromium", version="*",
                           end_excluding="120.0.2210.133"),
        # Connue de la CISA KEV seulement : ni CVSS ni sévérité.
        models.ThreatIntelCve(cve=KEV_SEULE, vendor="Microsoft", product="IKE", severity="", cvss=None, kev=True,
                              kev_added=date(2026, 8, 18), kev_due=date(2026, 8, 21), epss=0.4, epss_percentile=0.9,
                              base_score=43.5, details_json='{"kev_notes": "Exploitée"}'),
        models.ThreatIntelCve(cve=RECENTE, summary="Version du dataset", severity="low", cvss=3.0, base_score=12.0),
    ])
    db.commit()


def ids(resultat):
    return [c["cve"] for c in resultat["cves"]]


@pytest.mark.parametrize("texte", [ANCIENNE, "  cve-2024-20721 "])
def test_une_cve_ancienne_est_trouvee_malgre_le_filtre_de_severite(db, catalogue, texte):
    resultat = aggregator.query(db, q=texte, severity=["critical", "high"])

    assert (ids(resultat), resultat["total"], resultat["total_pages"]) == ([ANCIENNE], 1, 1)
    cve = resultat["cves"][0]
    assert (cve["severity"], cve["cvss"], cve["product"], cve["from_history"]) == ("medium", 5.5, "edge chromium", True)


def test_le_detail_d_une_cve_ancienne_vient_de_l_historique(db, catalogue):
    cve = aggregator.detail(db, ANCIENNE)

    assert (cve["summary"], cve["refs"], cve["epss"]) == ("Acrobat pour Edge", ["https://msrc.example/20721"], None)
    assert cve["matches"][0]["versionEndExcluding"] == "120.0.2210.133"


def test_une_cve_connue_de_la_seule_kev_est_completee(db, catalogue):
    cve = aggregator.query(db, q=KEV_SEULE, severity=["critical", "high"], today=date(2026, 12, 30))["cves"][0]

    assert (cve["severity"], cve["cvss"], cve["kev"], cve["kev_added"], cve["epss"]) == ("critical", 9.8, True, "2026-08-18", 0.4)
    # 9.8/10×40 + 0.9×35 + 12 (KEV), ajoutée il y a plus de 90 jours
    assert cve["threat_score"] == 82.7
    detail = aggregator.detail(db, KEV_SEULE)
    assert (detail["severity"], detail["kev_notes"]) == ("critical", "Exploitée")


def test_une_cve_du_dataset_garde_le_comportement_habituel(db, catalogue):
    assert ids(aggregator.query(db, q=RECENTE, severity=["critical", "high"])) == []
    cve = aggregator.query(db, q=RECENTE)["cves"][0]
    assert cve["cvss"] == 3.0 and "from_history" not in cve
    assert aggregator.detail(db, RECENTE)["summary"] == "Version du dataset"


@pytest.mark.parametrize("texte", ["", "CVE-2024", "CVE-2024-2072", "Acrobat", "CVE-2099-9999"])
def test_seul_un_identifiant_complet_consulte_l_historique(db, catalogue, texte):
    assert ANCIENNE not in ids(aggregator.query(db, q=texte))


@pytest.mark.parametrize("filtre", [{"kev_only": True}, {"ransomware_only": True}, {"min_epss": 0.1}, {"min_cvss": 7.0},
                                    {"fleet_workspace": 1, "on_fleet_only": True}])
def test_les_autres_filtres_s_appliquent_aux_cve_anciennes(db, workspace, catalogue, filtre):
    assert ids(aggregator.query(db, q=ANCIENNE, **filtre)) == []


def test_dans_un_client_la_presence_sur_le_parc_est_indiquee(db, workspace, catalogue):
    assert aggregator.query(db, q=ANCIENNE, fleet_workspace=1)["cves"][0]["affected"] == 0


def test_consulter_l_historique_n_ecrit_rien(db, catalogue):
    aggregator.query(db, q=ANCIENNE)
    aggregator.detail(db, KEV_SEULE)
    db.commit()

    assert db.query(models.ThreatIntelCve).count() == 2
    assert db.get(models.ThreatIntelCve, KEV_SEULE).severity == ""


def test_le_total_de_la_base_et_l_etat_de_l_import(db, catalogue):
    avant = aggregator.stats(db)
    db.add(models.CveSyncState(source="nvd", full_import_completed_at=datetime.now(timezone.utc)))
    db.commit()

    assert (avant["total_cves"], avant["history_cves"], avant["history_complete"]) == (2, 3, False)
    assert aggregator.stats(db)["history_complete"] is True
