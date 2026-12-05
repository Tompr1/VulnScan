"""
Entra ID Protection reader: the tenant's P2 licence first, then its
leakedCredentials risk detections — never requested without P2.
"""
from datetime import datetime, timezone

import httpx
import pytest

from app.identity.entra.protection import EntraProtectionReader
from app.identity.entra.source import EntraDirectorySource
from tests.unit.identity import entra_fixtures as fx
from tests.unit.identity.test_entra_source import NO_PREMIUM, fake_entra, forbidden
from tests.unit.inventory.graph_fakes import FakeGraph, graph_page

SKUS = "/v1.0/subscribedSkus"
DETECTIONS = "/v1.0/identityProtection/riskDetections"


def graph(skus=(fx.E5,), detections=(fx.risk_detection(),)):
    """skus / detections: rows to answer, or an httpx.Response (refusal)."""
    return FakeGraph({
        ("GET", SKUS): skus if isinstance(skus, httpx.Response) else graph_page(skus),
        ("GET", DETECTIONS): detections if isinstance(detections, httpx.Response) else graph_page(detections),
    })


def reader(g: FakeGraph) -> EntraProtectionReader:
    return EntraProtectionReader(g.client())


def paths(g: FakeGraph) -> list[str]:
    return [r.url.path for r in g.graph_calls()]


# ── Licence ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("skus", "p2"), [
    ([fx.E5], True),
    ([fx.BUSINESS_PREMIUM, fx.sku("AAD_PREMIUM_P2", fx.P2_PLAN)], True),
    ([fx.sku("SPE_E5", fx.P2_PLAN, status="Warning", enabled=0, warning=10)], True),  # grace period
    ([fx.BUSINESS_PREMIUM], False),
    ([fx.sku("SPE_E5", fx.P2_PLAN, status="Suspended")], False),
    ([fx.sku("SPE_E5", fx.P2_PLAN, enabled=0)], False),
    ([fx.sku("SPE_E5", {**fx.P2_PLAN, "provisioningStatus": "Disabled"})], False),
    ([], False),
])
def test_la_licence_p2_est_reconnue_a_son_plan_de_service_sur_un_abonnement_actif(skus, p2):
    assert reader(graph(skus)).licence().p2 is p2


def test_la_licence_dit_quel_produit_apporte_p2():
    licence = reader(graph([fx.BUSINESS_PREMIUM, fx.E5])).licence()

    assert licence.detail == "Microsoft Entra ID P2 through SPE_E5"


def test_sans_droit_de_lire_les_licences_p2_reste_inconnu_en_nommant_la_permission():
    licence = reader(graph(forbidden())).licence()

    assert licence.p2 is None and "LicenseAssignment.Read.All" in licence.detail


def test_un_abonnement_illisible_est_ignore():
    assert reader(graph([{"capabilityStatus": ["?"]}, fx.E5])).licence().p2 is True


# ── Detections ────────────────────────────────────────────────────────────────

def test_avec_p2_les_identifiants_fuites_sont_lus_et_convertis():
    g = graph(detections=[fx.risk_detection(), fx.risk_detection("det-2", state="remediated",
                                                                   detail="userPerformedSecuredPasswordChange")])

    reading = reader(g).read()

    assert reading.licence.p2 is True and reading.unavailable is None
    first, second = reading.detections
    assert (first.id, first.user_id, first.user_principal_name, first.risk_state, first.risk_level) == (
        "det-1", "u-jmartin", "j.martin@contoso.com", "atRisk", "high")
    assert first.detected_at == datetime(2026, 11, 30, 9, 15, tzinfo=timezone.utc)
    assert first.activity_at == datetime(2026, 11, 28, tzinfo=timezone.utc)
    assert first.is_open and not second.is_open
    assert second.risk_detail == "userPerformedSecuredPasswordChange"


def test_seules_les_detections_d_identifiants_fuites_sont_demandees_et_gardees():
    g = graph(detections=[fx.risk_detection(), fx.risk_detection("det-9", event="unfamiliarFeatures"),
                          {"id": "broken"}])

    reading = reader(g).read()

    assert [d.id for d in reading.detections] == ["det-1"]
    request = next(r for r in g.graph_calls() if r.url.path == DETECTIONS)
    assert request.url.params["$filter"] == "riskEventType eq 'leakedCredentials'"
    assert request.url.params["$top"] == "500"


def test_sans_p2_les_detections_ne_sont_pas_demandees():
    g = graph([fx.BUSINESS_PREMIUM])

    reading = reader(g).read()

    assert (reading.licence.p2, reading.detections) == (False, None)
    assert "no Microsoft Entra ID P2" in reading.unavailable
    assert DETECTIONS not in paths(g)


def test_licence_inconnue_les_detections_sont_tentees_et_un_refus_de_licence_vaut_absence_de_p2():
    readable = reader(graph(forbidden())).read()
    refused = reader(graph(forbidden(), detections=forbidden(NO_PREMIUM))).read()

    assert readable.licence.p2 is None and [d.id for d in readable.detections] == ["det-1"]
    assert (refused.licence.p2, refused.detections) == (False, None)


def test_sans_la_permission_des_risques_la_lecture_dit_laquelle_accorder():
    reading = reader(graph(detections=forbidden())).read()

    assert reading.licence.p2 is True and reading.detections is None
    assert "IdentityRiskEvent.Read.All" in reading.unavailable


def test_une_panne_de_graph_n_est_pas_prise_pour_une_absence_de_p2():
    with pytest.raises(Exception, match="500"):
        reader(graph(detections=httpx.Response(500, json={"error": {"message": "boom"}}))).read()


# ── Connection test ───────────────────────────────────────────────────────────

def test_le_test_d_acces_dit_si_le_tenant_a_p2_et_si_les_detections_sont_lisibles():
    p2 = {c.name: c for c in reader(graph()).checks()}
    no_p2 = {c.name: c for c in reader(graph([fx.BUSINESS_PREMIUM])).checks()}
    no_permission = {c.name: c for c in reader(graph(detections=forbidden())).checks()}

    assert (p2["entra_p2"].ok, p2["leaked_credentials"].ok, p2["entra_p2"].required) == (True, True, False)
    assert "SPE_E5" in p2["entra_p2"].detail
    assert (no_p2["entra_p2"].ok, no_p2["leaked_credentials"].ok) == (False, False)
    assert "not available without P2" in no_p2["leaked_credentials"].detail
    assert "IdentityRiskEvent.Read.All" in no_permission["leaked_credentials"].detail


def test_le_test_d_acces_de_l_annuaire_inclut_entra_id_protection():
    g = fake_entra()
    g.routes[("GET", SKUS)] = graph_page([fx.E5])
    g.routes[("GET", DETECTIONS)] = graph_page([])

    names = [c.name for c in EntraDirectorySource(g.client()).check_access()]

    assert names[-2:] == ["entra_p2", "leaked_credentials"]


def test_le_test_d_acces_ne_leve_pas_quand_les_licences_sont_en_panne():
    checks = {c.name: c for c in reader(graph(httpx.Response(500, json={"error": {"message": "boom"}}))).checks()}

    assert not checks["entra_p2"].ok and "boom" in checks["entra_p2"].detail
    assert checks["leaked_credentials"].ok  # still tried: the licence is only unknown


# ── Domain ────────────────────────────────────────────────────────────────────

from app.identity.protection.domain import LeakedCredentialDetection  # noqa: E402

AT = datetime(2026, 11, 30, tzinfo=timezone.utc)


@pytest.mark.parametrize("values", [
    dict(id=" ", user_id="u1"), dict(id="d1", user_id=""),
    dict(id="d1", user_id="u1", detected_at=datetime(2026, 11, 30)),
    dict(id="d1", user_id="u1", activity_at=datetime(2026, 11, 30)),
])
def test_une_detection_incomplete_ou_sans_fuseau_est_refusee(values):
    with pytest.raises(ValueError):
        LeakedCredentialDetection(**{"user_principal_name": "x@y", "detected_at": AT, "risk_state": "atRisk", **values})


def test_l_upn_d_une_detection_est_normalise():
    assert LeakedCredentialDetection("d1", "u1", " J.Martin@Contoso.com ", AT, "atRisk").user_principal_name == "j.martin@contoso.com"


def test_une_date_sans_fuseau_venant_de_graph_est_lue_en_utc():
    g = graph(detections=[fx.risk_detection(detected="2026-11-30T09:15:00", activity="2026-11-28T00:00:00")])

    [detection] = reader(g).read().detections

    assert detection.detected_at == datetime(2026, 11, 30, 9, 15, tzinfo=timezone.utc)
    assert detection.activity_at.tzinfo is timezone.utc
