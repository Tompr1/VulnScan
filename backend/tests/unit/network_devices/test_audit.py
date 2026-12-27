"""Version lue sur un équipement → CVE, exploitation connue, fin de support.
Fiches NVD réelles (tests/data/nvd)."""
import json
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from app.cve.cpe import Cpe, CpeMatch, VersionRange
from app.cve.kev import InMemoryKevCatalog, KevEntry
from app.cve.matcher import InMemoryCveCatalog
from app.inventory.audit.base import ReferenceData
from app.inventory.audit.lifecycle import CatalogUnavailableError, SupportCycle
from app.network_devices.audit import PRODUCTS, ReadDevice, audit
from app.network_devices.commands import Platform
from app.network_devices.versions import cisco_key, is_affected, version_key

CATALOGUE = InMemoryCveCatalog.from_flattened(
    json.loads((Path(__file__).parents[2] / "data/nvd/network_devices.json").read_text()))
KEV = InMemoryKevCatalog([KevEntry("CVE-2024-55591", due_date=date(2025, 1, 21)), KevEntry("CVE-2025-59718"), KevEntry("CVE-2023-20198")])
AUJOURD_HUI = date(2026, 12, 22)


class Support:
    def __init__(self, *cycles, product="fortios"):
        self._cycles, self.product = cycles, product

    def cycles(self, product):
        assert product == self.product
        if not self._cycles:
            raise CatalogUnavailableError("hors ligne")
        return self._cycles


FORTIOS = Support(SupportCycle("7.4", support_ends_on=date(2028, 11, 11)), SupportCycle("7.2", support_ends_on=date(2026, 9, 30)),
                  SupportCycle("7.0", support_ends_on=date(2025, 9, 30)))


def constats(platform, version, support=FORTIOS, notes=(), aujourd_hui=AUJOURD_HUI):
    device = ReadDevice("10.0.0.1", Platform(platform), version, datetime(2026, 12, 22, 9, tzinfo=timezone.utc),
                        "2795", "FG-60F", "FGT1", "fw-siege")
    found = audit(device, ReferenceData(support, CATALOGUE, KEV, notes), aujourd_hui)
    return {f.plugin_id.removeprefix("network_device."): f for f in found}


@pytest.mark.parametrize("texte, cle", [
    ("7.4.8", (7, 4, 8)), ("7.4.0", (7, 4)), ("FL.10.13.1101", (10, 13, 1101)), ("WC.16.11.0028", (16, 11, 28)),
    ("a.15.16.0026", (15, 16, 26)), ("6.4.4.8-4.2.4.21", (6, 4, 4, 8, 4, 2, 4, 21)), ("8.10.0.7-FIPS", (8, 10, 0, 7)),
    ("2.8_mr10", None), ("", None), (None, None),
])
def test_les_numeros_des_constructeurs(texte, cle):
    assert version_key(texte) == cle


@pytest.mark.parametrize("ecrits", [
    ("17.9.4a", "17.09.04a"), ("15.2(7)E3", "15.2\\(7\\)e3"), ("9.12(4)67", "9.12.4.67"), ("7.3(13)N1(1)", "7.3\\(13\\)n1\\(1\\)"),
    ("3.6.5E", "3.6.5.e"), ("10.4(5)", "10.4\\(5\\)"), ("17.12", "17.12.0"),
])
def test_les_facons_d_ecrire_une_version_cisco(ecrits):
    assert cisco_key(ecrits[0]) == cisco_key(ecrits[1]) is not None


def test_l_ordre_des_versions_cisco():
    ordre = ["16.12.4", "17.3.8a", "17.9.4", "17.9.4a", "17.9.5", "17.12.1"]
    assert sorted(ordre, key=cisco_key) == ordre
    assert cisco_key("15.2(7)E3") != cisco_key("15.2(7)M3")
    assert [cisco_key(v) for v in ("", None, "15", "abc", "7.4_x")] == [None] * 5


def test_une_borne_illisible_ne_designe_personne():
    def fiche(version="*", **bornes):
        return CpeMatch(Cpe("o", "v", "p", version), VersionRange(**bornes))

    assert is_affected(fiche(start_including="7.0", end_excluding="7.4.9"), (7, 4, 8))
    assert not is_affected(fiche(start_including="7.0", end_excluding="7.4.9"), (7, 4, 9))
    assert is_affected(fiche(start_excluding="7.4.7", end_including="7.4.8"), (7, 4, 8))
    assert not is_affected(fiche(start_including="7.0", end_excluding="sept"), (7, 4, 8))
    assert is_affected(fiche("7.4.8"), (7, 4, 8)) and not is_affected(fiche("7.4.7"), (7, 4, 8))
    assert not is_affected(fiche(), (7, 4, 8)) and not is_affected(fiche("-"), (7, 4, 8))


@pytest.mark.parametrize("platform, version, attendues", [
    ("fortios", "7.4.8", {"CVE-2025-59718", "CVE-2025-25253"}),
    ("fortios", "7.4.9", set()),
    ("fortiswitch", "6.2.1", {"CVE-2019-17657"}),
    ("aos_cx", "FL.10.07.0020", {"CVE-2002-20001", "CVE-2021-41000"}),
    ("aos_cx", "FL.10.13.1101", set()),
    ("aos_s", "WC.16.11.0012", {"CVE-2023-39266"}),
    # NVD : « < a.15.16.0026 » et « < 6.4.4.8-4.2.4.21 » ne visent pas les versions suivantes.
    ("aos_s", "WC.16.11.0013", set()),
    ("aruba_instant", "8.10.0.2", {"CVE-2023-45614"}),
    ("aruba_instant", "8.12.0.0", set()),
    # Depuis la version 10, les bornes exécutent ArubaOS.
    ("aruba_instant", "10.3.1.0", {"CVE-2022-37888", "CVE-2023-45614"}),
    ("arubaos", "10.5.0.0", {"CVE-2023-45614"}),
    # Corrigée dans la 17.9.4a : la lettre compte.
    ("cisco_ios_xe", "17.9.4", {"CVE-2023-20198", "CVE-2025-20352"}),
    ("cisco_ios_xe", "17.9.4a", {"CVE-2025-20352"}),
    ("cisco_ios_xe", "17.15.5", set()),
    ("cisco_ios", "15.2(5)E", {"CVE-2018-0171", "CVE-2025-20352"}),
    ("cisco_ios", "15.2(7)E3", {"CVE-2025-20352"}),
    ("cisco_ios", "15.2(7)M3", set()),
    ("cisco_nxos", "7.3(13)N1(1)", {"CVE-2024-20399"}),
    ("cisco_nxos", "10.4(5)", set()),
    ("cisco_asa", "9.12(4)67", {"CVE-2025-20333"}),
    ("cisco_asa", "9.12(4)72", set()),
])
def test_les_cve_de_la_version(platform, version, attendues):
    support = Support(SupportCycle("17.9"), product="cisco-ios-xe") if platform == "cisco_ios_xe" else FORTIOS
    faille = constats(platform, version, support).get("os_vulnerable")

    assert set(faille.cves if faille else ()) == attendues


def test_une_faille_exploitee_passe_en_tete_et_la_version_corrigee_est_donnee():
    faille = constats("fortios", "7.4.8")["os_vulnerable"]

    assert faille.title == "FortiOS 7.4.8 has 2 known vulnerabilities, 1 actively exploited"
    assert (faille.severity, faille.is_kev, faille.cve, faille.cvss) == ("critical", True, "CVE-2025-59718", 9.8)
    assert "Update FortiOS to 7.4.9 or later." in faille.remediation
    assert "Serial number: FGT1" in faille.evidence and "Installed: FortiOS 7.4.8 (build 2795)" in faille.evidence


def test_la_meme_faille_se_reconnait_d_une_version_a_l_autre():
    assert constats("fortios", "7.4.8")["os_vulnerable"].fingerprint == constats("fortios", "7.4.7")["os_vulnerable"].fingerprint
    # Devenir exploitée est un nouveau constat.
    sans_kev = audit(ReadDevice("10.0.0.1", Platform.FORTIOS, "7.4.8", datetime.now(timezone.utc)),
                     ReferenceData(FORTIOS, CATALOGUE, InMemoryKevCatalog()), AUJOURD_HUI)
    assert next(f for f in sans_kev if f.cves).fingerprint != constats("fortios", "7.4.8")["os_vulnerable"].fingerprint


@pytest.mark.parametrize("version, jour, attendu", [
    ("7.4.9", AUJOURD_HUI, None),
    ("7.4.9", date(2028, 6, 1), ("os_support_ending", "low", "FortiOS 7.4 support ends in 163 days")),
    ("7.4.9", date(2028, 11, 11), ("os_support_ending", "low", "FortiOS 7.4 support ends in 0 days")),
    ("7.2.12", AUJOURD_HUI, ("os_unsupported", "high", "FortiOS 7.2 is no longer supported")),
    ("7.0.0", AUJOURD_HUI, ("os_unsupported", "high", "FortiOS 7.0 is no longer supported")),
    # Trop ancienne pour être listée ; trop récente : on ne sait pas.
    ("5.6.14", AUJOURD_HUI, ("os_unsupported", "high", "FortiOS 5.6 is no longer supported")),
    ("9.0.1", AUJOURD_HUI, None),
])
def test_la_fin_de_support(version, jour, attendu):
    found = constats("fortios", version, aujourd_hui=jour)
    dits = [(rule, f.severity, f.title) for rule, f in found.items() if rule.startswith("os_") and rule != "os_vulnerable"]

    assert dits == ([attendu] if attendu else [])


def test_cisco_ios_xe_a_ses_dates_de_support():
    support = Support(SupportCycle("17.9", support_ends_on=date(2026, 9, 30)), SupportCycle("17.12", support_ends_on=date(2027, 9, 30)),
                      SupportCycle("16.12", support_ends_on=date(2022, 8, 18)), product="cisco-ios-xe")

    assert constats("cisco_ios_xe", "17.9.4a", support)["os_unsupported"].title == "Cisco IOS XE 17.9 is no longer supported"
    assert constats("cisco_ios_xe", "3.6.5E", support)["os_unsupported"].title == "Cisco IOS XE 3.6 is no longer supported"
    assert "os_unsupported" not in constats("cisco_ios_xe", "17.12.3", support)
    corrigee = constats("cisco_ios_xe", "17.3.1", support)["os_vulnerable"]
    assert "Update Cisco IOS XE to 17.3.8a or later." in corrigee.remediation and corrigee.is_kev


def test_ce_qui_n_a_pas_pu_etre_verifie_est_dit():
    assert set(constats("fortios", "7.4.9")) == {"identity"}, "tout a été vérifié"
    assert "endoflife.date could not be read" in constats("fortios", "7.4.9", Support())["audit_incomplete"].description
    assert "NVD import" in constats("fortios", "7.4.9", notes=("NVD import running",))["audit_incomplete"].description
    assert "end of support of AOS-CX" in constats("aos_cx", "FL.10.13.1101")["audit_incomplete"].description
    assert "its CVEs were not checked" in constats("comware", "7.1.070")["audit_incomplete"].description

    illisible = constats("fortios", "7.4.x")
    assert set(illisible) == {"identity", "audit_incomplete"}
    assert "cannot be compared" in illisible["audit_incomplete"].description


def test_chaque_systeme_a_son_produit():
    assert set(PRODUCTS) == set(Platform)
