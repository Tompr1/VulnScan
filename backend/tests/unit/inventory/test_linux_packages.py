"""
Paquets Linux installés -> CVE corrigées par leur distribution. Les
comparaisons de versions ont été confrontées aux vrais dpkg et rpm.
"""
import io

import pytest

from app.cve.kev import InMemoryKevCatalog, KevEntry
from app.cve.matcher import CveRecord
from app.inventory.domain import Device, InstalledApp, Platform
from app.inventory.linux.advisories import InMemoryLinuxAdvisories
from app.inventory.linux.feeds import Fix, debian_fixes, rpm_fixes, ubuntu_fixes
from app.inventory.linux.packages import LinuxPackageIndex, is_distribution_package, source_of
from app.inventory.linux.releases import REDHAT, release_of
from app.inventory.linux.versions import deb_compare, rpm_compare
from tests.unit.inventory.linux_fixtures import debian_tracker, redhat_archive, ubuntu_oval

UBUNTU = "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"


# ── Versions ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("ancienne, recente", [
    ("1.0~rc1", "1.0"), ("1.0", "1.0+b1"), ("1.9", "1.10"), ("9.9", "1:0.1"), ("1.0-1", "1.0-1ubuntu0.1"),
    ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.18"), ("2.4.5-1~esm1", "2.4.5-1"), ("1.0a", "1.0+"), ("1-1", "1-1.1"), ("2.36-9+deb12u3", "2.36-9+deb12u15"),
])
def test_ordre_des_versions_dpkg(ancienne, recente):
    assert (deb_compare(ancienne, recente), deb_compare(recente, ancienne), deb_compare(ancienne, ancienne)) == (-1, 1, 0)


@pytest.mark.parametrize("ancienne, recente", [
    ("1.0~rc1-1", "1.0-1"), ("1.0-1", "1.0^git1-1"), ("1.0^git1-1", "1.0.1-1"), ("1.9-1", "1.10-1"), ("9-1", "1:1-1"), ("1.0a-1", "1.0.1-1"),
    ("5.14.0-427.el9", "5.14.0-611.el9_7"), ("3.0.7-27.el9", "3.0.7-27.el9_4"),
])
def test_ordre_des_versions_rpm(ancienne, recente):
    assert (rpm_compare(ancienne, recente), rpm_compare(recente, ancienne), rpm_compare(ancienne, ancienne)) == (-1, 1, 0)


def test_sans_release_rpm_ne_compare_que_la_version():
    assert rpm_compare("1.0", "1.0-5.el9") == 0


# ── Distribution ─────────────────────────────────────────────────────────────

def linux(nom, version, *paquets, noyau=None):
    return Device("d", "srv", Platform.LINUX, os_name=nom, os_version=version, kernel_version=noyau, apps=paquets)


@pytest.mark.parametrize("nom, version, attendu", [
    ("Ubuntu", "24.04.5 LTS (Noble Numbat)", "ubuntu:noble"), ("Ubuntu", "22.04", "ubuntu:jammy"),
    ("Debian GNU/Linux", "12 (bookworm)", "debian:bookworm"), ("Debian GNU/Linux", "12.15", "debian:bookworm"),
    ("Red Hat Enterprise Linux", "9.7 (Plow)", "redhat:9"), ("Rocky Linux", "10.1 (Red Quartz)", "rocky:10"), ("AlmaLinux", "8.10", "almalinux:8"),
    ("Arch Linux", "rolling", None), ("Fedora Linux", "43", None), ("Ubuntu", "", None),
])
def test_la_version_de_la_distribution_designe_ses_avis(nom, version, attendu):
    trouve = release_of(linux(nom, version))

    assert (trouve.id if trouve else None) == attendu


def test_un_windows_n_a_pas_de_distribution():
    assert release_of(Device("d", "PC", Platform.WINDOWS, os_name="Ubuntu", os_version="24.04")) is None


@pytest.mark.parametrize("responsable, attendu", [
    (UBUNTU, True), ("Dimitri John Ledkov <dimitri.ledkov@canonical.com>", True), ("Debian Go Team <x@lists.alioth.debian.org>", True),
    ("Docker <support@docker.com>", False), ("", False),
])
def test_le_responsable_dit_si_un_paquet_vient_de_la_distribution(responsable, attendu):
    assert is_distribution_package(InstalledApp("inconnu-des-avis", "1", responsable), release_of(noble())) is attendu


# ── Correspondance ───────────────────────────────────────────────────────────

AVIS = InMemoryLinuxAdvisories({
    "ubuntu:noble": ubuntu_fixes(io.BytesIO(ubuntu_oval())),
    "debian:bookworm": debian_fixes(io.BytesIO(debian_tracker()), ["bookworm"])["bookworm"],
    "redhat:9": rpm_fixes(io.BytesIO(redhat_archive()), REDHAT, ["9"])["9"],
    "rocky:9": {
        "nghttp2": [Fix("CVE-2024-28182", "0:1.43.0-5.el9_4.3")],
        # Nommés les deux fois : le binaire fait foi. L'époque de la source n'est pas donnée par rpm.
        "bind": [Fix("CVE-2026-31", "32:9.16-9.el9")], "bind-libs": [Fix("CVE-2026-31", "32:9.16-3.el9")],
        "kernel": [Fix("CVE-2026-32", "0:5.14.0-611.el9_7")],
    },
    "redhat:8": {"podman": [Fix("CVE-2026-33", "4:4.9.4-3.module+el8.10.0+1", stream="container-tools:rhel8")]},
}, records=[CveRecord("CVE-2026-1001", "Overflow in OpenSSL.", "high", 8.1)])
KEV = InMemoryKevCatalog([KevEntry("CVE-2026-2000")])


def vulnerables(appareil):
    index, notes = LinuxPackageIndex.build([appareil], AVIS, KEV)
    assert notes == []
    return index.for_device(appareil)


def noble(*paquets, noyau=None):
    return linux("Ubuntu", "24.04.1 LTS (Noble Numbat)", *paquets, noyau=noyau)


def test_les_paquets_binaires_d_une_source_font_un_seul_probleme():
    [openssl] = vulnerables(noble(
        InstalledApp("openssl", "3.0.13-0ubuntu3.10", UBUNTU), InstalledApp("libssl3t64", "3.0.13-0ubuntu3.10", UBUNTU, "openssl")))

    assert (openssl.name, openssl.installed, openssl.fixed_in) == ("openssl", ("libssl3t64", "openssl"), "3.0.13-0ubuntu3.18")
    assert [(v.cve_id, v.record.cvss) for v in openssl.vulnerabilities] == [("CVE-2026-107493", 7.7)]


def test_la_plus_urgente_est_celle_qu_exploitent_des_attaquants():
    [openssl] = vulnerables(noble(InstalledApp("openssl", "3.0.13-0ubuntu3", UBUNTU)))

    assert [v.cve_id for v in openssl.vulnerabilities] == ["CVE-2026-2000", "CVE-2026-107493"]
    assert [v.cve_id for v in openssl.exploited] == ["CVE-2026-2000"]


def test_un_paquet_a_jour_n_a_rien_meme_si_sa_version_amont_est_ancienne():
    assert vulnerables(noble(InstalledApp("openssl", "3.0.13-0ubuntu3.18", UBUNTU))) == []


def test_la_version_du_paquet_source_fait_foi():
    # Un binaire peut porter un autre numéro que la source dont il vient.
    assert source_of(InstalledApp("libfoo", "2:9.9", None, "openssl (3.0.13-0ubuntu3.10)")) == ("openssl", "3.0.13-0ubuntu3.10")
    [openssl] = vulnerables(noble(InstalledApp("libfoo", "2:9.9", UBUNTU, "openssl (3.0.13-0ubuntu3.10)")))

    assert openssl.version == "3.0.13-0ubuntu3.10"


def test_un_correctif_ubuntu_pro_est_a_part():
    [sevenzip] = vulnerables(noble(InstalledApp("7zip", "23.01+dfsg-11", UBUNTU)))

    assert sevenzip.paid is True


def image(version, source="linux-signed"):
    return InstalledApp(f"linux-image-{version}-generic", f"{version}.{version.split('-')[1]}", UBUNTU, source)


def test_seul_le_noyau_en_marche_est_juge():
    anciens = (image("6.8.0-31"), image("6.8.0-155"), InstalledApp("linux-libc-dev", "6.8.0-31.31", UBUNTU, "linux"),
               InstalledApp("linux-modules-6.8.0-31-generic", "6.8.0-31.31", UBUNTU, "linux"))

    [demarre_sur_l_ancien] = vulnerables(noble(*anciens, noyau="6.8.0-31-generic"))

    assert vulnerables(noble(*anciens, noyau="6.8.0-155-generic")) == [] == vulnerables(noble(*anciens))
    assert (demarre_sur_l_ancien.is_kernel, demarre_sur_l_ancien.name, demarre_sur_l_ancien.newer_kernel) == (True, "linux", "6.8.0-155.155")
    assert len(demarre_sur_l_ancien.vulnerabilities) == 2


def test_le_noyau_debian_signe_est_celui_des_avis():
    [noyau] = vulnerables(linux("Debian GNU/Linux", "12 (bookworm)", InstalledApp(
        "linux-image-6.1.0-18-arm64", "6.1.76-1", "Debian Kernel Team <debian-kernel@lists.debian.org>", "linux-signed-arm64 (6.1.76+1)")))

    assert (noyau.name, noyau.fixed_in, noyau.newer_kernel) == ("linux", "6.1.195-1", None)


def test_un_paquet_du_noyau_plus_recent_n_est_pas_un_noyau_en_attente():
    [noyau] = vulnerables(noble(image("6.8.0-31"), InstalledApp("linux-libc-dev", "6.8.0-155.155", UBUNTU, "linux"), noyau="6.8.0-31-generic"))

    assert (noyau.installed, noyau.newer_kernel) == (("linux-image-6.8.0-31-generic",), None)


@pytest.mark.parametrize("version", ["18.19.0-1nodesource1", "16.4-1.pgdg120+1", "1.26.2-1~bookworm", "8.3.1-1+0~20260101+deb.sury.org~noble+1"])
def test_un_paquet_d_un_depot_tiers_n_est_pas_juge_par_la_distribution(version):
    paquet = InstalledApp("openssl", version, "Quelqu'un <a@b.example>")
    de_l_editeur = InstalledApp("openssl", "1.0", "MariaDB Developers <developers@lists.mariadb.org>")

    assert vulnerables(noble(de_l_editeur)) == []

    assert not is_distribution_package(paquet, release_of(noble()), in_advisories=True)
    assert vulnerables(noble(paquet)) == []


# ── Famille Red Hat ──────────────────────────────────────────────────────────

RH = "Red Hat, Inc."


def rhel(*paquets, noyau=None):
    return linux("Red Hat Enterprise Linux", "9.4 (Plow)", *paquets, noyau=noyau)


def test_un_paquet_rhel_est_compare_a_l_avis_de_red_hat():
    [openssl] = vulnerables(rhel(InstalledApp("openssl-libs", "1:3.0.7-27.el9", RH, "openssl (3.0.7-27.el9)")))

    assert (openssl.name, openssl.installed, openssl.fixed_in) == ("openssl", ("openssl-libs",), "1:3.2.2-6.el9_5")
    assert (openssl.vulnerabilities[0].record.summary, openssl.vulnerabilities[0].record.cvss) == ("Overflow in OpenSSL.", 8.1)


def test_un_flux_de_module_n_est_pas_compare_a_un_autre():
    nodejs18 = (InstalledApp("nodejs", "1:18.20.4-1.module+el9.4.0+1", RH, "nodejs (18.20.4-1.module+el9.4.0+1)"),
                InstalledApp("npm", "1:10.7.0-1.18.20.4.1.module+el9.4.0+1", RH, "nodejs (18.20.4-1.module+el9.4.0+1)"))
    ancien = InstalledApp("nodejs", "1:18.19.0-1.module+el9.4.0+1", RH)

    assert vulnerables(rhel(*nodejs18)) == []
    assert [v.cve_id for p in vulnerables(rhel(ancien)) for v in p.vulnerabilities] == ["CVE-2026-1003"]


def test_un_paquet_hors_module_n_est_pas_compare_aux_modules():
    assert vulnerables(rhel(InstalledApp("nodejs", "1:18.1.0-8.el9_4", RH))) == []


def test_un_module_n_est_pas_compare_aux_paquets_hors_module():
    avis = InMemoryLinuxAdvisories({"redhat:9": {"nodejs": [Fix("CVE-2026-9", "1:20.0.0-1.el9")]}})
    module = rhel(InstalledApp("nodejs", "1:18.20.4-1.module+el9.4.0+1", RH))

    assert LinuxPackageIndex.build([module], avis, KEV)[0].for_device(module) == []


def test_un_module_au_flux_unique_est_toujours_compare():
    rhel8 = linux("Red Hat Enterprise Linux", "8.10", InstalledApp("podman", "4:4.9.4-1.module+el8.10.0+1", RH))

    assert [p.name for p in vulnerables(rhel8)] == ["podman"]


def test_red_hat_nomme_chaque_paquet_touche_les_autres_ne_le_sont_pas():
    assert vulnerables(rhel(InstalledApp("openssl-perl", "1:3.0.7-27.el9", RH, "openssl (3.0.7-27.el9)"))) == []


def test_le_noyau_rhel_en_marche_est_juge_une_seule_fois():
    paquets = [InstalledApp(n, f"5.14.0-{r}", RH, f"kernel (5.14.0-{r})") for n in ("kernel", "kernel-core", "kernel-headers", "perf") for r in ("427.el9", "611.el9_7")]

    [noyau] = vulnerables(rhel(*paquets, noyau="5.14.0-427.el9.x86_64"))

    assert (noyau.is_kernel, noyau.installed, noyau.version, noyau.newer_kernel) == (True, ("kernel-core",), "5.14.0-427.el9", "5.14.0-611.el9_7")
    assert vulnerables(rhel(*paquets, noyau="5.14.0-611.el9_7.x86_64")) == []


def test_un_paquet_epel_n_est_pas_juge():
    assert vulnerables(rhel(InstalledApp("openssl-libs", "1:3.0.7-27.el9", "Fedora Project"))) == []


def test_rocky_nomme_parfois_le_seul_paquet_source():
    rocky = "Rocky Enterprise Software Foundation"
    avant = InstalledApp("libnghttp2", "1.43.0-5.el9", rocky, "nghttp2 (1.43.0-5.el9)")
    apres = InstalledApp("libnghttp2", "1.43.0-6.el9_8.2", rocky, "nghttp2 (1.43.0-6.el9_8.2)")

    assert [p.name for p in vulnerables(linux("Rocky Linux", "9.3", avant))] == ["nghttp2"]
    assert vulnerables(linux("Rocky Linux", "9.3", apres)) == []


@pytest.mark.parametrize("nom, version, source, attendu", [
    ("bind-libs", "32:9.16-5.el9", "bind (9.16-5.el9)", []),  # l'avis du binaire le dit corrigé
    ("bind-utils", "32:9.16-9.el9", "bind (9.16-9.el9)", []),  # même version, sans l'époque
    ("bind-utils", "32:9.16-5.el9", "bind (9.16-5.el9)", ["bind"]),
    ("perf", "5.14.0-427.el9", "kernel (5.14.0-427.el9)", []),  # un outil, pas le noyau
])
def test_l_avis_sur_la_source_ne_contredit_pas_celui_sur_le_paquet(nom, version, source, attendu):
    rocky = InstalledApp(nom, version, "Rocky Enterprise Software Foundation", source)

    assert [p.name for p in vulnerables(linux("Rocky Linux", "9.3", rocky))] == attendu


# ── Parc ─────────────────────────────────────────────────────────────────────

class AvisEspion(InMemoryLinuxAdvisories):
    def __init__(self):
        super().__init__({"ubuntu:noble": {"openssl": [Fix("CVE-2026-2000", "9")]}})
        self.prepares, self.decrits = [], []

    def prepare(self, releases):
        self.prepares.append(sorted(r.id for r in releases))
        return ["un manque"]

    def describe(self, cve_ids):
        self.decrits.append(sorted(cve_ids))
        return super().describe(cve_ids)


def test_seules_les_distributions_du_parc_sont_demandees_une_seule_fois():
    avis = AvisEspion()
    parc = [noble(InstalledApp("openssl", "3", UBUNTU)) for _ in range(3)] + [linux("Arch Linux", "1", InstalledApp("a", "1"))]

    index, notes = LinuxPackageIndex.build(parc, avis, KEV)
    [index.for_device(appareil) for appareil in parc]

    assert (avis.prepares, avis.decrits, notes) == ([["ubuntu:noble"]], [["CVE-2026-2000"]], ["un manque"])


def test_un_parc_sans_linux_ne_telecharge_rien():
    avis = AvisEspion()

    _, notes = LinuxPackageIndex.build([Device("d", "PC", Platform.WINDOWS, apps=(InstalledApp("7-Zip", "24"),))], avis, KEV)

    assert (avis.prepares, notes) == ([], [])
