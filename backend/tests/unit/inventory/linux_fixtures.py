"""Extraits, réduits, des documents publiés par les distributions."""
import bz2
import io
import json
import zipfile


def debian_tracker() -> bytes:
    def etat(status, fixed=None, urgency="not yet assigned"):
        return {"status": status, "urgency": urgency, "repositories": {"bookworm": "x"}, **({"fixed_version": fixed} if fixed else {})}

    return json.dumps({
        "openssl": {
            "CVE-2026-77696": {"description": "é", "releases": {"bookworm": etat("resolved", "3.0.22-1~deb12u2"), "trixie": etat("resolved", "3.5.9-1")}},
            "CVE-2026-9076": {"releases": {"bookworm": etat("resolved", "3.0.20-1~deb12u2", "low**")}},
            "CVE-2026-95691": {"releases": {"bookworm": etat("resolved", "0")}},  # jamais vulnérable
            "CVE-2026-11111": {"releases": {"bookworm": etat("open")}},  # pas encore corrigée
            "CVE-2026-11112": {"releases": {"bookworm": etat("undetermined", "9.9-1")}},
            "CVE-2010-0928": {"releases": {"bookworm": etat("resolved", "9.9-1", "unimportant")}},
            "TEMP-0000000-AB12CD": {"releases": {"bookworm": etat("resolved", "9.9-1")}},
        },
        "linux": {"CVE-2026-20001": {"releases": {"bookworm": etat("resolved", "6.1.195-1")}}},
        "vide": {},
    }).encode()


def ubuntu_oval() -> bytes:
    def definition(paquet, cves, criteres):
        balises = "".join(f'<cve priority="{p}" {f"cvss_score={chr(34)}{s}{chr(34)}" if s else ""} test_ref="{t}">{c}</cve>' for c, p, s, t in cves)
        lignes = "".join(f'<criterion test_ref="{t}" comment="{c}" />' for t, c in criteres)
        return (f'<definition class="vulnerability" id="x"><metadata><title>{paquet}</title><advisory>{balises}</advisory></metadata>'
                f"<criteria>{lignes}</criteria></definition>")

    corps = (
        '<definition class="inventory" id="i"><metadata><title>Check that Ubuntu is installed.</title></metadata></definition>'
        + definition("openssl", [("CVE-2026-107493", "medium", "7.7", "t1"), ("CVE-2026-2000", "low", "9.1", "t2")], [
            ("t1", "(CVE-2026-107493) openssl package in noble was vulnerable but has been fixed (note: '3.0.13-0ubuntu3.18')."),
            ("t2", "(CVE-2026-2000) openssl package in noble was vulnerable but has been fixed (note: '3.0.13-0ubuntu3.10').")])
        + definition("7zip", [("CVE-2023-52168", "medium", "8.4", "t3")], [
            ("t3", "(CVE-2023-52168) 7zip package in noble was vulnerable but has been fixed (note: '23.01+dfsg-11ubuntu0.1~esm2').")])
        + definition("linux", [("CVE-2026-20001", "high", "7.8", "k1"), ("CVE-2026-20002", "medium", "", "k2")], [
            ("k0", "Is kernel 'linux' running?"),
            ("k1", "'linux' kernel in noble was vulnerable but has been fixed (note: '6.8.0-35.35')."),
            ("k2", "'linux' kernel in noble was vulnerable but has been fixed (note: '6.8.0-155.155').")])
        + definition("attente", [("CVE-2026-3", "medium", "5.0", "t4")], [("t4", "(CVE-2026-3) attente package in noble is affected and needs fixing.")])
    )
    return bz2.compress(
        f'<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>{corps}</definitions><tests/></oval_definitions>'.encode())


def avis(id, cves, resume, paquets, ecosysteme="Red Hat:enterprise_linux:9::baseos", **extra):
    return {"id": id, "upstream": cves, "summary": resume, "affected": [
        {"package": {"name": n, "ecosystem": ecosysteme}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": v}]}]}
        for n, v in paquets], **extra}


def osv_archive(*avis_publies) -> bytes:
    sortie = io.BytesIO()
    with zipfile.ZipFile(sortie, "w") as archive:
        for a in avis_publies:
            archive.writestr(f"{a['id']}.json", json.dumps(a))
    return sortie.getvalue()


def redhat_archive() -> bytes:
    return osv_archive(
        avis("RHSA-2026:1", ["CVE-2026-1001"], "Red Hat Security Advisory: openssl security update",
             [("openssl", "1:3.5.9-1.el9_9"), ("openssl-libs", "1:3.5.9-1.el9_9"), ("openssl-libs-debuginfo", "1:3.5.9-1.el9_9")]),
        avis("RHSA-2026:2", ["CVE-2026-1001"], "Red Hat Security Advisory: openssl security update", [("openssl-libs", "1:3.2.2-6.el9_5")]),
        avis("RHSA-2026:3", ["CVE-2026-1003"], "Red Hat Security Advisory: nodejs:18 security update",
             [("nodejs", "1:18.20.4-1.module+el9.4.0+1"), ("npm", "1:10.7.0-1.18.20.4.1.module+el9.4.0+1")], "Red Hat:enterprise_linux:9::appstream"),
        avis("RHSA-2026:4", ["CVE-2026-1004"], "Red Hat Security Advisory: nodejs:20 security update",
             [("nodejs", "1:20.16.0-1.module+el9.4.0+1"), ("npm", "1:10.8.1-1.20.16.0.1.module+el9.4.0+1")], "Red Hat:enterprise_linux:9::appstream"),
        avis("RHSA-2026:5", ["CVE-2026-1005"], "Red Hat Security Advisory: kernel security update",
             [("kernel", "0:5.14.0-611.el9_7"), ("kernel-core", "0:5.14.0-611.el9_7"), ("kernel-headers", "0:5.14.0-611.el9_7"), ("perf", "0:5.14.0-611.el9_7")]),
        avis("RHSA-2026:6", ["CVE-2026-1006"], "Red Hat Security Advisory: annulé", [("bash", "0:9-1.el9")], withdrawn="2026-01-01T00:00:00Z"),
        avis("RHSA-2026:7", ["CVE-2026-1007"], "Red Hat Security Advisory: openshift", [("cri-o", "0:9-1.el9")], "Red Hat:openshift:4.16::el9"),
        avis("RHSA-2026:8", ["CVE-2026-1008"], "Red Hat Security Advisory: bash security update", [("bash", "0:5.3-1.el10_1")], "Red Hat:enterprise_linux:10.1"),
        avis("RHBA-2026:9", [], "Red Hat Bug Fix Advisory: tzdata", [("tzdata", "0:2026f-1.el9")]),
    )
