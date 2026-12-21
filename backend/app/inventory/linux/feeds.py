"""
The distributions' security advisories, reduced to what matching needs: for
each package, the CVEs fixed and the version that fixes each.

Read from files (they weigh up to 100 MB once unpacked) piece by piece, so
that the worker never holds a whole one in memory. CVEs without a fix are
left out: there is nothing to install yet.
"""
from __future__ import annotations

import bz2
import codecs
import json
import re
import zipfile
from collections import defaultdict
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from typing import IO
from xml.etree import ElementTree

from app.inventory.linux.releases import ALMA, REDHAT, ROCKY
from app.inventory.linux.versions import rpm_compare

_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_CHUNK = 4 * 1024 * 1024
_MAX_ADVISORY_BYTES = 32 * 1024 * 1024


class FeedFormatError(ValueError):
    """The document is not what the distribution used to publish."""


@dataclass(frozen=True)
class Fix:
    cve_id: str
    version: str  # the package version that contains the fix
    cvss: float | None = None  # when the distribution gives it
    minor: bool = False  # the distribution rates it low, whatever its CVSS
    stream: str | None = None  # module stream ("nodejs:18"), Red Hat family

    @property
    def paid(self) -> bool:
        """Published in Ubuntu Pro only (Expanded Security Maintenance)."""
        return "esm" in self.version

    def to_row(self) -> list:
        return [self.cve_id, self.version, self.cvss, self.minor, self.stream]


Fixes = dict[str, list[Fix]]  # by package


# ── Debian: the security tracker's JSON, by source package ───────────────────

_DEBIAN_IGNORED = {"unimportant", "end-of-life"}


def debian_fixes(document: IO[bytes], codenames: Collection[str]) -> dict[str, Fixes]:
    """{codename: fixes}, from one document covering every release."""
    found: dict[str, Fixes] = {codename: {} for codename in codenames}
    for package, cves in _members(document):
        for cve_id, entry in cves.items():
            if not _CVE.fullmatch(cve_id):
                continue  # "TEMP-0000000-…": no CVE assigned yet
            for codename in codenames:
                release = (entry.get("releases") or {}).get(codename) or {}
                version, urgency = release.get("fixed_version"), (release.get("urgency") or "").rstrip("*")
                # "0": this release never had the vulnerable code.
                if release.get("status") != "resolved" or not version or version == "0" or urgency in _DEBIAN_IGNORED:
                    continue
                found[codename].setdefault(package, []).append(Fix(cve_id, version, minor=urgency == "low"))
    return found


def _members(document: IO[bytes]) -> Iterator[tuple[str, dict]]:
    """The members of a JSON object of objects, one at a time."""
    decode, utf8 = json.JSONDecoder().raw_decode, codecs.getincrementaldecoder("utf-8")()
    buffer, position, ended = "", 0, False
    opened = False
    while True:
        try:
            position = _SEPARATORS.match(buffer, position).end()
            if not opened:
                position = _expect("{", buffer, position)
                opened = True
                continue
            if buffer[position:position + 1] == "}":
                return
            key, end = decode(buffer, position)
            end = _expect(":", buffer, _SEPARATORS.match(buffer, end).end())
            value, end = decode(buffer, _SEPARATORS.match(buffer, end).end())
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            if ended:
                raise FeedFormatError("the document is cut short, or is not the expected JSON") from exc
            chunk = document.read(_CHUNK)
            ended = not chunk
            buffer, position = buffer[position:] + utf8.decode(chunk, final=ended), 0
            continue
        if not isinstance(key, str) or not isinstance(value, dict):
            raise FeedFormatError("an object of objects was expected")
        position = end
        yield key, value


_SEPARATORS = re.compile(r"[\s,]*")


def _expect(char: str, buffer: str, position: int) -> int:
    if buffer[position:position + 1] != char:
        raise json.JSONDecodeError(f"{char!r} expected", buffer, position)
    return position + 1


# ── Ubuntu: Canonical's OVAL, one file per release, by source package ────────

_OVAL = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
# "(CVE-2024-2199) 389-ds-base package in noble was vulnerable but has been
# fixed (note: '2.4.5+dfsg1-1ubuntu0.1~esm1')."; kernels are worded otherwise
# and do not name the CVE: the test they refer to does the link.
_FIXED_IN = re.compile(r"has been fixed \(note: '([^']+)'\)")
_UBUNTU_MINOR = {"low", "negligible"}


def ubuntu_fixes(document: IO[bytes]) -> Fixes:
    """``document`` is the bzip2 file com.ubuntu.<codename>.pkg.oval.xml.bz2."""
    fixes: Fixes = {}
    recognised = False
    try:
        for _, element in ElementTree.iterparse(bz2.open(document)):
            if element.tag == f"{_OVAL}definitions":
                break  # what follows (tests, objects, states) is not needed
            if element.tag != f"{_OVAL}definition":
                continue
            recognised = True
            package = element.findtext(f"{_OVAL}metadata/{_OVAL}title") or ""
            found = _ubuntu_package(element) if element.get("class") == "vulnerability" else []
            if package and found:
                fixes[package] = found
            element.clear()
    except (ElementTree.ParseError, OSError, EOFError) as exc:
        raise FeedFormatError(f"unreadable OVAL document: {exc}") from exc
    if not recognised:
        raise FeedFormatError("no definition in the OVAL document")
    return fixes


def _ubuntu_package(definition: ElementTree.Element) -> list[Fix]:
    by_cve, by_test = {}, {}
    for criterion in definition.iter(f"{_OVAL}criterion"):
        comment = criterion.get("comment") or ""
        fixed = _FIXED_IN.search(comment)
        if fixed is None:
            continue
        named = _CVE.search(comment)
        if named:
            by_cve[named.group()] = fixed.group(1)
        by_test[criterion.get("test_ref")] = fixed.group(1)
    fixes = {}
    for cve in definition.iter(f"{_OVAL}cve"):
        cve_id = (cve.text or "").strip()
        version = by_cve.get(cve_id) or by_test.get(cve.get("test_ref"))
        if version and _CVE.fullmatch(cve_id):
            fixes[cve_id] = Fix(cve_id, version, _score(cve.get("cvss_score")), (cve.get("priority") or "") in _UBUNTU_MINOR)
    return list(fixes.values())


def _score(text: str | None) -> float | None:
    try:
        score = float(text or "")
    except ValueError:
        return None
    return score if 0 < score <= 10 else None


# ── Red Hat, Rocky Linux, AlmaLinux: OSV archives, by binary package ─────────

# "Red Hat Security Advisory: nodejs:18 security update", "Important: php:8.2 …"
_STREAM = re.compile(r"(?:^|[\s:])([A-Za-z][\w.+-]*:[\w.+-]+)\s")
_ECOSYSTEM = {
    REDHAT: re.compile(r"Red Hat:enterprise_linux:(\d+)(?:[.:]|$)"),
    ROCKY: re.compile(r"Rocky Linux:(\d+)$"),
    ALMA: re.compile(r"AlmaLinux:(\d+)$"),
}
_NOT_INSTALLED = ("-debuginfo", "-debugsource")
# Of a kernel's forty packages, those that are the kernel itself.
_KERNEL_PART = re.compile(r"^(kernel-(?!core$|rt$|rt-core$|64k$|64k-core$)|bpftool|perf$|python3-perf$)")
MODULE_MARK = "module"


def rpm_fixes(document: IO[bytes], distribution: str, majors: Collection[str]) -> dict[str, Fixes]:
    """{major version: fixes}, from the OSV archive of a distribution (one
    JSON file per advisory)."""
    lowest: dict[str, dict[tuple[str, str | None, str], str]] = {major: {} for major in majors}
    ecosystem, recognised = _ECOSYSTEM[distribution], False
    try:
        with zipfile.ZipFile(document) as archive:
            for info in archive.infolist():
                if not info.filename.endswith(".json") or info.file_size > _MAX_ADVISORY_BYTES:
                    continue
                advisory = json.loads(archive.read(info))
                recognised = recognised or "affected" in advisory
                if not advisory.get("withdrawn"):
                    _add_advisory(advisory, ecosystem, lowest)
    except (zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise FeedFormatError(f"unreadable OSV archive: {exc}") from exc
    if not recognised:
        raise FeedFormatError("no advisory in the OSV archive")
    result: dict[str, Fixes] = {}
    for major, versions in lowest.items():
        fixes: Fixes = defaultdict(list)
        for (package, stream, cve_id), version in versions.items():
            fixes[package].append(Fix(cve_id, version, stream=stream))
        result[major] = dict(fixes)
    return result


def _add_advisory(advisory: dict, ecosystem: re.Pattern[str], lowest: dict[str, dict]) -> None:
    cves = sorted({c for key in ("upstream", "related", "aliases") for c in advisory.get(key) or () if _CVE.fullmatch(c)})
    if not cves:
        return
    stream = _STREAM.search(f"{advisory.get('summary') or ''} ")
    for affected in advisory.get("affected") or ():
        package = affected.get("package") or {}
        name, release = package.get("name") or "", ecosystem.match(package.get("ecosystem") or "")
        if release is None or release.group(1) not in lowest or not name or name.endswith(_NOT_INSTALLED) or _KERNEL_PART.match(name):
            continue
        for version in _fixed_versions(affected):
            in_module = MODULE_MARK in version
            if in_module and stream is None:
                continue  # which stream it is for is not said: comparing would mix them
            for cve_id in cves:
                key = (name, stream.group(1) if in_module else None, cve_id)
                known = lowest[release.group(1)].get(key)
                # A CVE fixed again in the next minor release was already
                # fixed in this one: the first fix counts.
                if known is None or rpm_compare(version, known) < 0:
                    lowest[release.group(1)][key] = version


def _fixed_versions(affected: dict) -> Iterator[str]:
    for bounds in affected.get("ranges") or ():
        for event in bounds.get("events") or ():
            if event.get("fixed"):
                yield event["fixed"]
