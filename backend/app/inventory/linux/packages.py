"""
Installed packages -> CVEs their distribution has fixed in a later version.

A package is judged only against the advisories of the distribution it comes
from: one installed from a vendor's or a community repository has its own
version numbers, that no advisory here speaks about. Kernels are apart:
several stay installed side by side, and only the one running matters.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, replace
from functools import cmp_to_key

from app.cve.kev import KevCatalog, KevEntry
from app.cve.matcher import CveRecord
from app.inventory.domain import Device, InstalledApp
from app.inventory.linux.advisories import InMemoryLinuxAdvisories, LinuxAdvisories
from app.inventory.linux.feeds import MODULE_MARK, Fix, Fixes
from app.inventory.linux.releases import ROCKY, LinuxRelease, release_of
from app.inventory.linux.versions import deb_compare, rpm_compare

_DEB_SOURCE = re.compile(r"^(\S+)(?:\s+\((\S+)\))?$")
_DEB_KERNEL_IMAGE = re.compile(r"^linux-image-(?:unsigned-)?\d")
_DEB_KERNEL_PART = re.compile(
    r"^linux-(image|modules|headers|tools|cloud-tools|buildinfo|libc-dev|kbuild|compiler|doc|source|perf|config|support|cpupower)\b")
_DEB_SIGNED_ARCH = re.compile(r"^linux-signed-(amd64|arm64|i386|armhf)$")
RPM_KERNEL_IMAGE = re.compile(r"^kernel(-rt|-64k)?(-core)?$")

# Repositories that rebuild distribution packages under the same names.
_FOREIGN_VERSION = re.compile(r"nodesource|pgdg|\+deb\.sury|sury\.org|~ppa|ppa\d|~(bullseye|bookworm|trixie|focal|jammy|noble)\b", re.IGNORECASE)
# Publishers of a Debian package their own repository also builds.
_FOREIGN_PUBLISHER = re.compile(r"@(?:[\w-]+\.)*(mozilla\.com|nginx\.com|f5\.com|nodesource\.com|oss\.oracle\.com|mariadb\.org|docker\.com)", re.IGNORECASE)
_DEB_MAINTAINER = re.compile(r"ubuntu|debian|@canonical\.com", re.IGNORECASE)
_RPM_VENDOR = re.compile(r"^(red hat, inc|rocky enterprise software foundation|almalinux)", re.IGNORECASE)


@dataclass(frozen=True)
class PackageVulnerability:
    record: CveRecord
    fixed_in: str
    minor: bool = False
    kev: KevEntry | None = None

    @property
    def cve_id(self) -> str:
        return self.record.cve_id

    @property
    def urgency(self) -> tuple:
        """Sort key, most urgent first: exploited, then CVSS, then newest."""
        year, number = (int(part) for part in self.cve_id.split("-")[1:3])
        return self.kev is None, self.minor, -(self.record.cvss or 0.0), -year, -number


@dataclass(frozen=True)
class VulnerablePackage:
    """A source package whose installed version misses fixes."""

    release: LinuxRelease
    name: str
    version: str
    installed: tuple[str, ...]  # the binary packages built from it
    vulnerabilities: tuple[PackageVulnerability, ...]
    fixed_in: str  # the version that fixes them all
    paid: bool = False  # the fixes are in Ubuntu Pro only
    is_kernel: bool = False
    newer_kernel: str | None = None  # installed, but the device still runs this one

    @property
    def exploited(self) -> list[PackageVulnerability]:
        return [v for v in self.vulnerabilities if v.kev is not None]


@dataclass(frozen=True)
class _Candidate:
    """What is looked up: a package of the advisories, at a version."""

    package: str
    version: str
    group: str  # the source package its issue is about
    app: InstalledApp
    is_kernel: bool = False
    newer_kernel: str | None = None


# ── What is installed ────────────────────────────────────────────────────────

def source_of(app: InstalledApp) -> tuple[str, str]:
    """(source package, its version): dpkg names them only when they differ
    from the package's, "util-linux (2.39.3-9)"."""
    found = _DEB_SOURCE.match(app.source or "")
    name, version = found.groups() if found else (None, None)
    return name or app.name, version or app.version or ""


def is_distribution_package(app: InstalledApp, release: LinuxRelease, in_advisories: bool = False) -> bool:
    """Whether the package comes from the distribution itself."""
    publisher = app.publisher or ""
    if release.uses_rpm:
        return bool(_RPM_VENDOR.match(publisher))
    if _FOREIGN_VERSION.search(app.version or "") or _FOREIGN_PUBLISHER.search(publisher):
        return False
    # Debian's maintainers sign with addresses of their own: a package its
    # advisories name is one of its packages.
    return in_advisories or bool(_DEB_MAINTAINER.search(publisher))


def _candidates(device: Device, release: LinuxRelease) -> list[_Candidate]:
    return _rpm_candidates(device) if release.uses_rpm else _deb_candidates(device)


def _deb_candidates(device: Device) -> list[_Candidate]:
    found, kernels = [], []
    for app in device.apps:
        if not app.version:
            continue
        source, version = source_of(app)
        if source.startswith("linux") and _DEB_KERNEL_PART.match(app.name):
            if _DEB_KERNEL_IMAGE.match(app.name):
                kernels.append((app, _kernel_source(source)))
            continue
        found.append(_Candidate(source, version, source, app))
    return found + _running_kernel(
        kernels, deb_compare, lambda app: bool(device.kernel_version) and app.name.endswith(f"-{device.kernel_version}"))


def _kernel_source(source: str) -> str:
    """Advisories are about the unsigned source: linux-signed-aws -> linux-aws."""
    return "linux" if _DEB_SIGNED_ARCH.match(source) else source.replace("-signed", "", 1)


def _rpm_candidates(device: Device) -> list[_Candidate]:
    found, images = [], []
    for app in device.apps:
        if not app.version:
            continue
        source = source_of(app)[0]
        if RPM_KERNEL_IMAGE.match(app.name):
            images.append((app, app.name))
        elif source not in ("kernel", "kernel-rt"):  # perf, kernel-headers…: not what runs
            found.append(_Candidate(app.name, app.version, source, app))
    # "kernel" is an empty package next to "kernel-core", since RHEL 8.
    images = [i for i in images if i[1].endswith("-core")] or images
    return found + _running_kernel(
        images, rpm_compare,
        lambda app: bool(device.kernel_version) and device.kernel_version.startswith(f"{app.version.split(':')[-1]}."))


def _running_kernel(images: Sequence[tuple[InstalledApp, str]], compare, is_running) -> list[_Candidate]:
    """The kernel in use; the newest installed when the device does not say."""
    if not images:
        return []
    ordered = sorted(images, key=cmp_to_key(lambda a, b: compare(a[0].version, b[0].version)))
    newest = ordered[-1]
    app, package = next((image for image in ordered if is_running(image[0])), newest)
    newer = newest[0].version if compare(app.version, newest[0].version) < 0 else None
    return [_Candidate(package, app.version, package, app, is_kernel=True, newer_kernel=newer)]


# ── Module streams (Red Hat family) ──────────────────────────────────────────

def _stream_applies(stream: str, app: InstalledApp, apps: Collection[InstalledApp]) -> bool:
    """Whether the device follows this stream of the module: osquery does not
    say so, the version of the module's packages does (nodejs 18.19 -> "18")."""
    module, _, number = stream.partition(":")
    if not number[:1].isdigit():  # "container-tools:rhel8": the only stream
        return True
    versions = [a.version for a in apps if a.version and (a.name == module or a.name.startswith(f"{module}-"))]
    return any(_upstream(v) == number or _upstream(v).startswith(f"{number}.") for v in (app.version or "", *versions))


def _upstream(version: str) -> str:
    return version.split(":")[-1].split("-")[0]


# ── Matching ─────────────────────────────────────────────────────────────────

def missing_fixes(candidate: _Candidate, fixes: Sequence[Fix], device: Device, release: LinuxRelease) -> list[Fix]:
    if not release.uses_rpm:
        return [f for f in fixes if deb_compare(candidate.version, f.version) < 0]
    in_module = MODULE_MARK in candidate.version
    applies = {None: not in_module}
    for stream in {f.stream for f in fixes if f.stream}:
        applies[stream] = in_module and _stream_applies(stream, candidate.app, device.apps)
    return [f for f in fixes if applies[f.stream] and rpm_compare(candidate.version, f.version) < 0]


class LinuxPackageIndex:
    """The advisories of the fleet's Linux devices, read once per audit."""

    def __init__(self, advisories: LinuxAdvisories, kev: KevCatalog | None = None) -> None:
        self._advisories = advisories
        self._kev = kev
        self._fixes: dict[LinuxRelease, Fixes] = {}
        self._records: dict[str, CveRecord] = {}  # 300 devices mostly share their CVEs

    @classmethod
    def empty(cls) -> LinuxPackageIndex:
        return cls(InMemoryLinuxAdvisories())

    @classmethod
    def build(cls, devices: Iterable[Device], advisories: LinuxAdvisories, kev: KevCatalog) -> tuple[LinuxPackageIndex, list[str]]:
        """The index, and the gaps to report."""
        index = cls(advisories, kev)
        wanted: dict[LinuxRelease, set[str]] = defaultdict(set)
        for device in devices:
            release = release_of(device)
            if release is not None and device.apps:
                wanted[release].update(name for c in _candidates(device, release) for name in (c.package, c.group))
        notes = advisories.prepare(wanted) if wanted else []
        for release, packages in wanted.items():
            index._fixes[release] = advisories.fixes(release, packages)
        return index, notes

    def for_device(self, device: Device) -> list[VulnerablePackage]:
        release = release_of(device)
        fixes = self._fixes.get(release) if release else None
        if not fixes:
            return []
        groups: dict[tuple[str, bool], list[tuple[_Candidate, list[Fix]]]] = defaultdict(list)
        for candidate in _candidates(device, release):
            known = fixes.get(candidate.package, [])
            by_source = fixes.get(candidate.group, []) if release.distribution == ROCKY and candidate.group != candidate.package else []
            if not (known or by_source) or not is_distribution_package(candidate.app, release, in_advisories=True):
                continue
            missing = missing_fixes(candidate, known, device, release)
            if by_source:
                # Rocky's archive often names the source package only
                # (nghttp2, not libnghttp2), without its epoch.
                named = {f.cve_id for f in known}
                source = replace(candidate, version=source_of(candidate.app)[1].split(":")[-1])
                missing += missing_fixes(source, [replace(f, version=f.version.split(":")[-1]) for f in by_source if f.cve_id not in named],
                                         device, release)
            for paid in (False, True):
                part = [f for f in missing if f.paid == paid]
                if part:
                    groups[(candidate.group, paid)].append((candidate, part))
        unread = {f.cve_id for found in groups.values() for _, part in found for f in part} - self._records.keys()
        if unread:
            described = self._advisories.describe(unread)
            self._records.update({cve_id: described.get(cve_id) or CveRecord(cve_id) for cve_id in unread})
        return [self._package(release, name, paid, found) for (name, paid), found in sorted(groups.items())]

    def _package(self, release: LinuxRelease, name: str, paid: bool, found: list[tuple[_Candidate, list[Fix]]]) -> VulnerablePackage:
        compare = rpm_compare if release.uses_rpm else deb_compare
        by_cve: dict[str, PackageVulnerability] = {}
        for _, missing in found:
            for fix in missing:
                by_cve.setdefault(fix.cve_id, self._vulnerability(fix))
        first = found[0][0]
        return VulnerablePackage(
            release=release,
            name=name,
            version=first.version,
            installed=tuple(sorted({c.app.name for c, _ in found})),
            vulnerabilities=tuple(sorted(by_cve.values(), key=lambda v: v.urgency)),
            fixed_in=max((f.version for _, missing in found for f in missing), key=cmp_to_key(compare)),
            paid=paid,
            is_kernel=first.is_kernel,
            newer_kernel=first.newer_kernel,
        )

    def _vulnerability(self, fix: Fix) -> PackageVulnerability:
        record = self._records[fix.cve_id]
        if fix.cvss is not None:
            record = CveRecord(record.cve_id, record.summary, record.severity, fix.cvss)
        return PackageVulnerability(record, fix.version, fix.minor, self._kev.get(fix.cve_id) if self._kev else None)

