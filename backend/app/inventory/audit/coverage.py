"""
Which installed applications are compared with known CVEs, and with what.

Shown next to each application: without it, an application nobody checks
looks as clean as one that was checked and found clean.
"""
from __future__ import annotations

from collections.abc import Collection
from enum import StrEnum

from app.inventory.audit.cves import identify_linux_app, identify_software, usable_version
from app.inventory.domain import Device, InstalledApp, Platform
from app.inventory.linux.packages import is_distribution_package, source_of
from app.inventory.linux.releases import LinuxRelease


class CveCheck(StrEnum):
    NVD = "nvd"  # version ranges of the NVD catalog
    DISTRIBUTION = "distribution"  # the Linux distribution's security advisories
    NONE = "none"


def cve_check(device: Device, app: InstalledApp, release: LinuxRelease | None = None, in_advisories: Collection[str] = ()) -> CveCheck:
    """``release``: the device's, when its advisories are loaded;
    ``in_advisories``: the source packages they name, among the device's."""
    if device.platform is not Platform.LINUX:
        identity = identify_software(app.name, device.platform)
        return CveCheck.NVD if identity and usable_version(identity, app) else CveCheck.NONE
    if not app.version:
        return CveCheck.NONE
    if release is not None and is_distribution_package(app, release, in_advisories=source_of(app)[0] in in_advisories):
        return CveCheck.DISTRIBUTION
    return CveCheck.NVD if identify_linux_app(app) else CveCheck.NONE
