"""Which distribution release a device runs, among those whose advisories are read."""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.inventory.domain import Device, Platform

DEBIAN, UBUNTU, REDHAT, ROCKY, ALMA = "debian", "ubuntu", "redhat", "rocky", "almalinux"
_RPM = frozenset({REDHAT, ROCKY, ALMA})

# Tried in this order on the lower-cased OS name.
_DISTRIBUTIONS: tuple[tuple[str, str, str], ...] = (
    ("ubuntu", UBUNTU, "Ubuntu"),
    ("debian", DEBIAN, "Debian"),
    ("red hat enterprise linux", REDHAT, "Red Hat Enterprise Linux"),
    ("rhel", REDHAT, "Red Hat Enterprise Linux"),
    ("rocky", ROCKY, "Rocky Linux"),
    ("almalinux", ALMA, "AlmaLinux"),
)
# When the version does not carry the codename ("24.04.1 LTS (Noble Numbat)").
_CODENAMES = {
    DEBIAN: {"11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"},
    UBUNTU: {"18.04": "bionic", "20.04": "focal", "22.04": "jammy", "24.04": "noble", "25.10": "questing", "26.04": "resolute"},
}
_CODENAME = re.compile(r"\(([A-Za-z]+)")
_VERSION = re.compile(r"\d+(?:\.\d+)?")


@dataclass(frozen=True)
class LinuxRelease:
    distribution: str
    key: str  # codename (Debian, Ubuntu) or major version (Red Hat family)
    label: str

    @property
    def id(self) -> str:
        return f"{self.distribution}:{self.key}"

    @property
    def uses_rpm(self) -> bool:
        return self.distribution in _RPM


def release_of(device: Device) -> LinuxRelease | None:
    """None when the device is no Linux, or a distribution that is not covered."""
    if device.platform is not Platform.LINUX:
        return None
    name = device.os_name.strip().lower()
    found = next(((d, title) for prefix, d, title in _DISTRIBUTIONS if name.startswith(prefix)), None)
    version = _VERSION.search(device.os_version or "")
    if found is None:
        return None
    distribution, title = found
    if distribution in _RPM:
        return LinuxRelease(distribution, version.group().split(".")[0], f"{title} {version.group().split('.')[0]}") if version else None
    number = version.group() if version else ""
    if distribution == DEBIAN:
        number = number.split(".")[0]
    codename = _CODENAME.search(device.os_version or "")
    key = codename.group(1).lower() if codename else _CODENAMES[distribution].get(number)
    return LinuxRelease(distribution, key, f"{title} {number or key}") if key else None
