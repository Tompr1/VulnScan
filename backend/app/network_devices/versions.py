"""
Versions of network operating systems, and the ranges NVD gives for them.

Apart from ``app.cve.version_cmp``: vendors number their releases in ways it
cannot read, and it leaves an unreadable bound out of the comparison. NVD has
such bounds for Aruba ("< 6.4.4.8-4.2.4.21", "< a.15.16.0026"): left out, every
device would have the CVE. Here a bound that cannot be read matches nothing.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from app.cve.cpe import ANY, Cpe, CpeMatch

VersionKey = tuple[int, ...]

# An optional hardware prefix (FL.10.13.1101, WC.16.11.0028, a.15.16.0026), the
# numbers, sometimes a second version (6.4.4.8-4.2.4.21), sometimes "-FIPS".
_VERSION = re.compile(r"(?:[a-z]{1,2}\.)?(\d+(?:\.\d+)*)(?:-(\d+(?:\.\d+)*))?(?:[-_]fips)?", re.IGNORECASE)


def version_key(text: str | None) -> VersionKey | None:
    """What orders two versions of one system; None when it cannot be read."""
    found = _VERSION.fullmatch((text or "").strip())
    if found is None:
        return None
    numbers = [int(n) for part in found.groups() if part for n in part.split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:  # 7.4 and 7.4.0 are the same
        numbers.pop()
    return tuple(numbers)


# 15.2(7)E3, 17.9.4a, 9.12(4)67, 7.3(13)N1(1). NVD writes 15.2\\(7\\)e3, and 9.12.4.67 for an ASA.
_CISCO = re.compile(r"\d+\.\d+(?:[.()]|\d|[a-z])*", re.IGNORECASE)
_LETTERS = 1_000_000  # above any number: a letter is never taken for one


def cisco_key(text: str | None) -> VersionKey | None:
    """:func:`version_key` for Cisco. The letters of a release train (E, M,
    SE…) tell it from another; they do not say which came first."""
    text = (text or "").strip().replace("\\", "").lower()
    if not _CISCO.fullmatch(text):
        return None
    parts = [int(p) if p.isdigit() else _LETTERS + int.from_bytes(p.encode()) for p in re.findall(r"\d+|[a-z]+", text)]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


# Sophos Firewall. Its API only gives the release line: "22.0.x".
_LINE = re.compile(r"(\d+\.\d+)\.x")
_MAINTENANCE = re.compile(r"(?:mr|maintenance_release)[-_]?(\d+)")
_MOST_MAINTENANCE = 25  # 17.5 went to 17


def possible_keys(text: str | None, key_of: Callable[[str | None], VersionKey | None] = version_key) -> list[VersionKey]:
    """Every version it may be: one, or each maintenance release of a line."""
    line = _LINE.fullmatch((text or "").strip())
    keys = [key_of(f"{line[1]}.{n}") for n in range(_MOST_MAINTENANCE + 1)] if line else [key_of(text)]
    return [k for k in keys if k is not None]


def sophos_names(cpe: Cpe, installed: VersionKey) -> bool:
    """Whether NVD names this release: it writes 17.5.9 as "17.5", update
    "maintenance_release9", and a whole line as "17.5" with any update."""
    named = version_key(cpe.version)
    if named is None:
        return False
    release, line = (*installed, 0, 0)[:3], (*named, 0, 0)[:3]
    if maintenance := _MAINTENANCE.match(cpe.update):
        return release == (*line[:2], int(maintenance[1]))
    return release[:2] == line[:2] if cpe.update == ANY and cpe.version.count(".") == 1 else release == line


def is_affected(match: CpeMatch, installed: VersionKey,
                key_of: Callable[[str | None], VersionKey | None] = version_key,
                names: Callable[[Cpe, VersionKey], bool] | None = None) -> bool:
    """Whether this NVD entry names the installed version. One naming no
    version at all cannot tell a fixed device from a vulnerable one: no."""
    versions = match.versions
    if versions.is_unbounded and names is not None:
        return names(match.cpe, installed)
    if versions.is_unbounded:
        return match.cpe.version not in (ANY, "-") and key_of(match.cpe.version) == installed
    for bound, holds in (
        (versions.start_including, lambda key: installed >= key),
        (versions.start_excluding, lambda key: installed > key),
        (versions.end_including, lambda key: installed <= key),
        (versions.end_excluding, lambda key: installed < key),
    ):
        if bound:
            key = key_of(bound)
            if key is None or not holds(key):
                return False
    return True
