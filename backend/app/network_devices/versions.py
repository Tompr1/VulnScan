"""
Versions of network operating systems, and the ranges NVD gives for them.

Apart from ``app.cve.version_cmp``: vendors number their releases in ways it
cannot read, and it leaves an unreadable bound out of the comparison. NVD has
such bounds for Aruba ("< 6.4.4.8-4.2.4.21", "< a.15.16.0026"): left out, every
device would have the CVE. Here a bound that cannot be read matches nothing.
"""
from __future__ import annotations

import re

from app.cve.cpe import ANY, CpeMatch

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


def is_affected(match: CpeMatch, installed: VersionKey) -> bool:
    """Whether this NVD entry names the installed version. One naming no
    version at all cannot tell a fixed device from a vulnerable one: no."""
    versions = match.versions
    if versions.is_unbounded:
        return match.cpe.version not in (ANY, "-") and version_key(match.cpe.version) == installed
    for bound, holds in (
        (versions.start_including, lambda key: installed >= key),
        (versions.start_excluding, lambda key: installed > key),
        (versions.end_including, lambda key: installed <= key),
        (versions.end_excluding, lambda key: installed < key),
    ):
        if bound:
            key = version_key(bound)
            if key is None or not holds(key):
                return False
    return True
