"""
Order of package versions, as the package managers define it.

- dpkg: deb-version(7), "[epoch:]upstream[-revision]"
- rpm: rpmvercmp, "[epoch:]version[-release]"

In both, "~" sorts before anything, even the end: 1.0~rc1 < 1.0.
"""
from __future__ import annotations

import re
from itertools import zip_longest

_RPM_SEGMENT = re.compile(r"[0-9]+|[A-Za-z]+|~|\^")


def deb_compare(a: str, b: str) -> int:
    """Negative when a is older than b, 0 when equal, positive when newer."""
    epoch_a, upstream_a, revision_a = _deb_parts(a)
    epoch_b, upstream_b, revision_b = _deb_parts(b)
    return _sign(epoch_a, epoch_b) or _deb_fragment(upstream_a, upstream_b) or _deb_fragment(revision_a, revision_b)


def rpm_compare(a: str, b: str) -> int:
    """Releases are compared only when both versions have one."""
    epoch_a, version_a, release_a = _rpm_parts(a)
    epoch_b, version_b, release_b = _rpm_parts(b)
    order = _sign(epoch_a, epoch_b) or _rpm_fragment(version_a, version_b)
    if order or not release_a or not release_b:
        return order
    return _rpm_fragment(release_a, release_b)


def _epoch(text: str) -> tuple[int, str]:
    epoch, separator, rest = text.strip().partition(":")
    return (int(epoch), rest) if separator and epoch.isdigit() else (0, text.strip())


def _deb_parts(text: str) -> tuple[int, str, str]:
    epoch, rest = _epoch(text)
    upstream, separator, revision = rest.rpartition("-")
    return (epoch, upstream, revision) if separator else (epoch, rest, "")


def _rpm_parts(text: str) -> tuple[int, str, str]:
    epoch, rest = _epoch(text)
    version, _, release = rest.partition("-")
    return epoch, version, release


def _sign(a, b) -> int:
    return (a > b) - (a < b)


def _weight(char: str) -> int:
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _deb_fragment(a: str, b: str) -> int:
    """dpkg's verrevcmp: non-digit runs and digit runs, alternately."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            left = _weight(a[i]) if i < len(a) and not a[i].isdigit() else 0
            right = _weight(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if left != right:
                return _sign(left, right)
            i += i < len(a) and not a[i].isdigit()
            j += j < len(b) and not b[j].isdigit()
        start_i, start_j = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        order = _sign(int(a[start_i:i] or 0), int(b[start_j:j] or 0))
        if order:
            return order
    return 0


def _rpm_fragment(a: str, b: str) -> int:
    if a == b:
        return 0
    for left, right in zip_longest(_RPM_SEGMENT.findall(a), _RPM_SEGMENT.findall(b)):
        if left == right:
            continue
        for special, order in (("~", -1), ("^", 1)):
            # "~" sorts before the end of the version, "^" just after it and
            # before anything else.
            if left == special:
                return order if special == "~" or right is None else -1
            if right == special:
                return -order if special == "~" or left is None else 1
        if left is None or right is None:
            return -1 if left is None else 1
        if left.isdigit() != right.isdigit():
            return 1 if left.isdigit() else -1  # a number is newer than letters
        order = _sign(int(left), int(right)) if left.isdigit() else _sign(left, right)
        if order:
            return order
    return 0
