"""
What changed between two configurations. Pure.

The lines found once in each text, in the same order, are fixed points; the
ordinary comparison (difflib) only runs on the few lines between two of them.
On the whole of a large firewall's configuration it would take a minute.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any

CONTEXT = 3
MAX_LINES = 4000  # shown; a change beyond that is another configuration
# Lines before x lines after, between two fixed points: more is not refined.
_MAX_BETWEEN = 4_000_000


@dataclass
class Hunk:
    """``lines``: ("+", "-" or " ", text). ``within``: the blocks around the
    first one, outermost first ("config system interface", "edit wan1")."""

    before_line: int
    after_line: int
    within: list[str]
    lines: list[tuple[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"before_line": self.before_line, "after_line": self.after_line, "within": self.within,
                "lines": [{"change": change, "text": text} for change, text in self.lines]}


@dataclass(frozen=True)
class Comparison:
    added: int
    removed: int
    hunks: list[Hunk]
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {"added": self.added, "removed": self.removed, "truncated": self.truncated,
                "hunks": [h.to_dict() for h in self.hunks]}


def compare(before: str, after: str) -> Comparison:
    a, b = before.split("\n"), after.split("\n")
    changes = _changes(a, b)
    added, removed = sum(j2 - j1 for *_, j1, j2 in changes), sum(i2 - i1 for i1, i2, *_ in changes)
    hunks: list[Hunk] = []
    shown = end = 0  # end: the line of ``a`` the last hunk stops at
    for n, (i1, i2, j1, j2) in enumerate(changes):
        start = max(end, i1 - CONTEXT)
        if not hunks or start > end or n == 0:
            hunks.append(Hunk(start + 1, j1 - (i1 - start) + 1, _within(b, j1)))
        # Context stops at the next change, which continues this hunk.
        until = min(len(a), i2 + CONTEXT, changes[n + 1][0] if n + 1 < len(changes) else len(a))
        lines = [*((" ", x) for x in a[start:i1]), *(("-", x) for x in a[i1:i2]),
                 *(("+", x) for x in b[j1:j2]), *((" ", x) for x in a[i2:until])]
        hunks[-1].lines += lines[:MAX_LINES - shown]
        shown, end = shown + len(lines), until
        if shown > MAX_LINES:
            return Comparison(added, removed, hunks, truncated=True)
    return Comparison(added, removed, hunks, truncated=False)


def _changes(a: list[str], b: list[str]) -> list[tuple[int, int, int, int]]:
    """(from, to) in ``a`` replaced by (from, to) in ``b``, in order, never touching."""
    out: list[tuple[int, int, int, int]] = []

    def add(i1: int, i2: int, j1: int, j2: int) -> None:
        if i1 == i2 and j1 == j2:
            return
        if out and out[-1][1] == i1 and out[-1][3] == j1:
            i1, j1 = out.pop()[::2]
        out.append((i1, i2, j1, j2))

    i = j = 0
    for x, y in [*_fixed_points(a, b), (len(a), len(b))]:
        # What is equal at both ends needs no comparison.
        while i < x and j < y and a[i] == b[j]:
            i, j = i + 1, j + 1
        i2, j2 = x, y
        while i2 > i and j2 > j and a[i2 - 1] == b[j2 - 1]:
            i2, j2 = i2 - 1, j2 - 1
        if (i2 - i) * (j2 - j) > _MAX_BETWEEN or i == i2 or j == j2:
            add(i, i2, j, j2)
        else:
            for tag, p, q, r, s in SequenceMatcher(None, a[i:i2], b[j:j2], autojunk=False).get_opcodes():
                if tag != "equal":
                    add(i + p, i + q, j + r, j + s)
        i, j = x + 1, y + 1
    return out


def _fixed_points(a: list[str], b: list[str]) -> list[tuple[int, int]]:
    """The longest run, in order, of lines present once on each side."""
    count_a, count_b = Counter(a), Counter(b)
    place = {line: j for j, line in enumerate(b) if count_b[line] == 1}
    pairs = [(i, place[line]) for i, line in enumerate(a) if count_a[line] == 1 and line in place]
    ends: list[int] = []  # the smallest end of an increasing run of each length
    last: list[int] = []
    before: list[int] = []
    for n, (_, j) in enumerate(pairs):
        at = bisect_left(ends, j)
        before.append(last[at - 1] if at else -1)
        ends[at:at + 1], last[at:at + 1] = [j], [n]
    run, n = [], last[-1] if last else -1
    while n >= 0:
        run.append(pairs[n])
        n = before[n]
    return run[::-1]


def _within(lines: list[str], at: int) -> list[str]:
    """The lines ``at`` is nested in, from its indentation."""
    def depth(line: str) -> int:
        return len(line) - len(line.lstrip())

    out: list[str] = []
    level = depth(lines[at]) if at < len(lines) else 0
    for line in reversed(lines[:at]):
        if level == 0:
            break
        if line.strip() and depth(line) < level:
            level = depth(line)
            out.append(line.strip()[:120])
    return out[::-1]
