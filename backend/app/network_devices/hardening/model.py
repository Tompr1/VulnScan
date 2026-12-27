"""Rules, answers and score. Pure."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Answer:
    status: Status
    # Where: interfaces, accounts, policies. They are the configuration's, for
    # administrators only: never put them in a finding.
    places: tuple[str, ...] = ()
    reason: str = ""  # why it is unknown


PASSED = Answer(Status.PASSED)


def failed(places: Iterable[str] = ()) -> Answer:
    return Answer(Status.FAILED, tuple(dict.fromkeys(places)))


def failed_if(places: Iterable[str]) -> Answer:
    """Failed where there is a place, passed when there is none."""
    answer = failed(places)
    return answer if answer.places else PASSED


def expected(condition: bool, *places: str) -> Answer:
    return PASSED if condition else failed(places)


def unknown(reason: str) -> Answer:
    return Answer(Status.UNKNOWN, reason=reason)


@dataclass(frozen=True)
class Rule:
    id: str  # stable: the finding's identity from one scan to the next
    name: str  # what is expected
    gap: str  # what is wrong when it is not so
    severity: str
    why: str
    fix: str
    check: Callable[[Any], Answer] = field(repr=False)


@dataclass(frozen=True)
class Checked:
    rule: Rule
    answer: Answer


# Points lost, and the best score left, by a gap of each severity.
_COST = {"critical": 50, "high": 20, "medium": 8, "low": 3}
_AT_MOST = {"critical": 44, "high": 74}
_GRADES = ((90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E"))


def grade(score: int) -> str:
    return next((letter for least, letter in _GRADES if score >= least), "F")


@dataclass(frozen=True)
class Assessment:
    checks: tuple[Checked, ...]

    def having(self, status: Status) -> list[Checked]:
        return [c for c in self.checks if c.answer.status is status]

    @property
    def score(self) -> int | None:
        """Out of 100; None when most of the rules could not answer."""
        if len(self.having(Status.UNKNOWN)) * 2 > len(self.checks):
            return None
        severities = [c.rule.severity for c in self.having(Status.FAILED)]
        left = 100 - sum(_COST[s] for s in severities)
        return max(0, min([left, *(_AT_MOST[s] for s in severities if s in _AT_MOST)]))


def by_severity(checks: Sequence[Checked]) -> list[Checked]:
    order = list(_COST)
    return sorted(checks, key=lambda c: order.index(c.rule.severity))
