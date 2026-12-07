"""
Business priority of a finding: P1 (first) to P4 (last).

It is kept apart from the risk score, which stays technical (CVSS, KEV,
confidence). The priority crosses the finding's severity with what the
finding hits: how critical the subject is, whether it is exposed to the
internet, whether it is production. Its remediation deadline follows.

With no business context at all, the priority is the severity:
critical → P1, high → P2, medium → P3, low → P4.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.business_context.domain import DEFAULT_CRITICALITY, EffectiveContext, Environment, Exposure
from app.risk.severity import Severity


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"

    @property
    def level(self) -> int:
        return int(self.value[1])

    @classmethod
    def of_level(cls, level: int) -> Priority:
        return cls(f"P{max(1, min(level, 4))}")

    @classmethod
    def parse(cls, raw: object) -> Priority | None:
        if not isinstance(raw, str):
            return None
        try:
            return cls(raw.strip().upper())
        except ValueError:
            return None


# Severity x criticality (1 … 5) → priority level, before exposure and
# environment move it by one step at most.
_MATRIX: dict[Severity, tuple[int, int, int, int, int]] = {
    Severity.CRITICAL: (2, 2, 1, 1, 1),
    Severity.HIGH:     (3, 3, 2, 2, 1),
    Severity.MEDIUM:   (4, 4, 3, 3, 2),
    Severity.LOW:      (4, 4, 4, 4, 3),
}

# Steps a context moves the priority: negative is more urgent.
_EXPOSURE_STEP = {Exposure.INTERNET: -1, Exposure.INTERNAL: 0, Exposure.ISOLATED: 1}
_ENVIRONMENT_STEP = {Environment.PRODUCTION: 0, Environment.STAGING: 1, Environment.TEST: 1}
_MAX_STEP = 1

DEFAULT_SLA_DAYS: dict[Priority, int] = {Priority.P1: 2, Priority.P2: 7, Priority.P3: 30, Priority.P4: 90}
# Informational findings have no priority but keep a yearly review.
NO_PRIORITY_SLA_DAYS = 365
NO_PRIORITY = "none"
MAX_SLA_DAYS = 3650
# Rows of a client SLA policy saved before priorities existed name a severity:
# with no business context, that severity is this priority.
_SEVERITY_ROW = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": NO_PRIORITY}


@dataclass(frozen=True)
class PriorityDecision:
    priority: Priority | None
    sla_days: int
    reasons: tuple[str, ...]


def decide(severity: Severity, context: EffectiveContext) -> PriorityDecision:
    """Priority of a finding of ``severity`` on a subject of ``context``,
    its remediation deadline and why, in plain words."""
    row = _MATRIX.get(severity)
    if row is None:
        days = context.client_sla_days.get(NO_PRIORITY, NO_PRIORITY_SLA_DAYS)
        return PriorityDecision(None, days, ("Informational finding: no priority.",))

    criticality = context.criticality
    level = row[criticality - 1]
    origin = "" if context.values.criticality is not None else " (unknown, default)"
    reasons = [f"Severity {severity.value} on a subject of criticality {criticality}{origin}: P{level}."]

    step = 0
    exposure = context.values.exposure
    if exposure is not None and _EXPOSURE_STEP[exposure]:
        step += _EXPOSURE_STEP[exposure]
        reasons.append("Exposed to the internet: more urgent." if exposure is Exposure.INTERNET
                       else "Isolated network: less urgent.")
    environment = context.values.environment
    if environment is not None and _ENVIRONMENT_STEP[environment]:
        step += _ENVIRONMENT_STEP[environment]
        reasons.append(f"{environment.value.capitalize()} environment: less urgent.")
    step = max(-_MAX_STEP, min(step, _MAX_STEP))

    priority = Priority.of_level(level + step)
    days, reason = _deadline(priority, context)
    if reason:
        reasons.append(reason)
    return PriorityDecision(priority, days, tuple(reasons))


def _deadline(priority: Priority, context: EffectiveContext) -> tuple[int, str | None]:
    """The asset's deadline, else the client's, else the default one."""
    if priority.value in context.sla_overrides:
        days = context.sla_overrides[priority.value]
        return days, f"Deadline set on the asset: {days} days for {priority.value}."
    days = context.client_sla_days.get(priority.value, DEFAULT_SLA_DAYS[priority])
    if days != DEFAULT_SLA_DAYS[priority]:
        return days, f"Deadline of the client's SLA policy: {days} days for {priority.value}."
    return days, None


def client_sla_days(setting: Any) -> dict[str, int]:
    """Deadlines by priority from a client's SLA policy (settings "sla"):
    rows name a priority ("P1"…, "none"), or a severity for older ones."""
    rows = setting.get("policies") if isinstance(setting, Mapping) else None
    days: dict[str, int] = {}
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, Mapping):
            continue
        key = row.get("priority") or _SEVERITY_ROW.get(str(row.get("sev", "")).lower())
        value = row.get("days")
        if key in (*_PRIORITY_NAMES, NO_PRIORITY) and _valid_days(value):
            days[key] = value
    return days


_PRIORITY_NAMES = tuple(p.value for p in Priority)


def _valid_days(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_SLA_DAYS


def policy_summary() -> dict[str, Any]:
    """The rules above, for the UI to show next to a priority."""
    return {
        "default_criticality": DEFAULT_CRITICALITY,
        "matrix": {severity.value: [f"P{level}" for level in row] for severity, row in _MATRIX.items()},
        "exposure_steps": {exposure.value: step for exposure, step in _EXPOSURE_STEP.items()},
        "environment_steps": {environment.value: step for environment, step in _ENVIRONMENT_STEP.items()},
        "max_step": _MAX_STEP,
        "sla_days": {priority.value: days for priority, days in DEFAULT_SLA_DAYS.items()},
        "no_priority_sla_days": NO_PRIORITY_SLA_DAYS,
    }


def parse_sla_overrides(raw: Any) -> dict[str, int]:
    """Remediation deadlines by priority, as stored on an asset
    ({"P1": 1, "P3": 45}). Anything else is ignored."""
    if not isinstance(raw, Mapping):
        return {}
    parsed: dict[str, int] = {}
    for key, value in raw.items():
        priority = Priority.parse(key)
        if priority is not None and _valid_days(value):
            parsed[priority.value] = value
    return parsed


def invalid_sla_overrides(raw: Mapping[str, Any]) -> list[str]:
    """Keys of ``raw`` that :func:`parse_sla_overrides` would drop."""
    valid = parse_sla_overrides(raw)
    return [str(key) for key in raw if (Priority.parse(key) or "") not in valid]
