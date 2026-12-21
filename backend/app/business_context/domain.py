"""
Business context of what a client owns: how critical it is, whether it is
exposed to the internet, which environment it belongs to.

The same context comes from several sources (a person, the client's CMDB, a
guess from what scans saw) and hangs on several kinds of subjects (a folder of
assets, a scan target, an Intune device, a directory account, a network
zone). Resolving it is pure: the most specific subject that knows a field
wins, and on one subject
a person beats the CMDB, which beats a guess. A suggestion nobody validated
yet counts for nothing.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, fields
from enum import StrEnum

MIN_CRITICALITY = 1
MAX_CRITICALITY = 5
# What a subject nobody described is worth: the middle of the scale, so its
# priority follows the technical severity alone.
DEFAULT_CRITICALITY = 3
MAX_TEXT_LENGTH = 255


class Exposure(StrEnum):
    INTERNET = "internet"
    INTERNAL = "internal"
    ISOLATED = "isolated"


class Environment(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    TEST = "test"


class ContextSource(StrEnum):
    """Where a context comes from, strongest first."""

    MANUAL = "manual"
    CMDB = "cmdb"
    INFERRED = "inferred"

    @property
    def rank(self) -> int:
        return list(ContextSource).index(self)


class ContextStatus(StrEnum):
    VALIDATED = "validated"
    # Proposed (by inference) and waiting for a person: not applied.
    SUGGESTED = "suggested"
    # Proposed and turned down by a person: not applied, not proposed again
    # while the facts stay the same.
    REJECTED = "rejected"


class SubjectKind(StrEnum):
    ASSET = "asset"      # an asset or a folder of assets
    TARGET = "target"    # a scan target registered on an asset
    DEVICE = "device"    # a device of the inventory (Intune, osquery)
    ACCOUNT = "account"  # a directory (Entra) account
    ZONE = "zone"        # a network range: what scan targets in it inherit


@dataclass(frozen=True)
class Subject:
    kind: SubjectKind
    id: int


@dataclass(frozen=True)
class ContextValues:
    """Every field is optional: None means "this source does not say"."""

    criticality: int | None = None
    exposure: Exposure | None = None
    environment: Environment | None = None
    business_service: str | None = None
    owner: str | None = None

    def __post_init__(self) -> None:
        if self.criticality is not None and not MIN_CRITICALITY <= self.criticality <= MAX_CRITICALITY:
            raise ValueError(
                f"criticality must be between {MIN_CRITICALITY} and {MAX_CRITICALITY}, got {self.criticality}"
            )
        for name in ("business_service", "owner"):
            value = getattr(self, name)
            if value is not None and len(value) > MAX_TEXT_LENGTH:
                raise ValueError(f"{name} is longer than {MAX_TEXT_LENGTH} characters")

    @property
    def is_empty(self) -> bool:
        return all(getattr(self, name) is None for name in FIELDS)


FIELDS: tuple[str, ...] = tuple(f.name for f in fields(ContextValues))


@dataclass(frozen=True)
class ContextEntry:
    subject: Subject
    source: ContextSource
    values: ContextValues
    status: ContextStatus = ContextStatus.VALIDATED

    @property
    def applies(self) -> bool:
        return self.status is ContextStatus.VALIDATED


@dataclass(frozen=True)
class Origin:
    """Where an effective value was read: which subject, which source."""

    subject: Subject
    source: ContextSource


@dataclass(frozen=True)
class EffectiveContext:
    values: ContextValues = ContextValues()
    origins: Mapping[str, Origin] = field(default_factory=dict)
    # Remediation deadlines (days) by priority name ("P1"…), from the asset.
    sla_overrides: Mapping[str, int] = field(default_factory=dict)
    # The client's own deadlines by priority (its SLA policy); "none" is the
    # review period of findings without a priority.
    client_sla_days: Mapping[str, int] = field(default_factory=dict)

    @property
    def criticality(self) -> int:
        return self.values.criticality if self.values.criticality is not None else DEFAULT_CRITICALITY

    @property
    def is_known(self) -> bool:
        return not self.values.is_empty


UNKNOWN = EffectiveContext()


def resolve(
    chain: Sequence[Subject],
    entries: Mapping[Subject, Sequence[ContextEntry]],
    sla_overrides: Mapping[str, int] | None = None,
    client_sla_days: Mapping[str, int] | None = None,
) -> EffectiveContext:
    """Effective context along ``chain``, the most specific subject first
    (a target, then its asset, then the asset's folders)."""
    values: dict[str, object] = {}
    origins: dict[str, Origin] = {}
    for subject in chain:
        ranked = sorted((e for e in entries.get(subject, ()) if e.applies), key=lambda e: e.source.rank)
        for entry in ranked:
            for name in FIELDS:
                value = getattr(entry.values, name)
                if value is not None and name not in values:
                    values[name] = value
                    origins[name] = Origin(subject, entry.source)
    return EffectiveContext(ContextValues(**values), origins, dict(sla_overrides or {}), dict(client_sla_days or {}))
