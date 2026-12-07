"""
What the MSP knows of a client as a whole, asked when the client is created:
whether it has a CMDB (and which), its sector, the regulations it is under,
and whether its business context was set up.

None of it changes a priority by itself: the critical services and network
zones described during the same set-up do. The profile tells which way to
take (a CMDB import, or the questions and the inference) and feeds reports.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from typing import Any

# Workspace setting holding the profile (app.core.workspace_settings).
PROFILE_SETTING_KEY = "business_profile"


class Onboarding(StrEnum):
    PENDING = "pending"  # nobody set the business context up yet
    DONE = "done"
    SKIPPED = "skipped"  # "not now": no more reminders, the page stays


class CmdbTool(StrEnum):
    GLPI = "glpi"
    SERVICENOW = "servicenow"
    ITOP = "itop"
    OTHER = "other"


class Sector(StrEnum):
    HEALTH = "health"
    FINANCE = "finance"
    PUBLIC = "public"
    INDUSTRY = "industry"
    ENERGY = "energy"
    RETAIL = "retail"
    SERVICES = "services"
    EDUCATION = "education"
    OTHER = "other"


class Regulation(StrEnum):
    NIS2_ESSENTIAL = "nis2_essential"
    NIS2_IMPORTANT = "nis2_important"
    HDS = "hds"            # French health data hosting
    PCI_DSS = "pci_dss"
    DORA = "dora"
    GDPR_SENSITIVE = "gdpr_sensitive"  # special-category personal data
    ISO27001 = "iso27001"


@dataclass(frozen=True)
class ClientProfile:
    onboarding: Onboarding = Onboarding.PENDING
    # None: not asked yet; False: the client has none.
    has_cmdb: bool | None = None
    cmdb_tool: CmdbTool | None = None
    sector: Sector | None = None
    regulations: tuple[Regulation, ...] = field(default_factory=tuple)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.cmdb_tool is not None and self.has_cmdb is not True:
            raise ValueError("a CMDB tool needs has_cmdb")

    def with_changes(self, **changes: Any) -> ClientProfile:
        if changes.get("has_cmdb", self.has_cmdb) is not True:
            changes["cmdb_tool"] = None  # no CMDB, no CMDB tool
        if "regulations" in changes:
            changes["regulations"] = tuple(dict.fromkeys(changes["regulations"] or ()))
        return replace(self, **changes)

    def to_json(self) -> dict[str, Any]:
        return {
            "onboarding": self.onboarding.value,
            "has_cmdb": self.has_cmdb,
            "cmdb_tool": self.cmdb_tool.value if self.cmdb_tool else None,
            "sector": self.sector.value if self.sector else None,
            "regulations": [r.value for r in self.regulations],
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    @classmethod
    def from_json(cls, raw: Any) -> ClientProfile:
        """The stored profile; anything unreadable falls back to "not asked"."""
        if not isinstance(raw, dict):
            return cls()
        has_cmdb = raw.get("has_cmdb") if isinstance(raw.get("has_cmdb"), bool) else None
        tool = _enum(CmdbTool, raw.get("cmdb_tool")) if has_cmdb else None
        regulations = raw.get("regulations") if isinstance(raw.get("regulations"), list) else []
        return cls(
            onboarding=_enum(Onboarding, raw.get("onboarding")) or Onboarding.PENDING,
            has_cmdb=has_cmdb,
            cmdb_tool=tool,
            sector=_enum(Sector, raw.get("sector")),
            regulations=tuple(dict.fromkeys(r for r in map(lambda v: _enum(Regulation, v), regulations) if r)),
            updated_at=_datetime(raw.get("updated_at")),
        )


def _enum(kind, value):
    try:
        return kind(value)
    except ValueError:
        return None


def _datetime(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None
