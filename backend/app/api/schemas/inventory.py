"""
Request models of the /inventory API, parsed at the HTTP boundary.
"""
from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

SyncFrequency = Literal["manual", "daily", "weekly"]


def _stripped_name(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value:
        raise ValueError("name must not be blank")
    return value


class CreateIntuneConnectionRequest(BaseModel):
    """An Entra ID application with the Graph application permission
    DeviceManagementManagedDevices.Read.All (read-only). With
    ``collect_identities``, the tenant's directory accounts are collected
    too (User.Read.All at least; see app.identity.entra.source)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=255)
    tenant_id: UUID
    client_id: UUID
    # SecretStr: never printed in logs, reprs or validation errors.
    client_secret: SecretStr = Field(min_length=8, max_length=512)
    sync_frequency: SyncFrequency = "daily"
    collect_identities: bool = False

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        return _stripped_name(value)


class UpdateIntuneConnectionRequest(BaseModel):
    """Partial update; an absent client_secret keeps the stored one."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    tenant_id: UUID | None = None
    client_id: UUID | None = None
    client_secret: SecretStr | None = Field(default=None, min_length=8, max_length=512)
    sync_frequency: SyncFrequency | None = None
    enabled: bool | None = None
    collect_identities: bool | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        return _stripped_name(value)


class AlertSettingsRequest(BaseModel):
    """Which new device issues are alerted: at least ``min_severity``, plus
    every actively exploited one (CISA KEV) when ``always_kev``."""

    model_config = ConfigDict(extra="forbid")

    min_severity: Literal["critical", "high", "medium", "low", "info"] = "high"
    always_kev: bool = True


class IdentityAuditPolicyRequest(BaseModel):
    """Thresholds of the directory account audit, and the emergency access
    accounts (UPNs; empty: recognised by their name)."""

    model_config = ConfigDict(extra="forbid")

    inactive_days: int = Field(default=90, ge=1, le=3650)
    password_max_age_days: int = Field(default=365, ge=1, le=3650)
    guest_inactive_days: int = Field(default=90, ge=1, le=3650)
    guest_unused_days: int = Field(default=30, ge=1, le=3650)
    max_global_admins: int = Field(default=5, ge=1, le=100)
    emergency_accounts: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("emergency_accounts")
    @classmethod
    def _upns(cls, value: list[str]) -> list[str]:
        upns = [upn.strip() for upn in value if upn and upn.strip()]
        for upn in upns:
            if "@" not in upn or len(upn) > 255:
                raise ValueError(f"{upn[:60]!r} is not a user principal name (name@domain)")
        return upns
