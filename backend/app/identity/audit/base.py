"""
What every account audit rule shares: the issue it reports, the client's
audit policy (thresholds, emergency accounts) and the context it reads.

Rules come in two shapes: an AccountRule looks at one account at a time, a
DirectoryRule at the directory as a whole (how many Global Administrators,
is there an emergency access account). Both only report what they know: a
datum that could not be read (None) never produces an issue. The context
also holds the leak exposures of the directory's domains, the leaked
credentials Entra ID Protection detected and the Intune devices of each
user, for the leak rules.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any, Protocol

from app.identity.domain import DirectoryAccount
from app.identity.leaks.domain import LeakExposure
from app.identity.protection.domain import LeakedCredentialDetection


@dataclass(frozen=True)
class AccountIssue:
    """One problem, on one account or (``account`` None) on the whole
    directory. ``subject`` tells apart several issues of one rule on the
    same account; with the rule and the account it identifies the issue
    across audits, so it never holds a date or a count."""

    rule: str
    title: str
    severity: str
    description: str
    remediation: str
    account: DirectoryAccount | None = None
    subject: str = ""
    evidence: tuple[tuple[str, str], ...] = ()
    references: tuple[str, ...] = ()
    device_id: int | None = None  # the device it is about too (an infostealer on the user's only device)


# How an emergency access ("break glass") account is usually named, when the
# client did not list them: breakglass, break-glass, emergency, urgence,
# bris-de-glace…
_EMERGENCY_NAME = re.compile(r"break[\W_]?glass|emergency|urgence|bris[\W_]?de[\W_]?glace", re.IGNORECASE)


@dataclass(frozen=True)
class IdentityAuditPolicy:
    """A client's thresholds. ``emergency_accounts`` lists the UPNs of its
    emergency access accounts; empty, they are recognised by their name."""

    inactive_days: int = 90
    password_max_age_days: int = 365
    guest_inactive_days: int = 90
    guest_unused_days: int = 30  # an invitation never accepted after that long
    max_global_admins: int = 5
    emergency_accounts: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in _DURATIONS:
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1 day")
        if self.max_global_admins < 1:
            raise ValueError("max_global_admins must be at least 1")
        upns = {upn.strip().lower() for upn in self.emergency_accounts if upn and upn.strip()}
        if any("@" not in upn for upn in upns):
            raise ValueError("emergency accounts are user principal names (name@domain)")
        object.__setattr__(self, "emergency_accounts", tuple(sorted(upns)))

    def is_emergency_account(self, account: DirectoryAccount) -> bool:
        if self.emergency_accounts:
            return account.user_principal_name.lower() in self.emergency_accounts
        if account.is_guest:
            return False
        local_part = account.user_principal_name.split("@")[0]
        return bool(_EMERGENCY_NAME.search(local_part) or _EMERGENCY_NAME.search(account.display_name or ""))

    @classmethod
    def from_stored(cls, stored: Mapping[str, Any]) -> IdentityAuditPolicy:
        """The stored workspace setting; an invalid value keeps its default."""
        values: dict[str, Any] = {}
        for name in (*_DURATIONS, "max_global_admins"):
            value = stored.get(name)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
                values[name] = value
        upns = stored.get("emergency_accounts")
        if isinstance(upns, list) and all(isinstance(u, str) for u in upns):
            try:
                return cls(**values, emergency_accounts=tuple(upns))
            except ValueError:
                pass
        return cls(**values)

    def to_stored(self) -> dict[str, Any]:
        return {
            **{name: getattr(self, name) for name in (*_DURATIONS, "max_global_admins")},
            "emergency_accounts": list(self.emergency_accounts),
        }


_DURATIONS = ("inactive_days", "password_max_age_days", "guest_inactive_days", "guest_unused_days")


@dataclass(frozen=True)
class UserDevice:
    """An Intune device of a user (stored id, for the device page)."""

    id: int
    name: str


@dataclass(frozen=True)
class AuditContext:
    now: datetime
    policy: IdentityAuditPolicy = field(default_factory=IdentityAuditPolicy)
    accounts: tuple[DirectoryAccount, ...] = ()  # the whole directory
    exposures: tuple[LeakExposure, ...] = ()  # leaks of the directory's domains
    devices: Mapping[str, tuple[UserDevice, ...]] = field(default_factory=dict)  # by lowercased UPN
    detections: tuple[LeakedCredentialDetection, ...] = ()  # Entra ID Protection's leaked credentials

    def days_since(self, moment: datetime) -> int:
        return (self.now - moment).days

    def exposures_of(self, account: DirectoryAccount) -> list[LeakExposure]:
        """The leaks of every address of the account (mail, aliases, UPN)."""
        return [exposure for address in account.email_addresses for exposure in self._exposures_by_email.get(address, ())]

    def devices_of(self, account: DirectoryAccount) -> tuple[UserDevice, ...]:
        return tuple(self.devices.get(account.user_principal_name.lower(), ()))

    def detections_of(self, account: DirectoryAccount) -> list[LeakedCredentialDetection]:
        return list(self._detections_by_user.get(account.external_id, ()))

    @cached_property
    def _detections_by_user(self) -> dict[str, list[LeakedCredentialDetection]]:
        index: dict[str, list[LeakedCredentialDetection]] = defaultdict(list)
        for detection in self.detections:
            index[detection.user_id].append(detection)
        return index

    @cached_property
    def _exposures_by_email(self) -> dict[str, list[LeakExposure]]:
        index: dict[str, list[LeakExposure]] = defaultdict(list)
        for exposure in self.exposures:
            index[exposure.email].append(exposure)
        return index


class AccountRule(Protocol):
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterable[AccountIssue]: ...


class DirectoryRule(Protocol):
    def evaluate(self, context: AuditContext) -> Iterable[AccountIssue]: ...
