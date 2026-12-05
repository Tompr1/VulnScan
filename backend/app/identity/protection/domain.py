"""
Leaked credentials detected by Microsoft Entra ID Protection.

Microsoft compares the passwords found in leaks (dark web, paste sites,
researchers…) with the tenant's accounts and raises a ``leakedCredentials``
risk detection when a username and password pair is VALID: the current
password of the account leaked. Unlike a domain search, it needs no
provider, no domain verification and sends nothing outside the tenant — but
the tenant needs Microsoft Entra ID P2 for the API.

A detection has a lifecycle: the user changing the password, or an admin
dismissing or confirming it, changes its state. Only the open ones (at risk,
confirmed compromised) are issues.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

LEAKED_CREDENTIALS = "leakedCredentials"
SOURCE_NAME = "entra_id_protection"

# riskState values (Graph): none, confirmedSafe, remediated, dismissed,
# atRisk, confirmedCompromised, unknownFutureValue.
AT_RISK = "atRisk"
CONFIRMED_COMPROMISED = "confirmedCompromised"
OPEN_STATES = frozenset({AT_RISK, CONFIRMED_COMPROMISED})


@dataclass(frozen=True)
class TenantLicence:
    """Whether the tenant has Microsoft Entra ID P2. ``p2`` is None when the
    licences could not be read; ``detail`` says why, or which product gives it."""

    p2: bool | None
    detail: str = ""


@dataclass(frozen=True)
class LeakedCredentialDetection:
    """One leakedCredentials risk detection of a user (Graph riskDetection)."""

    id: str
    user_id: str  # the account's object id (DirectoryAccount.external_id)
    user_principal_name: str
    detected_at: datetime
    risk_state: str
    risk_level: str | None = None  # low, medium, high, hidden, none
    risk_detail: str | None = None  # why the state changed: userPerformedSecuredPasswordChange…
    activity_at: datetime | None = None  # when the leak was found
    last_updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not (self.id or "").strip() or not (self.user_id or "").strip():
            raise ValueError("a risk detection needs its id and its user")
        for name in ("detected_at", "activity_at", "last_updated_at"):
            moment = getattr(self, name)
            if moment is not None and moment.tzinfo is None:
                raise ValueError(f"{name} must be timezone-aware")
        object.__setattr__(self, "user_principal_name", (self.user_principal_name or "").strip().lower())

    @property
    def is_open(self) -> bool:
        return self.risk_state in OPEN_STATES


@dataclass(frozen=True)
class ProtectionReading:
    """What one check of the tenant gave: its licence, and the detections
    when they could be read (None otherwise, ``unavailable`` saying why)."""

    licence: TenantLicence
    detections: tuple[LeakedCredentialDetection, ...] | None
    unavailable: str | None = None
