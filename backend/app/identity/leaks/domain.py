"""
Leak domain — what a leak provider says about the client's addresses.

Provider-independent: XposedOrNot, the h8mail providers or a future one all produce
LeakExposure objects, so the storage and the audit rules never depend on a
provider's data model. A password is never part of it: only whether the
leak exposed one (None when the provider does not say).
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum


class ExposureKind(StrEnum):
    BREACH = "breach"  # a service's database leaked
    STEALER_LOG = "stealer_log"  # credentials stolen on a computer by malware


@dataclass(frozen=True)
class LeakExposure:
    """An address found in leaked data. (source, leak, email) identifies it."""

    email: str
    source: str  # the provider: xposedornot, snusbase, dehashed…
    leak: str  # the provider's stable id of the leak: "Adobe", "AlienStealerLogs"…
    title: str
    kind: ExposureKind = ExposureKind.BREACH
    leaked_on: date | None = None  # when the leak happened
    published_at: datetime | None = None  # when the provider added it
    data_classes: tuple[str, ...] = ()  # what leaked: "Email addresses", "Passwords"…
    password_exposed: bool | None = None  # None: the provider does not say
    websites: tuple[str, ...] = ()  # infostealer: the sites whose credentials were captured

    def __post_init__(self) -> None:
        email = (self.email or "").strip().lower()
        if "@" not in email:
            raise ValueError(f"{self.email!r} is not an email address")
        if not (self.source or "").strip() or not (self.leak or "").strip():
            raise ValueError("a leak exposure needs its source and leak")
        if self.published_at is not None and self.published_at.tzinfo is None:
            raise ValueError("published_at must be timezone-aware")
        object.__setattr__(self, "email", email)
        object.__setattr__(self, "title", (self.title or "").strip() or self.leak)
        object.__setattr__(self, "data_classes", tuple(sorted(set(self.data_classes))))
        object.__setattr__(self, "websites", tuple(sorted({w.strip().lower() for w in self.websites if w and w.strip()})))

    @property
    def key(self) -> tuple[str, str, str]:
        return self.source, self.leak, self.email

    @property
    def domain(self) -> str:
        return self.email.rsplit("@", 1)[1]


@dataclass(frozen=True)
class LeakReport:
    """What one provider returned for some domains. ``unavailable`` says
    what could not be checked and why (domain not verified, subscription,
    provider error): a domain missing from the results is not "no leak"."""

    source: str
    exposures: tuple[LeakExposure, ...] = ()
    unavailable: tuple[str, ...] = ()

    @classmethod
    def of(cls, source: str, exposures: Iterable[LeakExposure] = (), unavailable: Iterable[str] = ()) -> LeakReport:
        return cls(source, tuple(exposures), tuple(unavailable))


def monitored_domain(address: str | None) -> str | None:
    """The domain of an address worth searching: not a tenant's technical
    onmicrosoft.com domain, which no one registers on a website."""
    address = (address or "").strip().lower()
    if "@" not in address or "#ext#" in address:
        return None
    domain = address.rsplit("@", 1)[1]
    if not _DOMAIN.fullmatch(domain) or domain.endswith(".onmicrosoft.com"):
        return None
    return domain


# Goes into provider URLs and command lines: letters, digits, dots and dashes only.
_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
