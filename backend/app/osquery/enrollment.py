"""
Who may enroll, and in which state: rules without I/O.

A device enrolls with its client's secret and its host identifier (the
hardware UUID, set by the installer's flags). It gets a node key, the
secret it signs every later request with, and a status:

- ``active``  — its data is collected;
- ``pending`` — the client requires approval: it gets a node key but no
  query and none of its data is kept until an administrator approves it;
- ``blocked`` — refused or removed by an administrator: it gets no node key,
  and enrolling again does not unblock it;
- ``uninstalled`` — its uninstall or update program told that osquery is gone:
  it is no longer asked anything, and installing osquery again brings it back;
- ``trashed`` — in the trash (app.osquery.trash): its osquery, if it is still
  installed, is refused. One that was uninstalled comes back by itself when
  osquery is installed again: that is someone's decision, not a leftover.

A device enrolling again (reinstalled osquery, lost database) keeps its row
and gets a new key. When the client requires approval, it waits for approval
again: anyone holding the secret can claim a known host identifier, so a
re-enrollment must not inherit the trust given to the previous one.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class NodeStatus(StrEnum):
    PENDING = "pending"
    ACTIVE = "active"
    BLOCKED = "blocked"
    UNINSTALLED = "uninstalled"
    TRASHED = "trashed"


class Refusal(StrEnum):
    UNKNOWN_CLIENT = "unknown_client"
    WRONG_SECRET = "wrong_secret"
    NO_IDENTIFIER = "no_identifier"
    BLOCKED = "blocked"
    IN_TRASH = "in_trash"
    TOO_MANY_DEVICES = "too_many_devices"
    RETRY = "retry"  # a concurrent enrollment of the same device: try again


@dataclass(frozen=True)
class EnrollmentPolicy:
    require_approval: bool
    max_devices: int


@dataclass(frozen=True)
class SecretState:
    current_hash: str
    previous_hash: str | None = None
    previous_expires_at: datetime | None = None

    def accepts(self, secret: str | None, now: datetime, matches) -> bool:
        """The current secret, or the previous one until it expires.
        ``matches(value, digest)`` compares in constant time."""
        if matches(secret, self.current_hash):
            return True
        expires = self.previous_expires_at
        return bool(self.previous_hash) and expires is not None and now < expires and matches(secret, self.previous_hash)


@dataclass(frozen=True)
class Admission:
    status: NodeStatus | None  # None: refused
    refusal: Refusal | None = None

    @property
    def admitted(self) -> bool:
        return self.status is not None


# A device in one of these does not count against the client's limit.
_COUNTED = (NodeStatus.PENDING, NodeStatus.ACTIVE)


def admit(known: NodeStatus | None, policy: EnrollmentPolicy, counted_devices: int, reinstalled: bool = False) -> Admission:
    """The status of a device enrolling. ``known``: its status when the client
    already knows its host identifier; ``counted_devices``: the client's
    devices pending or active, the device itself excluded; ``reinstalled``:
    it is in the trash and osquery had been uninstalled from it since."""
    if known is NodeStatus.BLOCKED:
        return Admission(None, Refusal.BLOCKED)
    if known is NodeStatus.TRASHED and not reinstalled:
        return Admission(None, Refusal.IN_TRASH)
    if known not in _COUNTED and counted_devices >= policy.max_devices:
        return Admission(None, Refusal.TOO_MANY_DEVICES)
    return Admission(NodeStatus.PENDING if policy.require_approval else NodeStatus.ACTIVE)


def host_identifier(value: object) -> str | None:
    """The identifier as osquery sends it, trimmed and lower-cased (UUIDs
    come upper-case on Windows, lower-case elsewhere); None when unusable."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    return cleaned if 0 < len(cleaned) <= 255 and cleaned.isprintable() else None
