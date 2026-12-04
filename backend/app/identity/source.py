"""
The contract every directory connector implements.

Entra ID today; Google Workspace or an on-premises Active Directory (read by
a probe) later are new classes satisfying this protocol, checked by the same
contract tests — nothing else changes.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.identity.domain import DirectorySnapshot


@dataclass(frozen=True)
class DirectoryCheck:
    """One kind of data the connector reads, and whether it can.
    ``required`` ones make the collection fail; the others only leave their
    data unknown."""

    name: str
    ok: bool
    required: bool
    detail: str


class DirectorySource(Protocol):
    name: str

    def check_access(self) -> list[DirectoryCheck]:
        """What can be read with these credentials, never raising for a
        missing permission: the answer is the list."""

    def collect(self) -> DirectorySnapshot:
        """Every account of the directory. Raises when the required data
        cannot be read."""
