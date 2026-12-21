"""
The contract every fleet manager connector implements.

Intune and osquery today; another one is a new class satisfying this
protocol, checked by the same contract tests — nothing else changes.
"""
from __future__ import annotations

from typing import Protocol

from app.inventory.domain import InventorySnapshot

# InventoryConnection.provider
INTUNE = "intune"
OSQUERY = "osquery"  # the client's own agents (app.osquery); one connection per client


class InventorySource(Protocol):
    name: str

    def check_access(self) -> None:
        """Raise if the credentials or permissions do not work."""

    def collect(self) -> InventorySnapshot:
        """Every managed device with its installed applications."""
