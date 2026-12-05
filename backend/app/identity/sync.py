"""
Directory synchronisation: store a fresh snapshot and journal what changed.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from app.identity.changes import AccountChange, AccountChangeKind, diff_directory
from app.identity.domain import DirectoryAccount, DirectorySnapshot


class DirectoryRepository(Protocol):
    def active_accounts(self, connection_id: int) -> dict[str, DirectoryAccount]:
        """Accounts of the last snapshot (removed ones excluded), by external id."""

    def save_snapshot(
        self, connection_id: int, workspace_id: int, snapshot: DirectorySnapshot, changes: Sequence[AccountChange]
    ) -> None: ...


@dataclass(frozen=True)
class DirectorySyncResult:
    accounts: int
    added: int
    removed: int
    changes: int
    skipped: int
    unavailable: tuple[str, ...] = ()

    def summary(self) -> str:
        text = f"{self.accounts} accounts, {self.added} added, {self.removed} removed, {self.changes} changes"
        if self.skipped:
            text += f", {self.skipped} invalid records skipped"
        if self.unavailable:
            text += ". Not read: " + "; ".join(self.unavailable)
        return text


class DirectorySync:
    def __init__(self, repository: DirectoryRepository) -> None:
        self._repository = repository

    def apply(self, connection_id: int, workspace_id: int, snapshot: DirectorySnapshot) -> DirectorySyncResult:
        previous = self._repository.active_accounts(connection_id)
        changes = diff_directory(previous, snapshot.accounts)
        self._repository.save_snapshot(connection_id, workspace_id, snapshot, changes)
        return DirectorySyncResult(
            accounts=len(snapshot.accounts),
            added=sum(c.kind is AccountChangeKind.ACCOUNT_ADDED for c in changes),
            removed=sum(c.kind is AccountChangeKind.ACCOUNT_REMOVED for c in changes),
            changes=len(changes),
            skipped=snapshot.skipped,
            unavailable=snapshot.unavailable,
        )
