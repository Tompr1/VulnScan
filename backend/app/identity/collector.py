"""
Directory collection use case: connection -> source -> snapshot -> storage.

It runs on the Entra tenant connections that opted in (collect_identities),
with the same application as the device inventory. The secret is decrypted
here, just before use, and never leaves this module. The outcome is kept on
the connection apart from the device sync's.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.crypto import decrypt_str
from app.db import models
from app.identity.entra.source import EntraDirectorySource
from app.identity.repository import SqlDirectoryRepository
from app.identity.source import DirectorySource
from app.identity.sync import DirectorySync, DirectorySyncResult
from app.inventory.collector import ConnectionNotFoundError, credentials_of
from app.inventory.intune.graph_client import EntraAppCredentials, GraphClient

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]
DirectorySourceFactory = Callable[[EntraAppCredentials], DirectorySource]

_MAX_STATUS_MESSAGE = 2000


def entra_directory_source(credentials: EntraAppCredentials) -> DirectorySource:
    return EntraDirectorySource(GraphClient(credentials))


class DirectoryCollector:
    def __init__(
        self,
        session_factory: SessionFactory,
        source_factory: DirectorySourceFactory = entra_directory_source,
        decrypt: Callable[[str], str] = decrypt_str,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._session_factory = session_factory
        self._source_factory = source_factory
        self._decrypt = decrypt
        self._clock = clock

    def is_enabled(self, connection_id: int, workspace_id: int) -> bool:
        with self._session_factory() as db:
            connection = _connection(db, workspace_id, connection_id)
            return bool(connection and connection.collect_identities)

    def collect(self, connection_id: int, workspace_id: int) -> DirectorySyncResult:
        """Collect and store the accounts; the outcome is recorded on the
        connection either way ("partial" when some data could not be read),
        and errors are re-raised for the caller."""
        credentials = self._credentials(connection_id, workspace_id)
        try:
            snapshot = self._source_factory(credentials).collect()
            result = DirectorySync(SqlDirectoryRepository(self._session_factory)).apply(connection_id, workspace_id, snapshot)
        except Exception as exc:  # recorded for the UI, then propagated
            self._record(connection_id, "error", str(exc))
            raise
        self._record(connection_id, "partial" if result.unavailable else "ok", result.summary())
        logger.info("Directory of connection #%d synced: %s", connection_id, result.summary())
        return result

    def _credentials(self, connection_id: int, workspace_id: int) -> EntraAppCredentials:
        with self._session_factory() as db:
            connection = _connection(db, workspace_id, connection_id)
            if connection is None:
                raise ConnectionNotFoundError(f"Inventory connection #{connection_id} not found")
            return credentials_of(connection, self._decrypt)

    def _record(self, connection_id: int, status: str, message: str) -> None:
        with self._session_factory() as db:
            connection = db.get(models.InventoryConnection, connection_id)
            if connection is None:
                return
            connection.identity_sync_status = status
            connection.identity_sync_message = message[:_MAX_STATUS_MESSAGE]
            if status != "error":
                connection.identity_sync_at = self._clock()
            db.commit()


def _connection(db: Session, workspace_id: int, connection_id: int) -> models.InventoryConnection | None:
    return (
        db.query(models.InventoryConnection)
        .filter(models.InventoryConnection.workspace_id == workspace_id, models.InventoryConnection.id == connection_id)
        .first()
    )
