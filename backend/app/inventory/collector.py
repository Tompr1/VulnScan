"""
Inventory collection use case: connection -> source -> snapshot -> storage,
then the machines known to several sources are merged (app.inventory.merging).

The secret is decrypted here, just before use, and never leaves this module.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.crypto import decrypt_str
from app.db import models
from app.inventory.intune.graph_client import EntraAppCredentials, GraphClient
from app.inventory.intune.source import IntuneSource
from app.inventory.merging import SqlDeviceMerger
from app.inventory.osquery.source import OsquerySource
from app.inventory.repository import SqlInventoryRepository
from app.inventory.source import OSQUERY, InventorySource
from app.inventory.sync import InventorySync, InventorySyncResult

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]
SourceFactory = Callable[[EntraAppCredentials], InventorySource]

_MAX_STATUS_MESSAGE = 1000

# A sync sends one request per detected app: at most 4 per second, and more
# patience than an interactive call. 2,000 apps take at least 8 min 20, to
# keep under SCAN_JOB_TIMEOUT (25 min by default), which kills the job.
_SYNC_MIN_INTERVAL_SECONDS = 0.25
_SYNC_MAX_RETRIES = 8


class ConnectionNotFoundError(LookupError):
    pass


def intune_source(credentials: EntraAppCredentials) -> InventorySource:
    """For the background sync."""
    return IntuneSource(
        GraphClient(credentials, max_retries=_SYNC_MAX_RETRIES, min_interval=_SYNC_MIN_INTERVAL_SECONDS)
    )


def interactive_intune_source(credentials: EntraAppCredentials) -> InventorySource:
    """For the connection test: a user is waiting, so it gives up sooner."""
    return IntuneSource(GraphClient(credentials))


def credentials_of(connection: models.InventoryConnection, decrypt: Callable[[str], str] = decrypt_str) -> EntraAppCredentials:
    return EntraAppCredentials(connection.tenant_id, connection.client_id, decrypt(connection.client_secret_enc))


class InventoryCollector:
    def __init__(
        self,
        session_factory: SessionFactory,
        source_factory: SourceFactory = intune_source,
        decrypt: Callable[[str], str] = decrypt_str,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._session_factory = session_factory
        self._source_factory = source_factory
        self._decrypt = decrypt
        self._clock = clock

    def collect(self, connection_id: int, workspace_id: int) -> InventorySyncResult:
        """Collect and store the inventory; the outcome is recorded on the
        connection either way, and errors are re-raised for the job."""
        source = self._source(connection_id, workspace_id)
        try:
            snapshot = source().collect()
            result = InventorySync(SqlInventoryRepository(self._session_factory)).apply(connection_id, workspace_id, snapshot)
            SqlDeviceMerger(self._session_factory).merge(workspace_id)
        except Exception as exc:  # recorded for the UI, then propagated
            self._record(connection_id, "error", str(exc))
            raise
        self._record(connection_id, "ok", result.summary())
        logger.info("Inventory connection #%d synced: %s", connection_id, result.summary())
        return result

    def _source(self, connection_id: int, workspace_id: int) -> Callable[[], InventorySource]:
        with self._session_factory() as db:
            connection = _connection(db, workspace_id, connection_id)
            if connection is None:
                raise ConnectionNotFoundError(f"Inventory connection #{connection_id} not found")
            if connection.provider == OSQUERY:
                return lambda: OsquerySource(self._session_factory, workspace_id, self._clock)
            credentials = credentials_of(connection, self._decrypt)
            return lambda: self._source_factory(credentials)

    def _record(self, connection_id: int, status: str, message: str) -> None:
        with self._session_factory() as db:
            connection = db.get(models.InventoryConnection, connection_id)
            if connection is None:
                return
            connection.last_sync_status = status
            connection.last_sync_message = message[:_MAX_STATUS_MESSAGE]
            if status == "ok":
                connection.last_sync_at = self._clock()
            db.commit()


def _connection(db: Session, workspace_id: int, connection_id: int) -> models.InventoryConnection | None:
    return (
        db.query(models.InventoryConnection)
        .filter(models.InventoryConnection.workspace_id == workspace_id, models.InventoryConnection.id == connection_id)
        .first()
    )
