"""
Entra ID Protection use case: connection -> tenant licence -> leaked
credentials detected by Microsoft -> storage.

It runs on every connection collecting the directory: the data stays in the
tenant (no opt-in needed beyond the directory's), and the check is free
when the tenant has no Entra ID P2 — the licence is read first and the
detections are not requested without it. The outcome is kept on the
connection: "no_p2" is a normal state, not an error; a missing permission
is one (the step fails, the audit says the check did not run).
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from sqlalchemy.orm import Session

from app.core.crypto import decrypt_str
from app.db import models
from app.identity.entra.protection import EntraProtectionReader
from app.identity.protection.domain import ProtectionReading
from app.identity.protection.repository import SqlCredentialRiskRepository
from app.inventory.collector import ConnectionNotFoundError, credentials_of
from app.inventory.intune.graph_client import EntraAppCredentials, GraphClient

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]
ProtectionReaderFactory = Callable[[EntraAppCredentials], "ProtectionReader"]
_MAX_STATUS_MESSAGE = 2000

OK, NO_P2, ERROR = "ok", "no_p2", "error"


class ProtectionReader(Protocol):
    def read(self) -> ProtectionReading:
        """Never raises for a missing licence or permission: the reading says so."""


class ProtectionUnavailable(RuntimeError):
    """The detections could not be read for another reason than the licence
    (missing permission): the step fails visibly."""


def entra_protection_reader(credentials: EntraAppCredentials) -> ProtectionReader:
    return EntraProtectionReader(GraphClient(credentials))


@dataclass(frozen=True)
class ProtectionCheckResult:
    p2: bool | None
    detections: int = 0
    open: int = 0
    new: int = 0
    note: str | None = None

    @property
    def status(self) -> str:
        return NO_P2 if self.p2 is False else OK

    def summary(self) -> str:
        if self.p2 is False:
            return self.note or "No Microsoft Entra ID P2"
        text = (f"{self.detections} leaked credential {'detection' if self.detections == 1 else 'detections'} "
                f"({self.open} open, {self.new} new)")
        return f"{text}. {self.note}" if self.note else text


class IdentityProtectionMonitor:
    def __init__(
        self,
        session_factory: SessionFactory,
        reader_factory: ProtectionReaderFactory = entra_protection_reader,
        decrypt: Callable[[str], str] = decrypt_str,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._session_factory = session_factory
        self._reader_factory = reader_factory
        self._decrypt = decrypt
        self._clock = clock
        self._repository = SqlCredentialRiskRepository(session_factory)

    def check(self, connection_id: int, workspace_id: int) -> ProtectionCheckResult:
        try:
            reading = self._reader_factory(self._credentials(connection_id, workspace_id)).read()
            result = self._store(connection_id, workspace_id, reading)
        except Exception as exc:  # recorded for the UI, then propagated
            self._record(connection_id, ERROR, str(exc))
            raise
        self._record(connection_id, result.status, result.summary(), result.p2)
        logger.info("Entra ID Protection of connection #%d checked: %s", connection_id, result.summary())
        return result

    def _store(self, connection_id: int, workspace_id: int, reading: ProtectionReading) -> ProtectionCheckResult:
        licence = reading.licence
        if reading.detections is None:
            if licence.p2 is False:
                return ProtectionCheckResult(False, note=f"No Microsoft Entra ID P2 ({licence.detail}): "
                                                         "leaked credentials detected by Microsoft are not read.")
            raise ProtectionUnavailable(reading.unavailable or "leaked credentials could not be read")
        new = self._repository.save(connection_id, workspace_id, reading.detections, self._clock())
        note = None if licence.p2 is not None else f"Entra ID P2 not confirmed ({licence.detail})."
        return ProtectionCheckResult(licence.p2, len(reading.detections),
                                     sum(1 for d in reading.detections if d.is_open), new, note)

    def _credentials(self, connection_id: int, workspace_id: int) -> EntraAppCredentials:
        with self._session_factory() as db:
            connection = _connection(db, workspace_id, connection_id)
            if connection is None:
                raise ConnectionNotFoundError(f"Inventory connection #{connection_id} not found")
            return credentials_of(connection, self._decrypt)

    def _record(self, connection_id: int, status: str, message: str, p2: bool | None = None) -> None:
        with self._session_factory() as db:
            connection = db.get(models.InventoryConnection, connection_id)
            if connection is None:
                return
            connection.protection_check_status = status
            connection.protection_check_message = message[:_MAX_STATUS_MESSAGE]
            if status != ERROR:
                connection.protection_check_at = self._clock()
                connection.entra_p2 = p2
            db.commit()


def _connection(db: Session, workspace_id: int, connection_id: int) -> models.InventoryConnection | None:
    return (
        db.query(models.InventoryConnection)
        .filter(models.InventoryConnection.workspace_id == workspace_id, models.InventoryConnection.id == connection_id)
        .first()
    )
