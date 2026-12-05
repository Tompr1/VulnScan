"""
Leak monitoring use case: connection -> its mail domains -> every configured
provider -> stored exposures.

It runs on the connections that opted in (check_leaks, on top of
collect_identities), after the directory collection that gives the
domains. One search per domain and provider, not per address. The outcome
is kept on the connection: "partial" when a provider or a domain could not
be checked, "error" when nothing could (the exception is re-raised).
"""
from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.crypto import decrypt_str
from app.db import models
from app.identity.leaks.config import load_keys
from app.identity.leaks.domain import LeakExposure
from app.identity.leaks.repository import SqlLeakRepository
from app.identity.leaks.source import LeakSource, LeakSourceError

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]
NO_SOURCE = ("No leak provider is configured: add a Have I Been Pwned API key or h8mail provider keys "
             "in Root > leak sources.")
_MAX_STATUS_MESSAGE = 2000


@dataclass(frozen=True)
class LeakCheckResult:
    domains: int
    exposures: int
    new: int
    unavailable: tuple[str, ...] = ()

    def summary(self) -> str:
        text = (f"{self.domains} {'domain' if self.domains == 1 else 'domains'} checked, "
                f"{self.exposures} exposed {'address' if self.exposures == 1 else 'addresses'} ({self.new} new)")
        if self.unavailable:
            text += ". Not checked: " + "; ".join(self.unavailable)
        return text


class LeakMonitor:
    def __init__(
        self,
        session_factory: SessionFactory,
        sources: Callable[[], Sequence[LeakSource]] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._session_factory = session_factory
        self._sources = sources or self._configured_sources
        self._clock = clock
        self._repository = SqlLeakRepository(session_factory)

    def is_enabled(self, connection_id: int, workspace_id: int) -> bool:
        with self._session_factory() as db:
            connection = _connection(db, workspace_id, connection_id)
            return bool(connection and connection.collect_identities and connection.check_leaks)

    def check(self, connection_id: int, workspace_id: int) -> LeakCheckResult:
        try:
            result = self._check(connection_id, workspace_id)
        except Exception as exc:  # recorded for the UI, then propagated
            self._record(connection_id, "error", str(exc))
            raise
        self._record(connection_id, "partial" if result.unavailable else "ok", result.summary())
        logger.info("Leaks of connection #%d checked: %s", connection_id, result.summary())
        return result

    def _check(self, connection_id: int, workspace_id: int) -> LeakCheckResult:
        sources = list(self._sources())
        if not sources:
            raise LeakSourceError(NO_SOURCE)
        domains = self._repository.monitored_domains(connection_id)
        if not domains:
            return LeakCheckResult(0, 0, 0)
        exposures: list[LeakExposure] = []
        unavailable: list[str] = []
        failed = []
        for source in sources:
            try:
                report = source.search_domains(domains)
            except Exception as exc:  # one provider down must not hide the others' findings
                logger.warning("Leak source %s failed: %s", source.name, exc)
                failed.append(f"{source.name}: {exc}")
                continue
            exposures += report.exposures
            unavailable += [f"{source.name} — {note}" for note in report.unavailable]
        if len(failed) == len(sources):
            raise LeakSourceError("; ".join(failed))
        new = self._repository.save(connection_id, workspace_id, exposures, self._clock())
        return LeakCheckResult(len(domains), len({e.email for e in exposures}), new, tuple(failed + unavailable))

    def _configured_sources(self) -> list[LeakSource]:
        with self._session_factory() as db:
            return load_keys(db, decrypt_str).sources()

    def _record(self, connection_id: int, status: str, message: str) -> None:
        with self._session_factory() as db:
            connection = db.get(models.InventoryConnection, connection_id)
            if connection is None:
                return
            connection.leak_check_status = status
            connection.leak_check_message = message[:_MAX_STATUS_MESSAGE]
            if status != "error":
                connection.leak_check_at = self._clock()
            db.commit()


def _connection(db: Session, workspace_id: int, connection_id: int) -> models.InventoryConnection | None:
    return (
        db.query(models.InventoryConnection)
        .filter(models.InventoryConnection.workspace_id == workspace_id, models.InventoryConnection.id == connection_id)
        .first()
    )
