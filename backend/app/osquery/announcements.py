"""
Telling each client that a newer osquery exists, whatever the version it
chose: a client kept on an older version is told like the others.

Two moments, each announced once per client:

    released   osquery published a version this platform does not offer yet
    offered    a platform update offers it: the client can choose it, or gets
               it if it follows the newest one

The message goes to the client's integrations, and into the devices' history,
which the bell of the console shows (app.api.routes_events). Choosing a
version stays the client's decision: nothing is installed because of it.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy.orm import Session

from app.db import models
from app.osquery.enrollment import NodeStatus
from app.osquery.packages import DEFAULT_VERSION, chosen_version
from app.osquery.updates import RELEASE_PAGE, AgentState, agent_state, new_release, version_key

logger = logging.getLogger("v0cday.osquery.announcements")

EVENT = "agent_version_available"
OFFERED, RELEASED = "version_offered", "version_released"  # in the devices' history


@dataclass(frozen=True)
class VersionAvailable:
    """The message sent to the client's integrations."""

    client_name: str
    version: str
    chosen: str  # the version this client's devices are meant to run
    offered: bool  # False: released by osquery, not offered by the platform yet
    behind: int = 0  # active devices older than the new version
    url: str | None = None

    @property
    def pinned(self) -> bool:
        return self.offered and self.chosen != self.version

    @property
    def subject(self) -> str:
        return f"v0cday: osquery {self.version} is available ({self.client_name})"

    @property
    def lines(self) -> list[str]:
        devices = f"{self.behind} device(s) of {self.client_name} run an older version."
        if not self.offered:
            return [f"osquery {self.version} was released. {devices}",
                    f"It can be installed from the platform after an update that includes it. Release notes: {RELEASE_PAGE}{self.version}"]
        if self.pinned:
            return [f"osquery {self.version} can now be installed. {devices}",
                    f"This client is set to osquery {self.chosen} and stays on it until an administrator chooses {self.version}."]
        return [f"osquery {self.version} can now be installed. {devices}",
                f"This client follows the newest version: its installers now carry osquery {self.version}."]

    def webhook_payload(self) -> dict[str, Any]:
        return {"client": self.client_name, "version": self.version, "chosen_version": self.chosen, "offered": self.offered,
                "devices_behind": self.behind, "release_notes": RELEASE_PAGE + self.version, "url": self.url}


class VersionNotifier(Protocol):
    def agent_version_available(self, workspace_id: int, alert: VersionAvailable) -> None: ...


class VersionAnnouncements:
    """Run every minute by the scheduler."""

    def __init__(self, session_factory: Callable[[], Session], notifier: VersionNotifier, clock: Callable[[], datetime],
                 base_url: str | None = None, newest: str = DEFAULT_VERSION) -> None:
        self._session_factory = session_factory
        self._notifier = notifier
        self._clock = clock
        self._base_url = base_url
        self._newest = newest

    def run(self) -> int:
        """How many messages were sent."""
        S = models.OsquerySettings
        alerts: list[tuple[int, VersionAvailable]] = []
        with self._session_factory() as db:
            released = (new_release(db, self._newest) or {}).get("version")
            for row in db.query(S).filter(S.enabled.is_(True)).order_by(S.id).all():
                for version, offered in self._news(row, released):
                    alerts.append((row.workspace_id, self._alert(db, row, version, offered)))
            # Written before anything is sent: a failing integration is not tried again every minute.
            db.commit()
        for workspace_id, alert in alerts:
            try:
                self._notifier.agent_version_available(workspace_id, alert)
            except Exception as exc:
                logger.warning("Could not tell client %d about osquery %s: %s", workspace_id, alert.version, exc)
        return len(alerts)

    def _news(self, row: models.OsquerySettings, released: str | None) -> list[tuple[str, bool]]:
        news = []
        if _newer(self._newest, row.announced_version):
            # A client that has just started with the newest version has nothing to learn.
            if row.announced_version is not None or chosen_version(row.osquery_version) != self._newest:
                news.append((self._newest, True))
            row.announced_version = self._newest
        if released and _newer(released, row.announced_release):
            news.append((released, False))
            row.announced_release = released
        return news

    def _alert(self, db: Session, row: models.OsquerySettings, version: str, offered: bool) -> VersionAvailable:
        N = models.OsqueryNode
        client = db.get(models.Workspace, row.workspace_id)
        installed = db.query(N.osquery_version).filter(N.workspace_id == row.workspace_id, N.status == NodeStatus.ACTIVE.value)
        alert = VersionAvailable(
            client_name=client.name if client else f"client #{row.workspace_id}", version=version,
            chosen=chosen_version(row.osquery_version), offered=offered,
            behind=sum(agent_state(v, version) is AgentState.OUTDATED for (v,) in installed),
            url=f"{self._base_url}/#/c/{row.workspace_id}/settings" if self._base_url else None,
        )
        db.add(models.OsqueryNodeEvent(workspace_id=row.workspace_id, kind=OFFERED if offered else RELEASED,
                                       detail=f"{version} {alert.chosen}", at=self._clock()))
        return alert


def _newer(version: str, known: str | None) -> bool:
    new, old = version_key(version), version_key(known)
    return new is not None and (old is None or new > old)
