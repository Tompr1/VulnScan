"""
How a client's devices move to a new osquery version: pilots first, a few
devices at a time, and nothing more as soon as updates fail.

A rollout starts when automatic updates are on and the client's version
changes. Its stages:

    pilots     only the devices chosen as pilots update. The others follow
               once a pilot has run the new version for a day and no pilot
               heard from lately is still behind (or an administrator says so)
    everyone   every device behind updates; this is where a client without
               pilots starts
    stopped    a pilot failed, or several devices did: no device updates until
               an administrator resumes

A device fails in two ways. Its update program reports it, through osquery's
inventory. Or osquery never comes back after the update and so reports
nothing: the program itself still calls the gateway, and a program that keeps
calling while its osquery stays silent is what gives it away. A device that is simply
switched off is silent on both sides and counts for nothing.

As a failure takes a while to be known, only MAX_AT_ONCE devices (or a tenth
of the fleet) may be updating at a time.

An administrator can also ask one device to update now: it does at its next
visit, whatever the stage, automatic updates on or not.

Decisions are taken by the platform's scheduler (RolloutWatch); the agent
gateway only reads them (app.osquery.updater).
"""
from __future__ import annotations

import logging
import math
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any, Protocol

from sqlalchemy.orm import Session

from app.db import models
from app.osquery.enrollment import NodeStatus
from app.osquery.packages import chosen_version
from app.osquery.updates import AgentState, agent_state

logger = logging.getLogger("v0cday.osquery.rollout")

UPDATED, DOWNLOAD = "updated", "download"
SILENT = "silent"  # osquery did not come back after the update
STOPPED_EVENT, RESUMED_EVENT, OPENED_EVENT = "rollout_stopped", "rollout_resumed", "rollout_opened"

MAX_AT_ONCE = 5
_SHARE_AT_ONCE = 0.1
MAX_FAILURES = 3
_SHARE_OF_FAILURES = 0.2
# How long a pilot runs the new version before the others follow.
PILOT_PERIOD = timedelta(days=1)
# A pilot not heard from for longer does not hold the others back.
_PILOT_ABSENT = timedelta(days=1)
# A device sent a package and never heard from again was switched off.
IN_PROGRESS_FOR = timedelta(hours=6)
# osquery calls every minute, its update program every 5 minutes (every hour
# on devices whose installer is older).
_SILENCE = timedelta(minutes=30)
_VISITS_ALONE = 2
# The other way round: osquery calls, its update program does not. Longer than
# the hourly visit of older installers.
_PROGRAM_SILENCE = timedelta(hours=2)
# The update program does not try a version that failed before that.
RETRY_AFTER = timedelta(hours=23)


class Stage(StrEnum):
    PILOTS = "pilots"
    EVERYONE = "everyone"
    STOPPED = "stopped"


@dataclass(frozen=True)
class Device:
    """What the decisions need to know of an active device."""

    id: int
    name: str
    osquery_version: str | None
    pilot: bool = False
    has_program: bool = True
    last_seen_at: datetime | None = None
    program_seen_at: datetime | None = None
    visits_alone: int = 0  # of the program, see visits_alone()
    sent_version: str | None = None
    sent_at: datetime | None = None
    result: str | None = None
    result_version: str | None = None
    result_at: datetime | None = None  # when the platform learned it: devices' clocks may be wrong

    @classmethod
    def of(cls, row: Any) -> Device:
        return cls(
            id=row.id, name=row.hostname or row.host_identifier, osquery_version=row.osquery_version,
            pilot=bool(row.update_pilot), has_program=row.updater_key_hash is not None,
            last_seen_at=utc(row.last_seen_at), program_seen_at=utc(row.updater_seen_at),
            visits_alone=row.updater_visits_alone or 0,
            sent_version=row.update_sent_version, sent_at=utc(row.update_sent_at),
            result=row.update_result, result_version=row.update_version, result_at=utc(row.update_reported_at),
        )

    def runs(self, version: str) -> bool:
        return agent_state(self.osquery_version, version) is AgentState.UP_TO_DATE

    def behind(self, version: str) -> bool:
        return agent_state(self.osquery_version, version) is AgentState.OUTDATED


@dataclass(frozen=True)
class Failure:
    device_id: int
    name: str
    reason: str
    at: datetime


def failure(device: Device, version: str) -> Failure | None:
    """What went wrong with ``version`` on this device. A package that could
    not be downloaded changed nothing there: not a failure of the version."""
    if _went_silent(device, version):
        return Failure(device.id, device.name, SILENT, device.sent_at)
    if (device.result_version == version and device.result not in (None, UPDATED, DOWNLOAD)
            and device.result_at is not None and not device.runs(version)):
        return Failure(device.id, device.name, device.result, device.result_at)
    return None


def visits_alone(row: Any) -> int:
    """How many visits in a row, the one being made included, the update
    program made without osquery calling since the visit before."""
    before, heard = utc(row.updater_seen_at), utc(row.last_seen_at)
    if before is None or (heard is not None and heard >= before):
        return 0
    return (row.updater_visits_alone or 0) + 1


def program_silent(row: Any) -> bool:
    """osquery still calls, but its update program has not for a while, or
    never did since the device enrolled: its scheduled task is missing or
    cannot reach the platform. No update can happen there."""
    if row.updater_key_hash is None or row.last_seen_at is None:
        return False
    since = max((utc(at) for at in (row.updater_seen_at, row.last_enrolled_at) if at is not None), default=None)
    return since is not None and utc(row.last_seen_at) - since >= _PROGRAM_SILENCE


def _went_silent(device: Device, version: str) -> bool:
    """The update program goes on calling after the update, osquery does not.
    One visit proves nothing: when a computer wakes up, the program may be the
    first to call."""
    if device.sent_version != version or device.sent_at is None or device.program_seen_at is None:
        return False
    heard = max(device.last_seen_at or device.sent_at, device.sent_at)
    return device.program_seen_at - heard >= _SILENCE and device.visits_alone >= _VISITS_ALONE


def failed_recently(device: Device, version: str, now: datetime) -> bool:
    """The device's own program would not try again yet."""
    return (device.result_version == version and device.result not in (None, UPDATED)
            and device.result_at is not None and now - device.result_at < RETRY_AFTER)


def in_progress(device: Device, version: str, now: datetime) -> bool:
    """It was given the package and has not said how it went."""
    return (device.sent_version == version and device.sent_at is not None and now - device.sent_at < IN_PROGRESS_FOR
            and not device.runs(version))


def at_once(devices: int) -> int:
    """How many of a client's devices may be updating at the same time."""
    return max(MAX_AT_ONCE, math.ceil(devices * _SHARE_AT_ONCE))


def failures_to_stop(devices: int) -> int:
    """How many failures stop the rollout: one is enough in a tiny fleet."""
    return max(1, min(MAX_FAILURES, math.ceil(devices * _SHARE_OF_FAILURES)))


def failures_since(devices: Iterable[Device], version: str, since: datetime) -> list[Failure]:
    """Those an administrator has not already looked at by resuming."""
    found = (failure(device, version) for device in devices)
    return sorted((f for f in found if f is not None and f.at > since), key=lambda f: f.at)


def must_stop(devices: Sequence[Device], version: str, opened: bool, since: datetime) -> bool:
    failures = failures_since(devices, version, since)
    pilots = {device.id for device in devices if device.pilot}
    return (len(failures) >= failures_to_stop(len(devices))
            or (not opened and any(f.device_id in pilots for f in failures)))


def pilots_are_fine(devices: Iterable[Device], version: str, now: datetime) -> bool:
    """A pilot has run the version for a day, and none within reach is behind."""
    pilots = [device for device in devices if device.pilot]
    if any(p.behind(version) and p.has_program and p.last_seen_at and now - p.last_seen_at < _PILOT_ABSENT for p in pilots):
        return False
    return any(proven_at(p, version) is not None and p.last_seen_at and p.last_seen_at >= proven_at(p, version) for p in pilots)


def proven_at(pilot: Device, version: str) -> datetime | None:
    """When this pilot, still answering, will have run the version for long
    enough; None if it does not run it. One installed by hand has no date."""
    if not pilot.runs(version):
        return None
    if pilot.result == UPDATED and pilot.result_version == version and pilot.result_at:
        return pilot.result_at + PILOT_PERIOD
    return datetime.min.replace(tzinfo=timezone.utc)


# ── A client's rollout, as stored ────────────────────────────────────────────

def stage_of(row: Any) -> Stage | None:
    """The stage of a client's settings; None without a rollout."""
    if not row.auto_update or not row.rollout_version:
        return None
    if row.rollout_stopped_at is not None:
        return Stage.STOPPED
    return Stage.EVERYONE if row.rollout_open else Stage.PILOTS


class NotAllowed(ValueError):
    """The rollout is not in a state where this can be asked."""


class Rollout:
    """The rollout of one client. The caller commits."""

    def __init__(self, db: Session, row: models.OsquerySettings, now: datetime) -> None:
        self._db = db
        self._row = row
        self._now = now
        self.version = chosen_version(row.osquery_version)

    @property
    def stage(self) -> Stage | None:
        return stage_of(self._row)

    def devices(self) -> list[Device]:
        N = models.OsqueryNode
        rows = self._db.query(N).filter(N.workspace_id == self._row.workspace_id, N.status == NodeStatus.ACTIVE.value).order_by(N.id)
        return [Device.of(node) for node in rows]

    def advance(self) -> bool:
        """Starts, opens, stops or ends the rollout, as things stand. True
        when it has just been stopped."""
        row = self._row
        if not row.auto_update:
            if row.rollout_version is not None:
                row.rollout_version = row.rollout_since = row.rollout_stopped_at = None
                row.rollout_open = False
            return False
        devices = self.devices()
        if row.rollout_version != self.version:
            row.rollout_version, row.rollout_since, row.rollout_stopped_at = self.version, self._now, None
            row.rollout_open = not any(device.pilot for device in devices)
            return False
        if row.rollout_stopped_at is not None:
            return False
        if must_stop(devices, self.version, row.rollout_open, utc(row.rollout_since)):
            row.rollout_stopped_at = self._now
            self._record(STOPPED_EVENT)
            return True
        if not row.rollout_open and pilots_are_fine(devices, self.version, self._now):
            row.rollout_open = True
            self._record(OPENED_EVENT)
        return False

    def resume(self, user_id: int | None) -> None:
        """Where it was stopped. The failures so far are known: only new ones count."""
        if self.stage is not Stage.STOPPED:
            raise NotAllowed("The updates are not stopped")
        self._row.rollout_stopped_at, self._row.rollout_since = None, self._now
        self._record(RESUMED_EVENT, user_id)

    def open(self, user_id: int | None) -> None:
        """Every device, without waiting for the pilots."""
        if self.stage is not Stage.PILOTS:
            raise NotAllowed("The updates are not waiting for the pilots")
        self._row.rollout_open = True
        self._record(OPENED_EVENT, user_id)

    def failures(self) -> list[Failure]:
        return failures_since(self.devices(), self.version, utc(self._row.rollout_since))

    def view(self) -> dict[str, Any] | None:
        """For the interface; None while devices are updated by hand."""
        stage = self.stage
        if stage is None:
            return None
        devices = self.devices()
        pilots = [device for device in devices if device.pilot]
        proofs = [proof for p in pilots if (proof := proven_at(p, self.version)) and proof > self._now]
        return {
            "stage": stage.value,
            "version": self._row.rollout_version,
            "since": utc(self._row.rollout_since).isoformat(),
            "devices": len(devices),
            "behind": sum(device.behind(self.version) for device in devices),
            "in_progress": sum(in_progress(device, self.version, self._now) for device in devices),
            "at_once": at_once(len(devices)),
            "pilots": len(pilots),
            "pilots_updated": sum(pilot.runs(self.version) for pilot in pilots),
            "opens_at": min(proofs).isoformat() if proofs and stage is Stage.PILOTS else None,
            "failures": [{"node_id": f.device_id, "name": f.name, "reason": f.reason, "at": f.at.isoformat()}
                         for f in failures_since(devices, self.version, utc(self._row.rollout_since))],
        }

    def _record(self, kind: str, user_id: int | None = None) -> None:
        self._db.add(models.OsqueryNodeEvent(
            workspace_id=self._row.workspace_id, node_id=None, kind=kind, host_identifier="",
            detail=self.version + (f" user={user_id}" if user_id else ""), at=self._now,
        ))


# ── The platform's scheduler ─────────────────────────────────────────────────

EVENT = "agent_updates_stopped"


@dataclass(frozen=True)
class UpdatesStopped:
    """The message sent to the client's integrations."""

    client_name: str
    version: str
    failures: tuple[Failure, ...]
    behind: int
    url: str | None = None

    @property
    def subject(self) -> str:
        return f"v0cday: osquery updates stopped for {self.client_name}"

    @property
    def lines(self) -> list[str]:
        names = ", ".join(f"{f.name} ({f.reason})" for f in self.failures[:10])
        more = f" and {len(self.failures) - 10} more" if len(self.failures) > 10 else ""
        return [
            f"The update to osquery {self.version} failed on {len(self.failures)} device(s): {names}{more}.",
            f"No other device updates until an administrator resumes ({self.behind} still behind).",
        ]

    def webhook_payload(self) -> dict[str, Any]:
        return {
            "client": self.client_name, "version": self.version, "behind": self.behind, "url": self.url,
            "failures": [{"device": f.name, "reason": f.reason, "at": f.at.isoformat()} for f in self.failures],
        }


class StopNotifier(Protocol):
    def agent_updates_stopped(self, workspace_id: int, alert: UpdatesStopped) -> None: ...


class RolloutWatch:
    """Run every minute: moves each client's rollout forward, or stops it."""

    def __init__(self, session_factory: Callable[[], Session], notifier: StopNotifier, clock: Callable[[], datetime],
                 base_url: str | None = None) -> None:
        self._session_factory = session_factory
        self._notifier = notifier
        self._clock = clock
        self._base_url = base_url

    def run(self) -> int:
        """How many rollouts were stopped."""
        S = models.OsquerySettings
        alerts: list[tuple[int, UpdatesStopped]] = []
        with self._session_factory() as db:
            for (settings_id,) in db.query(S.id).filter(S.enabled.is_(True)).order_by(S.id).all():
                try:
                    row = db.get(S, settings_id, with_for_update=True, populate_existing=True)
                    rollout = Rollout(db, row, self._clock())
                    if rollout.advance():
                        alerts.append((row.workspace_id, self._alert(db, row, rollout)))
                    db.commit()
                except Exception as exc:  # one client's trouble must not leave the others unwatched
                    db.rollback()
                    logger.warning("osquery rollout of settings #%d not checked: %s", settings_id, exc)
        for workspace_id, alert in alerts:
            logger.warning("osquery updates stopped for client %d: %d failure(s)", workspace_id, len(alert.failures))
            try:
                self._notifier.agent_updates_stopped(workspace_id, alert)
            except Exception as exc:  # the rollout is stopped all the same
                logger.warning("Could not tell that osquery updates stopped: %s", exc)
        return len(alerts)

    def _alert(self, db: Session, row: models.OsquerySettings, rollout: Rollout) -> UpdatesStopped:
        client = db.get(models.Workspace, row.workspace_id)
        return UpdatesStopped(
            client_name=client.name if client else f"client #{row.workspace_id}", version=rollout.version,
            failures=tuple(rollout.failures()), behind=sum(d.behind(rollout.version) for d in rollout.devices()),
            url=f"{self._base_url}/#/c/{row.workspace_id}/settings" if self._base_url else None,
        )


def utc(moment: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; columns are UTC."""
    return moment if moment is None or moment.tzinfo else moment.replace(tzinfo=timezone.utc)
