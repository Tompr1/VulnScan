"""
Reads the sign-ins as they come and raises an alert on two signs of a stolen
or attacked account: repeated refused sign-ins, and a super admin signing in
from an address never seen for that account.

Every alert is a row of the activity log: that is where the watch looks to
raise each one once, also across a restart. It is sent to the channels of the
MSP (app.activity.alerts) first, so that the row tells how that went.
"""
from __future__ import annotations

import ipaddress
import logging
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.activity.catalog import NEW_ADDRESS, SIGN_IN_FAILURES, Action
from app.activity.record import DENIED, FAILED, SUCCESS, record_background
from app.db import models

logger = logging.getLogger("v0cday.activity")

FAILURES = 5  # refused sign-ins…
WINDOW = timedelta(minutes=15)  # …within this
QUIET = timedelta(hours=6)  # an attack that lasts is told again after this
_RECENT = timedelta(days=1)  # sign-ins looked at again, in case a check was missed
_REFUSED = (401, 429)  # wrong password or unknown account, too many attempts


@dataclass(frozen=True)
class Alert:
    """``text`` is sent out: it never quotes what a stranger typed."""

    action: Action
    subject: str  # the account, or the address
    text: str
    details: dict[str, Any] = field(default_factory=dict)
    user_id: int | None = None
    session: models.UserSession | None = None


class AlertSender(Protocol):
    def send(self, alerts: Sequence[Alert]) -> dict[str, bool]:
        """Channel -> whether it took the message. Never raises."""


class ActivityWatch:
    def __init__(self, session_factory: Callable[[], Session], sender: AlertSender, clock: Callable[[], datetime]) -> None:
        self._session_factory = session_factory
        self._sender = sender
        self._clock = clock

    def check(self) -> list[Alert]:
        now = self._clock()
        with self._session_factory() as db:
            alerts = [*self._repeated_failures(db, now), *self._new_addresses(db, now)]
            if not alerts:
                return []
            sent = self._sender.send(alerts)
            for alert in alerts:
                logger.warning("Security alert: %s", alert.text)
                self._record(db, alert, sent)
        return alerts

    @staticmethod
    def _record(db: Session, alert: Alert, sent: dict[str, bool]) -> None:
        origin = alert.session
        where = {"ip": origin.ip, "location": origin.location, "user_agent": origin.user_agent,
                 "session_id": origin.id} if origin else {}
        record_background(
            db, alert.action, resource=alert.subject, resource_id=alert.user_id or "",
            outcome=SUCCESS if all(sent.values()) else FAILED, origin=where,
            reason=alert.text, **alert.details,
            sent_to=[name for name, ok in sent.items() if ok], not_sent_to=[name for name, ok in sent.items() if not ok],
        )

    # ── Repeated refused sign-ins ────────────────────────────────────────

    def _repeated_failures(self, db: Session, now: datetime) -> list[Alert]:
        log = models.AuditLog
        attempts = db.execute(
            select(func.lower(log.resource), log.ip, func.count())
            .where(log.event == "session.login", log.outcome == DENIED, log.status_code.in_(_REFUSED),
                   log.created_at > now - WINDOW)
            .group_by(func.lower(log.resource), log.ip)
        ).all()
        if sum(count for _, _, count in attempts) < FAILURES:
            return []
        told = set(db.scalars(select(log.resource).where(log.event == SIGN_IN_FAILURES.code, log.created_at > now - QUIET)))
        by_account: dict[str, dict[str, int]] = defaultdict(dict)
        for name, ip, count in attempts:
            by_account[name][ip] = count

        found = []
        for user_id, email in db.execute(select(models.User.id, models.User.email)).all():
            ips = by_account.get(email.lower(), {})
            if sum(ips.values()) < FAILURES:
                continue
            del by_account[email.lower()]  # explained: not told again below, by address
            if email not in told:
                found.append(self._failures_on(user_id, email, ips))

        # Few attempts on each of many accounts, or on accounts that do not exist.
        by_address: dict[str, dict[str, int]] = defaultdict(dict)
        for name, ips in by_account.items():
            for ip, count in ips.items():
                by_address[ip][name] = count
        for ip, names in by_address.items():
            total = sum(names.values())
            if total >= FAILURES and ip not in told:
                found.append(Alert(
                    SIGN_IN_FAILURES, ip,
                    f"{total} refused sign-ins in {_minutes(WINDOW)} from {ip}, on {_count(len(names), 'account name')}",
                    {"attempts": total, "names_tried": sorted(names)[:20]},
                ))
        return found

    @staticmethod
    def _failures_on(user_id: int, email: str, ips: dict[str, int]) -> Alert:
        total = sum(ips.values())
        origin = next(iter(ips)) if len(ips) == 1 else _count(len(ips), "address", "addresses")
        return Alert(SIGN_IN_FAILURES, email, f"{total} refused sign-ins in {_minutes(WINDOW)} on {email}, from {origin}",
                     {"attempts": total, "addresses": sorted(ips)[:20]}, user_id)

    # ── A super admin at a new address ───────────────────────────────────

    def _new_addresses(self, db: Session, now: datetime) -> list[Alert]:
        session, log = models.UserSession, models.AuditLog
        recent = db.scalars(
            select(session).join(models.User, models.User.id == session.user_id)
            .where(models.User.is_global_admin.is_(True), session.started_at > now - _RECENT)
            .order_by(session.started_at)
        ).all()
        if not recent:
            return []
        told = set(db.scalars(select(log.session_id).where(
            log.event == NEW_ADDRESS.code, log.session_id.in_([s.id for s in recent]))))
        found = []
        for s in recent:
            network = _network(s.ip)
            if s.id in told or network is None:
                continue
            known = {_network(ip) for ip in db.scalars(
                select(session.ip).where(session.user_id == s.user_id, session.started_at < s.started_at).distinct())} - {None}
            # The first sign-in from an address known has nothing to be compared with.
            if known and network not in known:
                place = f" ({s.location})" if s.location else ""
                found.append(Alert(
                    NEW_ADDRESS, s.email, f"Super admin {s.email} signed in from a new address: {s.ip}{place}",
                    user_id=s.user_id, session=s,
                ))
        return found


def _network(ip: str) -> str | None:
    """What tells one place from another: an IPv6 device changes address
    every day within its /64. None when the address is not known."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return str(ipaddress.ip_network((address, 64), strict=False)) if address.version == 6 else str(address)


def _minutes(span: timedelta) -> str:
    return f"{int(span.total_seconds() // 60)} minutes"


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"
