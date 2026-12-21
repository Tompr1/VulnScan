"""
Which osquery version the agents run, compared with the one their client
chose, and whether osquery published a newer release.

Nothing here touches a device: osquery cannot update itself, its installer
must be run again on the machine. A new release is only announced: it is
offered once a platform update pins its packages (app.osquery.packages).
"""
from __future__ import annotations

import json
import logging
import re
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any

from sqlalchemy.orm import Session

from app.core.platform_settings import get_platform_setting, set_platform_setting
from app.osquery.packages import DEFAULT_VERSION, GITHUB_RELEASES

logger = logging.getLogger("v0cday.osquery.updates")

# GitHub's "latest" leaves out drafts and pre-releases: osquery publishes each
# version as a pre-release first.
LATEST_RELEASE_URL = "https://api.github.com/repos/osquery/osquery/releases/latest"
RELEASE_PAGE = "https://github.com/osquery/osquery/releases/tag/"
RELEASE_KEY = "osquery_latest_release"
_MAX_ANSWER = 2 * 1024 * 1024

_NUMBERS = re.compile(r"(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?![\d.])")


def version_key(version: str | None) -> tuple[int, int, int] | None:
    """5.24.1 as numbers (5.9.1 is older than 5.24.1), None if unreadable.
    A build made from a later commit ("5.24.1-3-gabc123") counts as 5.24.1."""
    found = _NUMBERS.match(version or "")
    return (int(found[1]), int(found[2]), int(found[3])) if found else None


class AgentState(StrEnum):
    UP_TO_DATE = "up_to_date"
    OUTDATED = "outdated"
    AHEAD = "ahead"  # newer than the version the client chose: nothing to do
    UNKNOWN = "unknown"


def agent_state(installed: str | None, target: str) -> AgentState:
    """An agent's version against the one its client chose."""
    has, wants = version_key(installed), version_key(target)
    if has is None or wants is None:
        return AgentState.UNKNOWN
    if has == wants:
        return AgentState.UP_TO_DATE
    return AgentState.OUTDATED if has < wants else AgentState.AHEAD


def count_states(versions: Iterable[tuple[str | None, int]], target: str) -> dict[str, int]:
    """How many agents are in each state, from (version, devices) pairs."""
    counts = {state.value: 0 for state in AgentState}
    for version, devices in versions:
        counts[agent_state(version, target).value] += devices
    return counts


# ── New releases of osquery ──────────────────────────────────────────────────

@dataclass(frozen=True)
class Release:
    version: str
    published_at: str | None


def read_release(answer: Any) -> Release | None:
    """GitHub's description of a release; None when it is not a stable one."""
    if not isinstance(answer, dict) or answer.get("prerelease") or answer.get("draft"):
        return None
    version = answer.get("tag_name")
    if not isinstance(version, str) or not _NUMBERS.fullmatch(version):
        return None
    published = answer.get("published_at")
    try:
        datetime.fromisoformat(published)
    except (TypeError, ValueError):
        published = None
    return Release(version, published)


def new_release(db: Session, newest_offered: str = DEFAULT_VERSION) -> dict[str, str | None] | None:
    """The osquery release the platform does not offer yet, if there is one."""
    known = get_platform_setting(db, RELEASE_KEY, {})
    published, offered = version_key(known.get("version")), version_key(newest_offered)
    if published is None or offered is None or published <= offered:
        return None
    return {"version": known["version"], "published_at": known.get("published_at"), "url": RELEASE_PAGE + known["version"]}


def fetch_latest_release() -> Any:
    request = urllib.request.Request(LATEST_RELEASE_URL, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "v0cday",
    })
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 (https, fixed host)
        return json.loads(response.read(_MAX_ANSWER))


class ReleaseWatch:
    """Asks GitHub once a day which osquery release is the latest. The date of
    the last attempt is stored: a restart does not ask again, and a failure
    keeps what was known and waits for a while."""

    _PERIOD = timedelta(days=1)
    _AFTER_FAILURE = timedelta(hours=1)

    def __init__(self, session_factory: Callable[[], Session], clock: Callable[[], datetime],
                 fetch: Callable[[], Any] = fetch_latest_release, package_base_url: str = GITHUB_RELEASES) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._fetch = fetch
        # Packages come from a mirror: this platform does not reach GitHub.
        self._enabled = package_base_url.rstrip("/") == GITHUB_RELEASES

    def run_if_due(self) -> bool:
        """Whether GitHub was asked."""
        if not self._enabled:
            return False
        now = self._clock()
        with self._session_factory() as db:
            known = get_platform_setting(db, RELEASE_KEY, {})
            if not _due(known, now, self._AFTER_FAILURE if known.get("failed") else self._PERIOD):
                return False
        try:
            release = read_release(self._fetch())
        except Exception as exc:  # network, HTTP error, not JSON
            logger.info("Could not ask GitHub for the latest osquery release: %s", type(exc).__name__)
            release = None
        learned = {"version": release.version, "published_at": release.published_at} if release else {
            "version": known.get("version"), "published_at": known.get("published_at")}
        with self._session_factory() as db:
            set_platform_setting(db, RELEASE_KEY, {**learned, "asked_at": now.isoformat(), "failed": release is None})
        return True


def _due(known: dict[str, Any], now: datetime, period: timedelta) -> bool:
    try:
        asked = datetime.fromisoformat(known.get("asked_at"))
    except (TypeError, ValueError):
        return True
    if asked.tzinfo is None:
        asked = asked.replace(tzinfo=timezone.utc)
    return now - asked >= period
