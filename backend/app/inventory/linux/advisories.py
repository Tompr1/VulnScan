"""
Storage and refresh of the distributions' advisories, shared by every client.

They are downloaded by the audit that needs them, at most once a day, and only
for the releases found in the inventories. Nothing about the devices is sent:
whole documents are fetched and matched here. When a download fails, the
advisories already stored are kept, and the audit says how old they are.
"""
from __future__ import annotations

import json
import logging
import tempfile
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable
from datetime import datetime, timedelta, timezone
from typing import IO, Protocol

import httpx
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.cve.matcher import CveRecord
from app.db import models
from app.inventory.linux import feeds
from app.inventory.linux.feeds import FeedFormatError, Fix, Fixes
from app.inventory.linux.releases import ALMA, DEBIAN, REDHAT, ROCKY, UBUNTU, LinuxRelease

logger = logging.getLogger(__name__)

DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.pkg.oval.xml.bz2"
_OSV = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
OSV_URLS = {
    REDHAT: _OSV.format(ecosystem="Red%20Hat"),
    ROCKY: _OSV.format(ecosystem="Rocky%20Linux"),
    ALMA: _OSV.format(ecosystem="AlmaLinux"),
}
REFRESH_EVERY = timedelta(hours=20)  # the daily audit always finds them due
RETRY_AFTER = timedelta(hours=1)
STALE_AFTER = timedelta(days=3)
_MAX_DOCUMENT_BYTES = 400 * 1024 * 1024
_BATCH = 500

SessionFactory = Callable[[], Session]


class DownloadError(RuntimeError):
    pass


class LinuxAdvisories(Protocol):
    def prepare(self, releases: Collection[LinuxRelease]) -> list[str]:
        """Refresh what is due; returns the gaps the audit must report."""

    def is_loaded(self, release: LinuxRelease) -> bool: ...

    def fixes(self, release: LinuxRelease, packages: Collection[str]) -> Fixes: ...

    def describe(self, cve_ids: Collection[str]) -> dict[str, CveRecord]:
        """What NVD says of these CVEs (summary, CVSS), when it is known."""


class InMemoryLinuxAdvisories:
    def __init__(self, fixes: dict[str, Fixes] | None = None, records: Iterable[CveRecord] = (), notes: Iterable[str] = ()) -> None:
        self._fixes = fixes or {}  # by release id
        self._records = {r.cve_id: r for r in records}
        self._notes = list(notes)

    def prepare(self, releases: Collection[LinuxRelease]) -> list[str]:
        return list(self._notes)

    def is_loaded(self, release: LinuxRelease) -> bool:
        return release.id in self._fixes

    def fixes(self, release: LinuxRelease, packages: Collection[str]) -> Fixes:
        known = self._fixes.get(release.id, {})
        return {name: known[name] for name in packages if name in known}

    def describe(self, cve_ids: Collection[str]) -> dict[str, CveRecord]:
        return {c: self._records[c] for c in cve_ids if c in self._records}


class SqlLinuxAdvisories:
    def __init__(
        self,
        session_factory: SessionFactory,
        http: httpx.Client | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._session_factory = session_factory
        self._http = http
        self._clock = clock

    # ── Reading ──────────────────────────────────────────────────────────────

    def is_loaded(self, release: LinuxRelease) -> bool:
        with self._session_factory() as db:
            feed = db.get(models.LinuxAdvisoryFeed, release.id)
            return feed is not None and feed.refreshed_at is not None

    def fixes(self, release: LinuxRelease, packages: Collection[str]) -> Fixes:
        P, found = models.LinuxAdvisoryPackage, {}
        with self._session_factory() as db:
            for names in _batches(sorted(packages)):
                for row in db.query(P).filter(P.release == release.id, P.package.in_(names)):
                    found[row.package] = [Fix(*fix) for fix in json.loads(row.fixes_json)]
        return found

    def packages_among(self, release: LinuxRelease, packages: Collection[str]) -> frozenset[str]:
        """Those of ``packages`` the advisories name."""
        P, found = models.LinuxAdvisoryPackage, set()
        with self._session_factory() as db:
            for names in _batches(sorted(packages)):
                found.update(name for (name,) in db.query(P.package).filter(P.release == release.id, P.package.in_(names)))
        return frozenset(found)

    def describe(self, cve_ids: Collection[str]) -> dict[str, CveRecord]:
        E, found = models.CveEntry, {}
        with self._session_factory() as db:
            for ids in _batches(sorted(cve_ids)):
                for row in db.query(E.cve_id, E.summary, E.severity, E.cvss).filter(E.cve_id.in_(ids)):
                    found[row.cve_id] = CveRecord(row.cve_id, row.summary or "", row.severity or "medium", row.cvss)
        return found

    # ── Refresh ──────────────────────────────────────────────────────────────

    def prepare(self, releases: Collection[LinuxRelease]) -> list[str]:
        by_distribution: dict[str, list[LinuxRelease]] = defaultdict(list)
        for release in sorted(set(releases), key=lambda r: r.id):
            if self._claim(release):
                by_distribution[release.distribution].append(release)
        for distribution, due in by_distribution.items():
            if distribution == UBUNTU:  # one file per release
                for release in due:
                    self._refresh(distribution, [release])
            else:
                self._refresh(distribution, due)
        return [note for release in sorted(set(releases), key=lambda r: r.id) if (note := self._gap(release))]

    def _claim(self, release: LinuxRelease) -> bool:
        """Whether this audit downloads the release: it is due, and no other
        audit started doing so a moment ago."""
        now = self._clock()
        with self._session_factory() as db:
            feed = db.query(models.LinuxAdvisoryFeed).filter_by(release=release.id).with_for_update().one_or_none()
            if feed is None:
                feed = models.LinuxAdvisoryFeed(release=release.id)
                db.add(feed)
            elif (feed.refreshed_at and now - _utc(feed.refreshed_at) < REFRESH_EVERY) or (
                feed.attempted_at and now - _utc(feed.attempted_at) < RETRY_AFTER
            ):
                return False
            feed.attempted_at = now
            try:
                db.commit()
            except IntegrityError:  # claimed by another worker between the two
                return False
            return True

    def _refresh(self, distribution: str, releases: list[LinuxRelease]) -> None:
        try:
            by_key = self._download(distribution, [r.key for r in releases])
        except (DownloadError, FeedFormatError) as exc:
            logger.warning("%s security advisories not refreshed: %s", distribution, exc)
            self._failed(releases, str(exc))
            return
        for release in releases:
            fixes = by_key.get(release.key) or {}
            if fixes:
                self._store(release, fixes)
            else:
                self._failed([release], "the distribution publishes no advisory for this release (end of life?)")

    def _download(self, distribution: str, keys: list[str]) -> dict[str, Fixes]:
        url = {DEBIAN: DEBIAN_URL, UBUNTU: UBUNTU_URL.format(codename=keys[0])}.get(distribution) or OSV_URLS[distribution]
        with tempfile.TemporaryFile() as document:
            self._fetch(url, document)
            document.seek(0)
            if distribution == DEBIAN:
                return feeds.debian_fixes(document, keys)
            if distribution == UBUNTU:
                return {keys[0]: feeds.ubuntu_fixes(document)}
            return feeds.rpm_fixes(document, distribution, keys)

    def _fetch(self, url: str, document: IO[bytes]) -> None:
        client = self._http or httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": "v0cday"})
        size = 0
        try:
            with client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise DownloadError(f"{url} answered HTTP {response.status_code}")
                for chunk in response.iter_bytes(1024 * 1024):
                    size += len(chunk)
                    if size > _MAX_DOCUMENT_BYTES:
                        raise DownloadError(f"{url} is larger than expected")
                    document.write(chunk)
        except httpx.HTTPError as exc:
            raise DownloadError(f"{url} is unreachable: {exc}") from exc
        finally:
            if self._http is None:
                client.close()

    def _store(self, release: LinuxRelease, fixes: Fixes) -> None:
        P = models.LinuxAdvisoryPackage
        with self._session_factory() as db:
            db.query(P).filter(P.release == release.id).delete(synchronize_session=False)
            for names in _batches(sorted(fixes)):
                db.bulk_insert_mappings(P, [
                    {"release": release.id, "package": name[:255],
                     "fixes_json": json.dumps([fix.to_row() for fix in fixes[name]], separators=(",", ":"))}
                    for name in names
                ])
            feed = db.get(models.LinuxAdvisoryFeed, release.id)
            feed.refreshed_at, feed.packages, feed.error = self._clock(), len(fixes), None
            db.commit()
        logger.info("%s: advisories of %d packages", release.label, len(fixes))

    def _failed(self, releases: list[LinuxRelease], reason: str) -> None:
        with self._session_factory() as db:
            for release in releases:
                db.get(models.LinuxAdvisoryFeed, release.id).error = reason[:500]
            db.commit()

    def _gap(self, release: LinuxRelease) -> str | None:
        with self._session_factory() as db:
            feed = db.get(models.LinuxAdvisoryFeed, release.id)
            refreshed_at, error = (_utc(feed.refreshed_at), feed.error) if feed else (None, None)
        if refreshed_at is None:
            return (f"No security advisories for {release.label} ({error or 'another audit is downloading them'}): "
                    "the packages of its devices were not checked against known CVEs.")
        if self._clock() - refreshed_at > STALE_AFTER:
            return (f"The security advisories of {release.label} date from {refreshed_at.date().isoformat()} "
                    f"({error or 'refresh pending'}): newer CVEs are missing.")
        return None


def _batches(items: list) -> Iterable[list]:
    return (items[start:start + _BATCH] for start in range(0, len(items), _BATCH))


def _utc(moment: datetime | None) -> datetime | None:
    return moment if moment is None or moment.tzinfo else moment.replace(tzinfo=timezone.utc)
