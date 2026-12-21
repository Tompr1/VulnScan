"""
What the platform asks every device for, and how it reads the answers.

Every query is a snapshot (the whole table each time, not a difference), run
by osquery on its own schedule and sent back through the log endpoint. The
platform keeps the latest snapshot of each query of each device. Columns are
named (no SELECT *) where the table is large, so that a snapshot stays small;
tables are those of osquery 5.24 (specs/*.table).

Answers come from any device holding the client's secret: names are checked
against this catalogue, rows and values are cut to size, nothing else is kept.
"""
from __future__ import annotations

import json
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

# osquery's platform filter: windows, darwin, linux, posix (darwin + linux).
WINDOWS, DARWIN, LINUX = "windows", "darwin", "linux"

SYSTEM, ENCRYPTION, SOFTWARE, EXTENSIONS, UPDATER = "system", "encryption", "software", "extensions", "updater"

# Snapshot rows kept per query, and characters kept per value.
MAX_ROWS = 20_000
MAX_VALUE = 1024
MAX_COLUMNS = 64
# A device seen within this delay is online; past it, silent.
ONLINE_WINDOW = timedelta(minutes=15)
# A result older than this (a device that was offline) or dated in the future
# is dated when it arrives instead.
_PLAUSIBLE_AGE = timedelta(days=30)
# A new device sends its first inventory at this pace (seconds) instead of
# over the whole normal interval; for this long at most, so that a query
# failing on a device does not run every minute for ever.
FIRST_INTERVAL = 60
FIRST_INVENTORY_WINDOW = timedelta(hours=1)


@dataclass(frozen=True)
class Query:
    name: str
    sql: str
    kind: str
    platform: str | None = None


# Where the update program keeps its state, per system.
UPDATER_STATUS = {
    WINDOWS: r"C:\Program Files\v0cday\osquery-updater\status",
    DARWIN: "/Library/Application Support/v0cday/osquery-updater/status",
    LINUX: "/var/lib/v0cday/osquery-updater/status",
}

_USER_EXTENSIONS = "FROM users CROSS JOIN {table} USING (uid)"

QUERIES: tuple[Query, ...] = (
    Query("v0_os_version",
          "SELECT name, version, major, minor, patch, build, platform, platform_like, codename, arch FROM os_version;",
          SYSTEM),
    Query("v0_system_info",
          "SELECT hostname, computer_name, uuid, hardware_vendor, hardware_model, hardware_serial, cpu_brand, "
          "physical_memory FROM system_info;",
          SYSTEM),
    Query("v0_kernel", "SELECT version FROM kernel_info;", SYSTEM),
    Query("v0_osquery", "SELECT version FROM osquery_info;", SYSTEM),
    # Windows' exact build: CurrentBuild.UBR (the monthly update) and its release (24H2).
    Query("v0_windows_build",
          "SELECT name, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' "
          "AND name IN ('CurrentBuild', 'UBR', 'DisplayVersion', 'EditionID');",
          SYSTEM, WINDOWS),
    Query("v0_disk_windows",
          "SELECT drive_letter, protection_status, conversion_status, encryption_method, percentage_encrypted "
          "FROM bitlocker_info;",
          ENCRYPTION, WINDOWS),
    Query("v0_disk_macos",
          "SELECT name, encrypted, type, encryption_status, filevault_status FROM disk_encryption;",
          ENCRYPTION, DARWIN),
    Query("v0_disk_linux",
          "SELECT m.path, m.device, m.device_alias, d.name, d.encrypted, d.type FROM mounts m "
          "LEFT JOIN disk_encryption d ON d.name IN (m.device, m.device_alias) WHERE m.path = '/';",
          ENCRYPTION, LINUX),
    Query("v0_programs",
          "SELECT name, version, publisher, install_date, identifying_number FROM programs;",
          SOFTWARE, WINDOWS),
    Query("v0_apps",
          "SELECT name, bundle_identifier, bundle_short_version, bundle_version, path FROM apps;",
          SOFTWARE, DARWIN),
    Query("v0_deb_packages",
          "SELECT name, version, arch, source, status, maintainer FROM deb_packages;",
          SOFTWARE, LINUX),
    Query("v0_rpm_packages",
          "SELECT name, version, release, epoch, arch, vendor, source FROM rpm_packages;",
          SOFTWARE, LINUX),
    Query("v0_chrome_extensions",
          "SELECT users.username, chrome_extensions.browser_type, chrome_extensions.name, chrome_extensions.identifier, "
          "chrome_extensions.version, chrome_extensions.profile, chrome_extensions.from_webstore, chrome_extensions.state "
          + _USER_EXTENSIONS.format(table="chrome_extensions") + ";",
          EXTENSIONS),
    Query("v0_firefox_addons",
          "SELECT users.username, firefox_addons.name, firefox_addons.identifier, firefox_addons.version, "
          "firefox_addons.type, firefox_addons.active " + _USER_EXTENSIONS.format(table="firefox_addons") + ";",
          EXTENSIONS),
    Query("v0_safari_extensions",
          "SELECT users.username, safari_extensions.name, safari_extensions.identifier, safari_extensions.version "
          + _USER_EXTENSIONS.format(table="safari_extensions") + ";",
          EXTENSIONS, DARWIN),
    # What the update program left in its folder (app.osquery.updater).
    *(Query(f"v0_updater_{system}", f"SELECT filename, mtime FROM file WHERE directory = '{folder}';", UPDATER, system)
      for system, folder in UPDATER_STATUS.items()),
)
QUERY_NAMES = frozenset(q.name for q in QUERIES)
_BY_NAME = {q.name: q for q in QUERIES}
UPDATER_QUERIES = tuple(q.name for q in QUERIES if q.kind == UPDATER)
SUMMARY_QUERIES = tuple(q.name for q in QUERIES if q.kind in (SYSTEM, ENCRYPTION))


def missing_queries(platform: str | None, received: Collection[str], kinds: Collection[str] | None = None) -> tuple[Query, ...]:
    """The queries a device of this platform has not answered yet, an empty
    answer being one. ``platform`` is osquery's own ("windows", "darwin" or
    the Linux distribution); unknown, every query is expected."""
    system = platform if platform in (None, "", WINDOWS, DARWIN) else LINUX
    return tuple(
        q for q in QUERIES
        if q.name not in received and (kinds is None or q.kind in kinds) and (not system or q.platform in (None, system))
    )


def agent_config(active: bool, interval_seconds: int, awaited: Collection[str] = ()) -> dict[str, Any]:
    """osquery's configuration for a device. A device waiting for approval
    gets no query: nothing is collected before an administrator says so.
    ``awaited``: queries of its first inventory, run right away."""
    if not active:
        return {"schedule": {}}
    interval = max(60, int(interval_seconds))
    schedule = {}
    for query in QUERIES:
        entry: dict[str, Any] = {"query": query.sql, "interval": min(interval, FIRST_INTERVAL) if query.name in awaited else interval,
                                 "snapshot": True}
        if query.platform:
            entry["platform"] = query.platform
        schedule[query.name] = entry
    return {"schedule": schedule}


# ── Reading results ──────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Snapshot:
    name: str
    rows: list[dict[str, str]]
    truncated: bool
    collected_at: datetime


def latest_snapshots(data: Any, now: datetime) -> dict[str, Snapshot]:
    """The newest snapshot of each known query in a batch of result logs
    (a device that was offline sends several of each)."""
    latest: dict[str, Snapshot] = {}
    for entry in data if isinstance(data, list) else []:
        if isinstance(entry, str):  # some loggers send each line as a string
            try:
                entry = json.loads(entry)
            except ValueError:
                continue
        if not isinstance(entry, dict) or entry.get("name") not in QUERY_NAMES:
            continue
        rows = entry.get("snapshot")
        if not isinstance(rows, list):
            continue
        snapshot = Snapshot(entry["name"], *clean_rows(rows, MAX_ROWS), _when(entry.get("unixTime"), now))
        known = latest.get(snapshot.name)
        if known is None or snapshot.collected_at >= known.collected_at:
            latest[snapshot.name] = snapshot
    return latest


def last_error(data: Any) -> str | None:
    """The last error in a batch of status logs (severity 2 or more: a query
    that failed, a table missing on this platform), None if there is none."""
    message = None
    for entry in data if isinstance(data, list) else []:
        if isinstance(entry, str):
            try:
                entry = json.loads(entry)
            except ValueError:
                continue
        if not isinstance(entry, dict):
            continue
        try:
            severity = int(entry.get("severity", 0))
        except (TypeError, ValueError):
            continue
        if severity >= 2 and entry.get("message"):
            message = clean_value(entry["message"])[:500]
    return message


def clean_rows(rows: list, limit: int) -> tuple[list[dict[str, str]], bool]:
    """The first ``limit`` rows, cut to size, and whether some are missing."""
    kept = []
    for row in rows[:limit]:
        if isinstance(row, dict):
            kept.append({str(k)[:64]: clean_value(v) for k, v in list(row.items())[:MAX_COLUMNS]})
    return kept, len(rows) > limit


def clean_value(value: Any) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value) if isinstance(value, (dict, list)) else str(value)
    return "".join(ch for ch in text[:MAX_VALUE] if ch.isprintable())


def _when(unix_time: Any, now: datetime) -> datetime:
    try:
        moment = datetime.fromtimestamp(int(unix_time), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return now
    return moment if now - _PLAUSIBLE_AGE <= moment <= now + timedelta(minutes=5) else now


# ── What the snapshots say about a device ───────────────────────────────────

ENCRYPTED, NOT_ENCRYPTED, UNKNOWN = "encrypted", "not_encrypted", "unknown"


@dataclass(frozen=True)
class DeviceSummary:
    """Columns of the device kept up to date from its system snapshots;
    None leaves the column as it is."""

    hostname: str | None = None
    hardware_serial: str | None = None
    hardware_model: str | None = None
    platform: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_build: str | None = None
    os_release: str | None = None
    kernel_version: str | None = None
    arch: str | None = None
    osquery_version: str | None = None
    disk_encryption: str | None = None

    def columns(self) -> dict[str, str]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


def summarize(snapshots: dict[str, list[dict[str, str]]]) -> DeviceSummary:
    """What the device's system and encryption snapshots tell, all read
    together (they arrive in any order)."""
    first = lambda name: (snapshots.get(name) or [{}])[0]  # noqa: E731
    os_row, system, windows = first("v0_os_version"), first("v0_system_info"), _registry(snapshots.get("v0_windows_build"))
    build = os_row.get("build") or None
    if windows.get("CurrentBuild"):
        build = windows["CurrentBuild"] + (f".{windows['UBR']}" if windows.get("UBR") else "")
    model = " ".join(p for p in (system.get("hardware_vendor"), system.get("hardware_model")) if p) or None
    return DeviceSummary(
        hostname=_cut(system.get("hostname") or system.get("computer_name"), 255),
        hardware_serial=_cut(system.get("hardware_serial"), 255),
        hardware_model=_cut(model, 255),
        platform=_cut(os_row.get("platform"), 32),
        os_name=_cut(os_row.get("name"), 128),
        os_version=_cut(os_row.get("version"), 128),
        os_build=_cut(build, 64),
        os_release=_cut(windows.get("DisplayVersion") or os_row.get("codename"), 64),
        kernel_version=_cut(first("v0_kernel").get("version"), 128),
        arch=_cut(os_row.get("arch"), 32),
        osquery_version=_cut(first("v0_osquery").get("version"), 32),
        disk_encryption=_encryption(snapshots),
    )


def _registry(rows: list[dict[str, str]] | None) -> dict[str, str]:
    return {r.get("name", ""): r.get("data", "") for r in rows or []}


def _encryption(snapshots: dict[str, list[dict[str, str]]]) -> str | None:
    if "v0_disk_windows" in snapshots:
        rows = snapshots["v0_disk_windows"]
        system = [r for r in rows if r.get("drive_letter", "").upper().startswith("C")] or rows
        if not system:
            return UNKNOWN
        return ENCRYPTED if all(r.get("protection_status") == "1" for r in system) else NOT_ENCRYPTED
    if "v0_disk_macos" in snapshots:
        # One row per volume; FileVault encrypts the Data volume. Without root
        # osquery cannot tell and says "unknown" everywhere.
        status = {r.get("filevault_status") for r in snapshots["v0_disk_macos"]}
        if "on" in status:
            return ENCRYPTED
        return NOT_ENCRYPTED if "off" in status else UNKNOWN
    if "v0_disk_linux" in snapshots:
        rows = [r for r in snapshots["v0_disk_linux"] if r.get("name")]
        if not rows:  # root on overlay, NFS, …: nothing to tell
            return UNKNOWN
        return ENCRYPTED if any(r.get("encrypted") == "1" for r in rows) else NOT_ENCRYPTED
    return None


def _cut(value: str | None, limit: int) -> str | None:
    return value[:limit] if value else None


# ── Software and extensions, as a list a person reads ───────────────────────

def software(snapshots: dict[str, list[dict[str, str]]]) -> list[dict[str, str]]:
    items = []
    for row in snapshots.get("v0_programs") or []:
        items.append(_item("Windows program", row.get("name"), row.get("version"), row.get("publisher")))
    for row in snapshots.get("v0_apps") or []:
        items.append(_item("macOS app", row.get("name"), row.get("bundle_short_version") or row.get("bundle_version"),
                           row.get("bundle_identifier")))
    for row in snapshots.get("v0_deb_packages") or []:
        status = row.get("status", "")
        if status and not status.endswith(" installed"):  # removed, configuration files left
            continue
        items.append(_item("deb package", row.get("name"), row.get("version"), row.get("maintainer"), row.get("arch"),
                           row.get("source")))
    for row in snapshots.get("v0_rpm_packages") or []:
        if row.get("name") == "gpg-pubkey":  # a repository's signing key, not software
            continue
        version = "-".join(p for p in (row.get("version"), row.get("release")) if p)
        if row.get("epoch") not in (None, "", "0"):
            version = f"{row['epoch']}:{version}"
        items.append(_item("rpm package", row.get("name"), version, row.get("vendor"), row.get("arch"),
                           _rpm_source(row.get("source"))))
    return sorted((i for i in items if i["name"]), key=lambda i: (i["name"].lower(), i["version"]))


def extensions(snapshots: dict[str, list[dict[str, str]]]) -> list[dict[str, str]]:
    items = []
    for row in snapshots.get("v0_chrome_extensions") or []:
        items.append({**_extension(row, row.get("browser_type") or "chrome"), "profile": row.get("profile", "")})
    for row in snapshots.get("v0_firefox_addons") or []:
        if row.get("type") in (None, "", "extension"):
            items.append(_extension(row, "firefox"))
    for row in snapshots.get("v0_safari_extensions") or []:
        items.append(_extension(row, "safari"))
    return sorted((i for i in items if i["name"]), key=lambda i: (i["name"].lower(), i["browser"], i["user"]))


def _item(kind: str, name: str | None, version: str | None, vendor: str | None, arch: str | None = None,
          source: str | None = None) -> dict[str, str]:
    return {"kind": kind, "name": name or "", "version": version or "", "vendor": vendor or "", "arch": arch or "",
            "source": source or ""}


def _rpm_source(file_name: str | None) -> str:
    """"openssl-3.0.7-27.el9.src.rpm", written as dpkg names a source
    package: "openssl (3.0.7-27.el9)"."""
    parts = (file_name or "").removesuffix(".src.rpm").rsplit("-", 2)
    return f"{parts[0]} ({parts[1]}-{parts[2]})" if len(parts) == 3 else ""


def _extension(row: dict[str, str], browser: str) -> dict[str, str]:
    return {"browser": browser, "name": row.get("name", ""), "identifier": row.get("identifier", ""),
            "version": row.get("version", ""), "user": row.get("username", "")}


def connectivity(last_seen_at: datetime | None, now: datetime) -> str:
    """online, silent (not heard from in ONLINE_WINDOW) or never."""
    if last_seen_at is None:
        return "never"
    if last_seen_at.tzinfo is None:
        last_seen_at = last_seen_at.replace(tzinfo=timezone.utc)
    return "online" if now - last_seen_at < ONLINE_WINDOW else "silent"


def query_kind(name: str) -> str | None:
    query = _BY_NAME.get(name)
    return query.kind if query else None
