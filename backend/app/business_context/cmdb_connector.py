"""
The client's CMDB read from its tool (GLPI) instead of an exported file.

A sync reads the chosen columns of every item of the chosen types, turns
them into the same table as a file import, and replaces the client's CMDB
items with it (``cmdb_store``): matches, priorities and reconciliation are
the file import's. Syncs run in a worker, daily, weekly or on demand; the
outcome is kept on the connection.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.business_context import cmdb_store
from app.business_context.cmdb import (
    ASCENDING,
    DESCENDING,
    FIELDS,
    MAX_ROWS,
    CmdbFileError,
    CmdbRecord,
    Table,
    check_mapping,
    guess_mapping,
    guess_scale,
    parse_records,
)
from app.business_context.glpi import GLPI_ITEM_COLUMN, ITEMTYPES, GlpiClient, GlpiError, GlpiSettings
from app.core.crypto import decrypt_str
from app.db import models
from app.inventory.scheduling import is_due

logger = logging.getLogger(__name__)

PREVIEW_ROWS = 5
QUEUED, OK, ERROR = "queued", "ok", "error"
ClientFactory = Callable[[GlpiSettings], GlpiClient]


class ConnectorError(ValueError):
    """The connection cannot be read with these settings; says why."""


@dataclass(frozen=True)
class Reading:
    """What was read from GLPI: the columns offered, the table of items, and
    how many items each type holds."""

    labels: tuple[str, ...]
    table: Table
    totals: dict[str, int]


# ── Reading GLPI ─────────────────────────────────────────────────────────────

def read(client: GlpiClient, itemtypes: Sequence[str], mapping: dict[str, str | None] | None,
         limit: int | None = None) -> tuple[Reading, dict[str, str | None]]:
    """Columns of the types, then their items with the mapped columns (the
    guessed ones when ``mapping`` is None). Returns the mapping used."""
    columns = {itemtype: client.columns(itemtype) for itemtype in itemtypes}
    labels = tuple(dict.fromkeys(c.label for cols in columns.values() for c in cols))
    if mapping is None:
        guessed = guess_mapping(labels)
        mapping = {name: (labels[i] if i is not None else None) for name, i in guessed.items()}
    missing = sorted({label for label in mapping.values() if label and label not in labels})
    if missing:
        raise ConnectorError(f"GLPI has no column {', '.join(missing)} any more: choose the columns again.")
    wanted = list(dict.fromkeys(label for label in mapping.values() if label))
    rows: list[tuple[str, ...]] = []
    totals: dict[str, int] = {}
    for itemtype in itemtypes:
        by_label = {c.label: c.id for c in columns[itemtype]}
        ids = [by_label[label] for label in wanted if label in by_label]
        if not ids:
            totals[itemtype] = 0
            continue
        id_column = next((c.id for c in columns[itemtype] if c.id == 2), None)  # GLPI's "ID" option
        found, totals[itemtype] = client.rows(itemtype, ids + ([id_column] if id_column else []), limit)
        for item in found:
            rows.append((*(item.get(by_label[label], "") if label in by_label else "" for label in wanted),
                         f"{ITEMTYPES.get(itemtype, itemtype)} #{item.get(2, '?')}"))
        if limit is None and len(rows) > MAX_ROWS:
            raise ConnectorError(f"GLPI holds more than {MAX_ROWS} items of these types: narrow it to the "
                                 "client's entity or to fewer types.")
    table = Table((*wanted, GLPI_ITEM_COLUMN), tuple(rows))
    return Reading(labels, table, totals), mapping


def indexed(mapping: dict[str, str | None], table: Table) -> dict[str, int | None]:
    """Mapping by label → by column of the table read."""
    return check_mapping(
        {name: (table.headers.index(label) if label in table.headers else None) for name, label in mapping.items()},
        len(table.headers),
    )


def clean_mapping(raw: Any) -> dict[str, str | None] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConnectorError("mapping must be an object: field → column label")
    mapping = {}
    for name in FIELDS:
        value = raw.get(name)
        if value is not None and not isinstance(value, str):
            raise ConnectorError(f"Column of {name} must be a label.")
        mapping[name] = value.strip()[:255] if value and value.strip() else None
    if all(mapping[f] is None for f in ("name", "address", "serial")):
        raise ConnectorError("Choose the column of the name, the IP address or the serial number.")
    return mapping


def preview(settings: GlpiSettings, mapping: dict[str, str | None] | None, scale: str | None,
            client_factory: ClientFactory) -> dict:
    """Connect, list the columns, read the first items of each type."""
    with client_factory(settings) as client:
        reading, mapping = read(client, settings.itemtypes, mapping, limit=PREVIEW_ROWS)
    if not any(mapping.get(f) for f in ("name", "address", "serial")):
        columns = None
        parsed_records: Sequence[CmdbRecord] = ()
    else:
        columns = indexed(mapping, reading.table)
        if scale is None:
            index = columns.get("criticality")
            scale = guess_scale(row[index] for row in reading.table.rows) if index is not None else ASCENDING
        parsed_records = parse_records(reading.table, columns, scale).records
    return {
        "columns": list(reading.labels),
        "mapping": mapping,
        "scale": scale or ASCENDING,
        "totals": reading.totals,
        "preview": list(parsed_records[: PREVIEW_ROWS * 2]),
        "can_import": columns is not None,
    }


# ── The connection ───────────────────────────────────────────────────────────

def connection_of(db: Session, workspace_id: int) -> models.CmdbConnection | None:
    return db.query(models.CmdbConnection).filter_by(workspace_id=workspace_id).one_or_none()


def settings_of(connection: models.CmdbConnection) -> GlpiSettings:
    return GlpiSettings(
        url=connection.url,
        user_token=decrypt_str(connection.user_token_enc),
        app_token=decrypt_str(connection.app_token_enc) if connection.app_token_enc else None,
        entity_id=connection.entity_id,
        itemtypes=tuple(t for t in connection.itemtypes.split() if t in ITEMTYPES) or ("Computer",),
    )


def mapping_of(connection: models.CmdbConnection) -> dict[str, str | None]:
    try:
        stored = json.loads(connection.mapping_json or "{}")
    except ValueError:
        stored = {}
    return {name: stored.get(name) if isinstance(stored, dict) else None for name in FIELDS}


def describe(connection: models.CmdbConnection | None) -> dict | None:
    """The connection as the API shows it: never its tokens."""
    if connection is None:
        return None
    return {
        "provider": connection.provider,
        "url": connection.url,
        "entity_id": connection.entity_id,
        "itemtypes": connection.itemtypes.split(),
        "mapping": mapping_of(connection),
        "scale": connection.scale,
        "sync_frequency": connection.sync_frequency,
        "enabled": connection.enabled,
        "has_app_token": bool(connection.app_token_enc),
        "last_sync_requested_at": _iso(connection.last_sync_requested_at),
        "last_sync_at": _iso(connection.last_sync_at),
        "last_sync_status": connection.last_sync_status,
        "last_sync_message": connection.last_sync_message,
    }


# ── Syncing ──────────────────────────────────────────────────────────────────

def sync(session_factory: Callable[[], Session], workspace_id: int, client_factory: ClientFactory,
         now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> str:
    """Read the client's GLPI and replace its CMDB items with it. The
    outcome is recorded on the connection; returns its status."""
    with session_factory() as db:
        connection = connection_of(db, workspace_id)
        if connection is None:
            return ERROR
        settings, mapping, scale = settings_of(connection), mapping_of(connection), connection.scale
    try:
        with client_factory(settings) as client:
            reading, _ = read(client, settings.itemtypes, mapping)
        columns = indexed(mapping, reading.table)
        parsed = parse_records(reading.table, columns, scale if scale in (ASCENDING, DESCENDING) else ASCENDING)
        if not parsed.records:
            raise ConnectorError("GLPI gave no item with a name, an IP address or a serial number.")
    except (GlpiError, ConnectorError, CmdbFileError) as exc:
        return _record(session_factory, workspace_id, now(), ERROR, str(exc))
    except Exception as exc:  # recorded for the user; the details go to the log
        logger.exception("GLPI sync of workspace #%d failed", workspace_id)
        return _record(session_factory, workspace_id, now(), ERROR, f"The sync failed: {type(exc).__name__}.")
    with session_factory() as db:
        cmdb_store.save_import(db, workspace_id, f"GLPI ({_host(settings.url)})", reading.table, columns, scale,
                               parsed, None, source="glpi")
        result = cmdb_store.sync_cmdb(db, workspace_id)  # commits the import with the matches
    message = f"{len(parsed.records)} items read, {result.matched_items} recognized."
    if parsed.skipped:
        message += f" {len(parsed.skipped)} without a name, IP address or serial number skipped."
    return _record(session_factory, workspace_id, now(), OK, message)


def queue_due_syncs(session_factory: Callable[[], Session], enqueue: Callable[[int], None], now: datetime) -> int:
    """Queue the sync of every enabled connection that is due."""
    queued = 0
    with session_factory() as db:
        for connection in db.query(models.CmdbConnection).filter(models.CmdbConnection.enabled.is_(True)):
            moments = [m for m in (connection.last_sync_requested_at, connection.last_sync_at) if m is not None]
            last = max((m if m.tzinfo else m.replace(tzinfo=timezone.utc) for m in moments), default=None)
            if not is_due(connection.sync_frequency, last, now):
                continue
            try:
                mark_queued(db, connection, now)
                enqueue(connection.workspace_id)
                queued += 1
            except Exception as exc:  # one failing connection must not block the others
                logger.warning("Could not queue the CMDB sync of workspace #%d: %s", connection.workspace_id, exc)
    return queued


def mark_queued(db: Session, connection: models.CmdbConnection, now: datetime) -> None:
    connection.last_sync_requested_at = now
    connection.last_sync_status = QUEUED
    connection.last_sync_message = None
    db.commit()


def _record(session_factory: Callable[[], Session], workspace_id: int, moment: datetime, status: str,
            message: str) -> str:
    with session_factory() as db:
        connection = connection_of(db, workspace_id)
        if connection is not None:
            connection.last_sync_at = moment
            connection.last_sync_status = status
            connection.last_sync_message = message[:1000]
            db.commit()
    return status


def _host(url: str) -> str:
    from urllib.parse import urlsplit

    text = url if "://" in url else f"https://{url}"
    return urlsplit(text).hostname or url


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).isoformat()

