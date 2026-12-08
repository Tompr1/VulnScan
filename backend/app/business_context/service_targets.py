"""
The servers and URLs of a critical service: typed one per line when the
service is created or changed, they become scan targets of its folder and
inherit its context. Only single hosts: a range belongs to a network zone.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.business_context.cmdb import target_host
from app.business_context.index import normalize_target, target_network
from app.db import models

MAX_TARGETS = 200
MAX_TARGET_LENGTH = 255
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_NAME = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*\.?$")


@dataclass(frozen=True)
class ParsedTargets:
    targets: tuple[str, ...]   # cleaned, without duplicates, in the order typed
    invalid: tuple[str, ...]   # neither an address, a host name nor a web URL
    ranges: tuple[str, ...]    # several addresses: a network zone, not a server

    @property
    def problem(self) -> str | None:
        """What to tell the person, or None when every line is a server."""
        parts = []
        if self.invalid:
            parts.append(f"Not a server or a URL: {', '.join(self.invalid[:5])}"
                         + (f" and {len(self.invalid) - 5} more" if len(self.invalid) > 5 else ""))
        if self.ranges:
            parts.append(f"A range is a network zone, not a server: {', '.join(self.ranges[:5])}")
        return ". ".join(parts) + "." if parts else None


def parse_targets(lines: Iterable[str]) -> ParsedTargets:
    targets: list[str] = []
    seen: set[str] = set()
    invalid: list[str] = []
    ranges: list[str] = []
    for line in lines:
        text = (line or "").strip()
        if not text:
            continue
        target, kind = clean_target(text)
        if kind == "range":
            ranges.append(text)
        elif target is None:
            invalid.append(text)
        elif normalize_target(target) not in seen:
            seen.add(normalize_target(target))
            targets.append(target)
    return ParsedTargets(tuple(targets), tuple(invalid), tuple(ranges))


def clean_target(text: str) -> tuple[str | None, str | None]:
    """A typed server as a scan target: ("10.0.0.5", None), (None, "range")
    or (None, "invalid"). Addresses are written canonically, host names in
    lower case, URLs as typed."""
    text = text.strip()
    if not text or len(text) > MAX_TARGET_LENGTH or any(c.isspace() for c in text):
        return None, "invalid"
    if "://" in text:
        try:
            parts = urlsplit(text)
            host = parts.hostname
            parts.port  # noqa: B018 - raises on a port that is not a number
        except ValueError:
            return None, "invalid"
        if parts.scheme.lower() not in ("http", "https") or not host or not _is_host(host):
            return None, "invalid"
        return text, None
    network = target_network(text)
    if network is not None:
        if network.num_addresses > 1:
            return None, "range"
        host = target_host(text)
        if "/" in text or host == text:  # "10.0.0.5", "10.0.0.5/32": the bare address
            return str(network.network_address), None
        return text, None  # with a port
    host = target_host(text)
    if not _is_host(host):
        return None, "invalid"
    port = text[len(host):] if text.lower().startswith(host.lower()) else ""
    if port and not re.fullmatch(r":\d{1,5}", port):
        return None, "invalid"
    return text.lower(), None


def _is_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    host = host.lower()
    if not _HOST_NAME.match(host):
        return False
    return not all(label.isdigit() for label in host.rstrip(".").split("."))  # "300.1.1.1" is no name


def add_to_folder(db: Session, workspace_id: int, asset_id: int, targets: Iterable[str]) -> dict:
    """Register the targets on the folder. One already in the folder is kept
    (registered if it was only scanned there); one in another folder stays
    there: a target has one folder. ``ids`` gives the registered target of
    each one now in the folder."""
    folders = dict(db.execute(select(models.Asset.id, models.Asset.name)
                              .where(models.Asset.workspace_id == workspace_id)).all())
    registered: dict[str, models.AssetTarget] = {}
    placed: dict[str, int] = {}
    for row in db.scalars(select(models.AssetTarget).where(models.AssetTarget.workspace_id == workspace_id)
                          .order_by(models.AssetTarget.id)):
        placed.setdefault(normalize_target(row.target), row.asset_id)
        if row.asset_id == asset_id:
            registered.setdefault(normalize_target(row.target), row)
    for target, folder in db.execute(
        select(models.ScanJob.target, models.ScanJob.asset_id)
        .where(models.ScanJob.workspace_id == workspace_id, models.ScanJob.asset_id.is_not(None))
        .order_by(models.ScanJob.id)
    ):
        placed.setdefault(normalize_target(target), folder)
    added, already_here, elsewhere, ids = [], [], [], {}
    for target in targets:
        key = normalize_target(target)
        folder = placed.get(key)
        if folder is not None and folder != asset_id:
            elsewhere.append({"target": target, "folder_id": folder, "folder": folders.get(folder, f"#{folder}")})
            continue
        row = registered.get(key)
        if row is None:
            row = models.AssetTarget(workspace_id=workspace_id, asset_id=asset_id, target=target)
            db.add(row)
            db.flush()
            registered[key] = row
            placed[key] = asset_id
        (already_here if folder == asset_id else added).append(target)
        ids[target] = row.id
    return {"added": added, "already_here": already_here, "elsewhere": elsewhere, "ids": ids}


def target_counts(db: Session, workspace_id: int) -> dict[int, int]:
    """Folder → how many targets it holds, its subfolders' included
    (registered ones and those scanned in it)."""
    parents = dict(db.execute(select(models.Asset.id, models.Asset.parent_id)
                              .where(models.Asset.workspace_id == workspace_id)).all())
    own: dict[int, set[str]] = defaultdict(set)
    for target, folder in [
        *db.execute(select(models.AssetTarget.target, models.AssetTarget.asset_id)
                    .where(models.AssetTarget.workspace_id == workspace_id)),
        *db.execute(select(models.ScanJob.target, models.ScanJob.asset_id)
                    .where(models.ScanJob.workspace_id == workspace_id, models.ScanJob.asset_id.is_not(None))),
    ]:
        own[folder].add(normalize_target(target))
    held: dict[int, set[str]] = defaultdict(set)
    for folder, found in own.items():
        seen: set[int] = set()
        while folder is not None and folder not in seen:  # up the folders, a loop stops it
            seen.add(folder)
            held[folder] |= found
            folder = parents.get(folder)
    return {folder: len(held.get(folder, ())) for folder in parents}
