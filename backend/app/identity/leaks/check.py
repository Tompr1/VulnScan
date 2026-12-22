"""
Root's check of the leak providers: does the XposedOrNot key work and which
client domains are verified on its account — nothing is returned for an
unverified domain, so it is the first thing to fix.

The domains are those of the connections monitoring leaks, with the
clients they belong to. None is sent to XposedOrNot: the key alone gives its
verified domains. The check counts in the key's quota (50 requests a day).
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection
from typing import Any

from sqlalchemy.orm import Session

from app.db import models
from app.identity.leaks.config import LeakSourceKeys
from app.identity.leaks.h8mail import PROVIDER_KEYS, h8mail_installed
from app.identity.leaks.repository import monitored_domains_of
from app.identity.leaks.source import LeakSourceError
from app.identity.leaks.xposedornot import XposedOrNotClient


def monitoring_connections(db: Session) -> list[tuple[models.InventoryConnection, str]]:
    """Every client connection monitoring leaks, with its client's name."""
    return (
        db.query(models.InventoryConnection, models.Workspace.name)
        .join(models.Workspace, models.Workspace.id == models.InventoryConnection.workspace_id)
        .filter(models.InventoryConnection.check_leaks.is_(True), models.InventoryConnection.collect_identities.is_(True))
        .order_by(models.Workspace.name, models.InventoryConnection.name)
        .all()
    )


def check_leak_sources(
    db: Session,
    keys: LeakSourceKeys,
    verified_domains_of: Callable[[str], Collection[str]] = lambda key: XposedOrNotClient(key).domain_breaches().verified_domains,
    installed: Callable[[], bool] = h8mail_installed,
) -> dict[str, Any]:
    xposedornot: dict[str, Any] = {"configured": bool(keys.xposedornot_api_key), "ok": None, "message": None, "verified_domains": []}
    verified: set[str] | None = None
    if keys.xposedornot_api_key:
        try:
            verified = set(verified_domains_of(keys.xposedornot_api_key))
        except LeakSourceError as exc:
            xposedornot.update(ok=False, message=str(exc))
        else:
            xposedornot.update(ok=True, verified_domains=sorted(verified))
    clients: dict[str, set[str]] = defaultdict(set)
    for connection, client in monitoring_connections(db):
        for domain in monitored_domains_of(db, connection.id):
            clients[domain].add(client)
    return {
        "xposedornot": xposedornot,
        "h8mail": {"installed": installed(), "providers": [name for name in PROVIDER_KEYS if keys.h8mail.get(name)]},
        "domains": [
            {"domain": domain, "clients": sorted(names), "verified": None if verified is None else domain in verified}
            for domain, names in sorted(clients.items())
        ],
    }
