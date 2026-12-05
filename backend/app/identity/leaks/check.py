"""
Root's check of the leak providers: does the HIBP key work, which plan is
it, and which client domains are verified in its dashboard — an unverified
domain is refused by the domain search, so it is the first thing to fix.

The domains are those of the connections monitoring leaks, with the
clients they belong to. Nothing is searched here: only the account's
details are read (no client domain is sent to HIBP by this check).
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session

from app.db import models
from app.identity.leaks.config import LeakSourceKeys
from app.identity.leaks.h8mail import PROVIDER_KEYS, h8mail_installed
from app.identity.leaks.hibp import HibpAccount, HibpClient, hibp_account
from app.identity.leaks.repository import monitored_domains_of
from app.identity.leaks.source import LeakSourceError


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
    account_of: Callable[[str], HibpAccount] = lambda key: hibp_account(HibpClient(key)),
    installed: Callable[[], bool] = h8mail_installed,
) -> dict[str, Any]:
    hibp: dict[str, Any] = {"configured": bool(keys.hibp_api_key), "ok": None, "message": None, "account": None}
    verified: set[str] | None = None
    if keys.hibp_api_key:
        try:
            account = account_of(keys.hibp_api_key)
        except LeakSourceError as exc:
            hibp.update(ok=False, message=str(exc))
        else:
            verified = set(account.verified_domains)
            hibp.update(ok=True, account={
                "subscription": account.subscription, "subscribed_until": account.subscribed_until,
                "includes_stealer_logs": account.includes_stealer_logs,
                "max_breached_accounts": account.max_breached_accounts, "verified_domains": list(account.verified_domains),
            })
    clients: dict[str, set[str]] = defaultdict(set)
    for connection, client in monitoring_connections(db):
        for domain in monitored_domains_of(db, connection.id):
            clients[domain].add(client)
    return {
        "hibp": hibp,
        "h8mail": {"installed": installed(), "providers": [name for name in PROVIDER_KEYS if keys.h8mail.get(name)]},
        "domains": [
            {"domain": domain, "clients": sorted(names), "verified": None if verified is None else domain in verified}
            for domain, names in sorted(clients.items())
        ],
    }
