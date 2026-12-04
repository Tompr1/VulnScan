"""
/inventory/identities — the directory accounts of the client's Entra tenants.

Collected by the inventory jobs of the connections that opted in
(collect_identities). Read-only: the directory stays the source of truth.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import require_role
from app.db.session import SessionLocal
from app.identity.repository import SqlDirectoryReadModel

router = APIRouter(prefix="/inventory/identities", tags=["identities"])


def get_directory_read_model() -> SqlDirectoryReadModel:
    return SqlDirectoryReadModel(SessionLocal)


@router.get("")
def list_accounts(
    q: str | None = Query(default=None, max_length=100),
    account_type: Literal["member", "guest"] | None = Query(default=None),
    enabled: bool | None = Query(default=None),
    user=Depends(require_role("admin", "analyst", "viewer")),
    read_model: SqlDirectoryReadModel = Depends(get_directory_read_model),
):
    return read_model.list_accounts(user["ws"], (q or "").strip() or None, account_type, enabled)


@router.get("/{account_id}")
def account_detail(
    account_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    read_model: SqlDirectoryReadModel = Depends(get_directory_read_model),
):
    """Everything known about one account, its change journal and devices."""
    account = read_model.account_detail(user["ws"], account_id)
    if account is None:
        raise HTTPException(404, "account not found")
    return account
