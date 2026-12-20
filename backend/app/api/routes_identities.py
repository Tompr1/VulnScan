"""
/inventory/identities — the directory accounts of the client's Entra tenants.

Collected and audited by the inventory jobs of the connections that opted
in (collect_identities). Read-only: the directory stays the source of truth.
The audit thresholds and emergency accounts are a setting of the client.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from sqlalchemy.orm import Session

from app.activity.record import changed, describe
from app.api.deps import get_db, require_role
from app.api.schemas.inventory import IdentityAuditPolicyRequest
from app.core.workspace_settings import IDENTITY_AUDIT_KEY, get_workspace_setting, set_workspace_setting
from app.db.session import SessionLocal
from app.identity.audit.base import IdentityAuditPolicy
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


# Before "/{account_id}": these paths would otherwise be read as an account id.
@router.get("/summary")
def directory_summary(
    user=Depends(require_role("admin", "analyst", "viewer")),
    read_model: SqlDirectoryReadModel = Depends(get_directory_read_model),
):
    """The client's directory dashboard: MFA coverage, exposed accounts,
    administrators, and the state of each tenant's checks."""
    return read_model.summary(user["ws"])


@router.get("/audit-policy")
def get_audit_policy(user=Depends(require_role("admin", "analyst", "viewer")), db: Session = Depends(get_db)):
    """Thresholds of the account audit, applied at the next inventory sync."""
    return IdentityAuditPolicy.from_stored(get_workspace_setting(db, user["ws"], IDENTITY_AUDIT_KEY, {})).to_stored()


@router.put("/audit-policy")
def put_audit_policy(request: Request, body: IdentityAuditPolicyRequest, user=Depends(require_role("admin")), db: Session = Depends(get_db)):
    policy = IdentityAuditPolicy(**{**body.model_dump(), "emergency_accounts": tuple(body.emergency_accounts)})
    before = IdentityAuditPolicy.from_stored(get_workspace_setting(db, user["ws"], IDENTITY_AUDIT_KEY, {}))
    describe(request, changes=changed(before.to_stored(), policy.to_stored()))
    set_workspace_setting(db, user["ws"], IDENTITY_AUDIT_KEY, policy.to_stored())
    return policy.to_stored()


@router.get("/{account_id}")
def account_detail(
    request: Request,
    account_id: int,
    user=Depends(require_role("admin", "analyst", "viewer")),
    read_model: SqlDirectoryReadModel = Depends(get_directory_read_model),
):
    """Everything known about one account: its issues (latest audit),
    change journal and devices. The target of alert deep links."""
    account = read_model.account_detail(user["ws"], account_id)
    if account is None:
        raise HTTPException(404, "account not found")
    describe(request, resource=account["user_principal_name"], name=account["display_name"])
    return account
