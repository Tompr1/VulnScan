"""
/settings/leak-sources — the leak providers' keys (Root, global admins).

The MSP's own subscriptions, shared by every client: Have I Been Pwned and
the providers h8mail searches. Keys are write-only: stored encrypted, the
API only says which are set. A client opts in per Intune connection
(check_leaks); its mail domains are then sent to these providers.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.activity.record import describe
from app.api.deps import get_db, require_global_admin
from app.api.schemas.inventory import LeakSourceKeysRequest
from app.core.crypto import decrypt_str, encrypt_str
from app.identity.leaks.check import check_leak_sources, monitoring_connections
from app.identity.leaks.config import LeakSourceKeys, load_keys, save_keys

router = APIRouter(prefix="/settings/leak-sources", tags=["leak sources"])


def get_leak_check() -> Callable[[Session, LeakSourceKeys], dict[str, Any]]:
    return check_leak_sources


@router.get("")
def get_leak_sources(_=Depends(require_global_admin), db: Session = Depends(get_db)):
    return _configured(db)


@router.put("")
def put_leak_sources(request: Request, body: LeakSourceKeysRequest, _=Depends(require_global_admin), db: Session = Depends(get_db)):
    changes = body.changes()
    # Which keys, never their value.
    describe(request, replaced=sorted(k for k, v in changes.items() if v), removed=sorted(k for k, v in changes.items() if not v))
    save_keys(db, changes, encrypt_str)
    return _configured(db)


@router.post("/check")
def check_leak_sources_route(
    _=Depends(require_global_admin),
    db: Session = Depends(get_db),
    check: Callable[[Session, LeakSourceKeys], dict[str, Any]] = Depends(get_leak_check),
):
    """Whether the HIBP key works, its plan, and which client domains are
    verified in its dashboard. Reads the account only: no domain search."""
    return check(db, load_keys(db, decrypt_str))


def _configured(db: Session) -> dict[str, Any]:
    """Which keys are set (never their value) and how many client
    connections monitor leaks with them."""
    return {**load_keys(db, decrypt_str).configured(), "monitored_connections": len(monitoring_connections(db))}
