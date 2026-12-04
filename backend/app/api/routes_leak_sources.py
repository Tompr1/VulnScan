"""
/settings/leak-sources — the leak providers' keys (Root, global admins).

The MSP's own subscriptions, shared by every client: Have I Been Pwned and
the providers h8mail searches. Keys are write-only: stored encrypted, the
API only says which are set. A client opts in per Intune connection
(check_leaks); its mail domains are then sent to these providers.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_global_admin
from app.api.schemas.inventory import LeakSourceKeysRequest
from app.core.crypto import decrypt_str, encrypt_str
from app.identity.leaks.config import load_keys, save_keys

router = APIRouter(prefix="/settings/leak-sources", tags=["leak sources"])


@router.get("")
def get_leak_sources(_=Depends(require_global_admin), db: Session = Depends(get_db)):
    return load_keys(db, decrypt_str).configured()


@router.put("")
def put_leak_sources(body: LeakSourceKeysRequest, _=Depends(require_global_admin), db: Session = Depends(get_db)):
    save_keys(db, body.changes(), encrypt_str)
    return load_keys(db, decrypt_str).configured()
