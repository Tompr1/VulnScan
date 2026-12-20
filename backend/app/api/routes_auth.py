"""
Sessions of the MSP interface.

Login checks the password and opens a session (``sid``, app.core.sessions).
It opens the user's client when there is only one; otherwise the user chooses
with POST /auth/select-client/{id}, so the activity log never shows a client
nobody opened. Every token names the user (``uid``) and the chosen client
(``ws``); the role it carries is informative only, since every request reads
it again from the access grants (app.api.deps.require_role).
"""
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.access.domain import UserAccess
from app.access.overview import SqlClientOverview
from app.access.repository import SqlAccessRepository
from app.activity.record import DENIED, describe, signed_in
from app.api.deps import require_user
from app.core.auth import create_token, require_auth
from app.core.geoip import resolve as geoip_resolve
from app.core.net import client_ip
from app.core.password import verify_password, needs_rehash, hash_password
from app.core.rate_limit import rate_limit
from app.core.sessions import EndReason, UserSessions
from app.db.session import get_db
from app.db import models

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str
    password: str


_EMAIL = re.compile(r"[^@\s]+@[^@\s]+")


def _note_attempt(body: LoginRequest, request: Request) -> None:
    """The activity log names the account tried, also when the rate limit
    refuses. Not an e-mail address: perhaps a password typed in the wrong
    field, left out."""
    email = body.email.strip()
    describe(request, resource=email if _EMAIL.fullmatch(email) else "(not an e-mail address)")


@router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    _noted=Depends(_note_attempt),  # before the rate limit
    _rl=Depends(rate_limit(max_requests=5, window_seconds=60)),
):
    user = (
        db.query(models.User)
        .filter(models.User.email == body.email)
        .first()
    )
    if user:
        describe(request, resource_id=user.id)
    if not user or not verify_password(body.password, user.password_hash):
        describe(request, reason="wrong password" if user else "unknown account")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    access = SqlAccessRepository(db).access_of(user)
    if not access.roles and not user.is_global_admin:
        describe(request, reason="no client accessible")
        raise HTTPException(status_code=403, detail="No client is accessible with this account")
    # Auto-migrate legacy SHA256 hashes to bcrypt on successful login
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.last_login_at = datetime.now(timezone.utc)
    ip = client_ip(request)
    user.last_login_ip = ip
    user.last_login_location = geoip_resolve(ip)
    session = UserSessions(db).open(user, ip, user.last_login_location, request.headers.get("User-Agent", ""))
    db.commit()
    if user.is_global_admin:
        describe(request, opened="Root")  # a session without client is on Root
    return _session(request, db, user, access, access.only_client(), session.id)


@router.post("/logout")
def logout(claims: dict = Depends(require_auth), db: Session = Depends(get_db)):
    """End the session: its tokens are refused from now on."""
    UserSessions(db).end(claims["sid"], EndReason.SIGNED_OUT)
    db.commit()
    return {"ok": True}


@router.get("/clients")
def my_clients(user: models.User = Depends(require_user), db: Session = Depends(get_db)):
    """The clients the user may open, with what the picker shows of each."""
    access = SqlAccessRepository(db).access_of(user)
    return SqlClientOverview(db).clients_of(access)


@router.post("/select-client/{client_id}")
def select_client(
    client_id: int,
    request: Request,
    claims: dict = Depends(require_auth),
    user: models.User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """A new session token opening this client, with the role held there."""
    client = db.get(models.Workspace, client_id)
    if client is not None:
        describe(request, resource=client.name)
    access = SqlAccessRepository(db).access_of(user)
    if access.role_on(client_id) is None:
        if client is not None:
            describe(request, outcome=DENIED)  # the 404 does not say it exists
        raise HTTPException(status_code=404, detail="Client not found")
    return _session(request, db, user, access, client_id, claims.get("sid"))


@router.post("/select-root")
def select_root(
    request: Request,
    claims: dict = Depends(require_auth),
    user: models.User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """A session on Root, the platform itself (no client open): what every
    client shares, the clients and the accounts. Global admins only."""
    if not user.is_global_admin:
        raise HTTPException(status_code=403, detail="Root is for global admins")
    return _session(request, db, user, SqlAccessRepository(db).access_of(user), None, claims.get("sid"))


@router.get("/session")
def current_session(
    request: Request,
    claims: dict = Depends(require_auth),
    user: models.User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """The session as it is now (clients, role), with a new token: after an
    access change, without opening anything."""
    access = SqlAccessRepository(db).access_of(user)
    client_id = claims.get("ws")
    if client_id is not None and access.role_on(client_id) is None:
        raise HTTPException(status_code=403, detail="No access to this client")
    return _session(request, db, user, access, client_id, claims.get("sid"))


@router.get("/me")
def me(claims=Depends(require_auth)):
    return claims


def _session(
    request: Request, db: Session, user: models.User, access: UserAccess, client_id: int | None, session_id: str | None
) -> dict:
    claims = {"sub": user.email, "uid": user.id, "sid": session_id}
    role = None
    if client_id is not None:
        role = access.role_on(client_id).value
        claims.update(ws=client_id, role=role)
    UserSessions(db).extend(session_id)
    db.commit()
    signed_in(request, claims)
    clients = dict(db.query(models.Workspace.id, models.Workspace.name).filter(models.Workspace.id.in_(access.client_ids)))
    return {
        "token": create_token(claims),
        "workspace_id": client_id,
        "role": role,
        "is_global_admin": user.is_global_admin,
        "clients": [
            {"id": cid, "name": clients[cid], "role": access.role_on(cid).value}
            for cid in access.client_ids
            if cid in clients
        ],
    }
