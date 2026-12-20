"""
One row of the activity log: who (from the session token, when it is valid),
on which client, what, on which object, and with what outcome — so an MSP can
tell, per client, who changed what, and spot refused attempts.

The middleware fills the row from the request alone. A route adds what only
it knows (the target of a scan, the name of a deleted client) with
``describe``, and the routes that open a session say whose with ``signed_in``.
What the platform does on its own is recorded with ``record_background``.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Iterable, Mapping

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from app.activity.catalog import Action
from app.api.validation import redact
from app.core.auth import verify_jwt
from app.db import models

logger = logging.getLogger("v0cday.activity")

SYSTEM = "system"  # the actor when no one asked
SUCCESS, DENIED, FAILED = "success", "denied", "failed"
_DENIED_STATUSES = frozenset({401, 403, 429})
_MAX_TEXT = 255
_MAX_USER_AGENT = 512


def outcome_of(status_code: int) -> str:
    if status_code < 400:
        return SUCCESS
    return DENIED if status_code in _DENIED_STATUSES else FAILED


def describe(
    request: Request, *, resource: str | None = None, resource_id: Any = None, outcome: str | None = None, **details: Any
) -> None:
    """Add to the row of this request: the name of the object, its id when
    the path does not hold it, the outcome when the status code does not tell
    it, and details (secrets are redacted). Several calls add up."""
    notes = _notes(request)
    if resource is not None:
        notes["resource"] = resource
    if resource_id is not None:
        notes["resource_id"] = resource_id
    if outcome is not None:
        notes["outcome"] = outcome
    notes.setdefault("details", {}).update(details)


def changed(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """What differs, as {field: {"from": …, "to": …}}. Never give it a secret:
    name the secrets replaced in ``replaced=[…]`` instead."""
    return {
        name: {"from": before.get(name), "to": after.get(name)}
        for name in {**before, **after} if before.get(name) != after.get(name)
    }


def some(names: Iterable[Any], limit: int = 50) -> list[str]:
    """The names, the first ones only when there are too many for a row."""
    names = [public_url(str(name)) for name in names]
    return names if len(names) <= limit else [*names[:limit], f"… and {len(names) - limit} more"]


def signed_in(request: Request, claims: Mapping[str, Any]) -> None:
    """The session this request opened, or moved to another client: the row
    is recorded under it, and not under the token received (if any)."""
    _notes(request)["claims"] = dict(claims)


def acting_probe(request: Request, name: str, workspace_id: int) -> None:
    """The scan probe behind this request: it has no session."""
    _notes(request)["claims"] = {"sub": f"probe {name}", "ws": workspace_id}


def acting_link(request: Request, label: str, workspace_id: int) -> None:
    """A download link behind this request: whoever holds it has no session."""
    _notes(request)["claims"] = {"sub": f"download link {label}".strip()[:120], "ws": workspace_id}


def record_background(
    db: Session, action: Action, workspace_id: int | None = None, *, resource: str = "", resource_id: Any = "",
    outcome: str = SUCCESS, origin: Mapping[str, Any] | None = None, **details: Any
) -> None:
    """Record something the platform did on its own, in its own commit. Never
    raises: what was done stands, logged or not. ``origin``: the session it
    is about (its columns ip, location, user_agent, session_id)."""
    try:
        client = db.get(models.Workspace, workspace_id) if workspace_id is not None else None
        db.add(models.AuditLog(
            workspace_id=workspace_id, workspace_name=client.name if client else "", actor_email=SYSTEM,
            event=action.code, action=SYSTEM, outcome=outcome, resource_type=action.subject,
            resource_id=_text(resource_id), resource=_text(public_url(resource)), details_json=_details(details),
            **(origin or {}),
        ))
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.warning("Activity not recorded for %s: %s", action.code, exc)


def _notes(request: Request) -> dict[str, Any]:
    if not hasattr(request.state, "activity"):
        request.state.activity = {}
    return request.state.activity


def activity_entry(action: Action, request: Request, status_code: int, ip: str) -> dict[str, Any]:
    """The row of a request. An invalid or missing token records no actor
    and no client: only a verified token is trusted."""
    notes = _notes(request)
    claims = notes.get("claims") or _claims(request.headers.get("Authorization", ""))
    return {
        "workspace_id": _int_or_none(claims.get("ws")),
        "user_id": _int_or_none(claims.get("uid")),
        "actor_email": _text(claims.get("sub") or ""),
        "session_id": str(claims["sid"])[:32] if claims.get("sid") else None,
        "event": action.code,
        "action": _text(f"{request.method} {request.url.path}"),
        "outcome": notes.get("outcome") or outcome_of(status_code),
        "status_code": status_code,
        "resource_type": action.subject,
        "resource_id": _text(notes.get("resource_id", _subject_id(action, request.path_params))),
        "resource": _text(public_url(notes.get("resource", ""))),
        "details_json": _details(notes.get("details", {})),
        "ip": ip[:64],
        "user_agent": request.headers.get("User-Agent", "")[:_MAX_USER_AGENT],
    }


def _subject_id(action: Action, path_params: Mapping[str, Any]) -> str:
    return "/".join(str(path_params[name]) for name in action.subject_params if name in path_params)


def _claims(authorization: str) -> dict[str, Any]:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return {}
    try:
        return verify_jwt(token.strip())
    except HTTPException:
        return {}


def _int_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _details(details: Mapping[str, Any]) -> str:
    return json.dumps(redact(dict(details)), ensure_ascii=False, default=str)


def public_url(resource: str) -> str:
    """A URL may carry a login ("https://user:pass@…") or a key in its query:
    neither belongs in the log."""
    if "://" not in resource:
        return resource
    resource = re.sub(r"://[^/?#]*@", "://", resource, count=1)
    return re.sub(r"[?#].*", "?…", resource, count=1, flags=re.DOTALL)


def _text(value: Any) -> str:
    # PostgreSQL refuses NUL characters in text, and a path may hold one (%00).
    return str(value).replace("\x00", "")[:_MAX_TEXT]
