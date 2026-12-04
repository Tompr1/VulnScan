"""
SQLAlchemy persistence of the directory accounts.

Write side (SqlDirectoryRepository) for the sync, read side
(SqlDirectoryReadModel) for the account pages: the API never builds domain
objects just to serialise them.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.db import models
from app.identity.changes import AccountChange
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole, DirectorySnapshot

SessionFactory = Callable[[], Session]

# Columns copied as they are between the domain object and the row.
_PLAIN_FIELDS = (
    "user_principal_name", "display_name", "mail", "enabled", "department", "job_title",
    "last_sign_in_at", "last_non_interactive_sign_in_at", "last_successful_sign_in_at",
    "password_changed_at", "password_never_expires", "synced_from_on_premises", "mfa_registered",
)
_MAX_CHANGES_ON_DETAIL = 200


class SqlDirectoryRepository:
    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def active_accounts(self, connection_id: int) -> dict[str, DirectoryAccount]:
        with self._session_factory() as db:
            rows = db.query(models.DirectoryAccount).filter(
                models.DirectoryAccount.connection_id == connection_id, models.DirectoryAccount.removed_at.is_(None)
            )
            return {row.external_id: _account_of(row) for row in rows}

    def save_snapshot(
        self, connection_id: int, workspace_id: int, snapshot: DirectorySnapshot, changes: Sequence[AccountChange]
    ) -> None:
        at = snapshot.collected_at
        with self._session_factory() as db:
            rows = {
                row.external_id: row
                for row in db.query(models.DirectoryAccount).filter(models.DirectoryAccount.connection_id == connection_id)
            }
            current_ids = set()
            for account in snapshot.accounts:
                row = rows.get(account.external_id)
                if row is None:
                    row = models.DirectoryAccount(
                        workspace_id=workspace_id, connection_id=connection_id,
                        external_id=account.external_id, first_seen_at=at,
                    )
                    db.add(row)
                    rows[account.external_id] = row
                _copy_account(account, row, at)
                current_ids.add(account.external_id)
            for external_id, row in rows.items():
                if external_id not in current_ids and row.removed_at is None:
                    row.removed_at = at
            db.flush()  # assigns ids to the new accounts
            db.add_all(
                models.DirectoryAccountChange(
                    account_id=rows[c.account_external_id].id, kind=c.kind.value, subject=c.subject[:512],
                    before=_short(c.before), after=_short(c.after), detected_at=at,
                )
                for c in changes
            )
            db.commit()


class SqlDirectoryReadModel:
    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def list_accounts(
        self,
        workspace_id: int,
        search: str | None = None,
        account_type: str | None = None,
        enabled: bool | None = None,
    ) -> list[dict[str, Any]]:
        with self._session_factory() as db:
            query = db.query(models.DirectoryAccount).filter(
                models.DirectoryAccount.workspace_id == workspace_id, models.DirectoryAccount.removed_at.is_(None)
            )
            if account_type:
                query = query.filter(models.DirectoryAccount.account_type == account_type)
            if enabled is not None:
                query = query.filter(models.DirectoryAccount.enabled.is_(enabled))
            if search:
                pattern = f"%{search.lower()}%"
                query = query.filter(or_(
                    func.lower(models.DirectoryAccount.user_principal_name).like(pattern),
                    func.lower(models.DirectoryAccount.display_name).like(pattern),
                    func.lower(models.DirectoryAccount.mail).like(pattern),
                    func.lower(models.DirectoryAccount.aliases_json).like(pattern),
                ))
            rows = query.order_by(func.lower(models.DirectoryAccount.user_principal_name)).all()
            return [_account_summary(row) for row in rows]

    def account_detail(self, workspace_id: int, account_id: int) -> dict[str, Any] | None:
        with self._session_factory() as db:
            row = (
                db.query(models.DirectoryAccount)
                .filter(models.DirectoryAccount.workspace_id == workspace_id, models.DirectoryAccount.id == account_id)
                .first()
            )
            if row is None:
                return None
            changes = (
                db.query(models.DirectoryAccountChange)
                .filter(models.DirectoryAccountChange.account_id == row.id)
                .order_by(models.DirectoryAccountChange.detected_at.desc(), models.DirectoryAccountChange.id.desc())
                .limit(_MAX_CHANGES_ON_DETAIL)
            )
            # The account's devices, as the fleet manager names their user.
            devices = (
                db.query(models.InventoryDevice)
                .filter(
                    models.InventoryDevice.workspace_id == workspace_id,
                    models.InventoryDevice.removed_at.is_(None),
                    func.lower(models.InventoryDevice.user_principal_name) == row.user_principal_name.lower(),
                )
                .order_by(models.InventoryDevice.name)
            )
            return {
                **_account_summary(row),
                "first_seen_at": _iso(row.first_seen_at),
                "removed_at": _iso(row.removed_at),
                "changes": [
                    {"kind": c.kind, "subject": c.subject, "before": c.before, "after": c.after, "detected_at": _iso(c.detected_at)}
                    for c in changes
                ],
                "devices": [{"id": d.id, "name": d.name, "platform": d.platform} for d in devices],
            }


def _copy_account(account: DirectoryAccount, row: models.DirectoryAccount, at: datetime) -> None:
    for field_name in _PLAIN_FIELDS:
        setattr(row, field_name, getattr(account, field_name))
    row.aliases_json = json.dumps(list(account.aliases))
    row.account_type = account.account_type.value
    row.created_in_directory_at = account.created_at
    row.auth_methods_json = None if account.auth_methods is None else json.dumps([m.value for m in account.auth_methods])
    row.roles_json = None if account.roles is None else json.dumps(
        [{"name": r.name, "template_id": r.template_id} for r in account.roles]
    )
    row.last_seen_at = at
    row.removed_at = None


def _account_of(row: models.DirectoryAccount) -> DirectoryAccount:
    plain = {name: getattr(row, name) for name in _PLAIN_FIELDS}
    for name, value in plain.items():
        if isinstance(value, datetime):
            plain[name] = _utc(value)
    return DirectoryAccount(
        external_id=row.external_id,
        aliases=tuple(_json_list(row.aliases_json) or ()),
        account_type=AccountType(row.account_type),
        created_at=_utc(row.created_in_directory_at),
        auth_methods=_methods(row.auth_methods_json),
        roles=_roles(row.roles_json),
        **plain,
    )


def _account_summary(row: models.DirectoryAccount) -> dict[str, Any]:
    roles = _roles(row.roles_json)
    methods = _methods(row.auth_methods_json)
    return {
        "id": row.id,
        "connection_id": row.connection_id,
        "external_id": row.external_id,
        "user_principal_name": row.user_principal_name,
        "display_name": row.display_name,
        "mail": row.mail,
        "aliases": _json_list(row.aliases_json) or [],
        "enabled": row.enabled,
        "account_type": row.account_type,
        "department": row.department,
        "job_title": row.job_title,
        "created_at": _iso(row.created_in_directory_at),
        "last_sign_in_at": _iso(row.last_sign_in_at),
        "last_non_interactive_sign_in_at": _iso(row.last_non_interactive_sign_in_at),
        "last_successful_sign_in_at": _iso(row.last_successful_sign_in_at),
        "password_changed_at": _iso(row.password_changed_at),
        "password_never_expires": row.password_never_expires,
        "synced_from_on_premises": row.synced_from_on_premises,
        "mfa_registered": row.mfa_registered,
        "auth_methods": None if methods is None else [m.value for m in methods],
        "roles": None if roles is None else [{"name": r.name, "template_id": r.template_id} for r in roles],
        "is_admin": None if roles is None else bool(roles),
        "last_seen_at": _iso(row.last_seen_at),
    }


def _json_list(value: str | None) -> list | None:
    if value is None:
        return None
    parsed = json.loads(value or "[]")
    return parsed if isinstance(parsed, list) else []


def _methods(value: str | None) -> tuple[AuthMethod, ...] | None:
    items = _json_list(value)
    if items is None:
        return None
    return tuple(AuthMethod(m) if m in AuthMethod._value2member_map_ else AuthMethod.OTHER for m in items)


def _roles(value: str | None) -> tuple[DirectoryRole, ...] | None:
    items = _json_list(value)
    if items is None:
        return None
    return tuple(DirectoryRole(r["name"], r["template_id"]) for r in items)


def _short(value: str | None) -> str | None:
    return value[:255] if value else value


def _utc(moment: datetime | None) -> datetime | None:
    """Columns are UTC; SQLite returns them without timezone, Postgres with."""
    if moment is None:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _iso(moment: datetime | None) -> str | None:
    return _utc(moment).isoformat() if moment else None
