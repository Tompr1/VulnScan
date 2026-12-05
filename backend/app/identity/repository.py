"""
SQLAlchemy persistence of the directory accounts.

Write side (SqlDirectoryRepository) for the sync, audit side
(SqlIdentityAuditStore), read side (SqlDirectoryReadModel) for the account
pages: the API never builds domain objects just to serialise them. An
account's issues are the findings of the latest completed audit of its
connection.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.workspace_settings import IDENTITY_AUDIT_KEY, get_workspace_setting
from app.db import models
from app.identity.audit.base import IdentityAuditPolicy, UserDevice
from app.identity.audit.service import AuditedAccount, DirectoryState, LeakState, ProtectionState
from app.identity.changes import AccountChange
from app.identity.dashboard import summarize_directory
from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole, DirectorySnapshot
from app.identity.leaks.domain import ExposureKind
from app.identity.leaks.repository import SqlLeakRepository, exposure_of
from app.identity.protection.domain import OPEN_STATES
from app.identity.protection.repository import SqlCredentialRiskRepository, detection_of
from app.inventory.repository import issue_summaries, issues_of, latest_audit, latest_audit_jobs

SessionFactory = Callable[[], Session]

# Columns copied as they are between the domain object and the row.
_PLAIN_FIELDS = (
    "user_principal_name", "display_name", "mail", "enabled", "department", "job_title",
    "last_sign_in_at", "last_non_interactive_sign_in_at", "last_successful_sign_in_at", "sign_ins_known",
    "password_changed_at", "password_never_expires", "synced_from_on_premises", "mfa_registered",
)
_MAX_CHANGES_ON_DETAIL = 200
_NO_ISSUES = {"issue_count": 0, "highest_severity": None}
_ACCOUNT_LINK = models.Finding.directory_account_id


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


class SqlIdentityAuditStore:
    """What the account audit reads (IdentityAuditStore)."""

    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    def accounts_to_audit(self, connection_id: int) -> list[AuditedAccount]:
        with self._session_factory() as db:
            rows = db.query(models.DirectoryAccount).filter(
                models.DirectoryAccount.connection_id == connection_id, models.DirectoryAccount.removed_at.is_(None)
            ).order_by(models.DirectoryAccount.id)
            return [AuditedAccount(row.id, _account_of(row)) for row in rows]

    def directory_state(self, connection_id: int) -> DirectoryState:
        with self._session_factory() as db:
            row = db.get(models.InventoryConnection, connection_id)
            if row is None:
                return DirectoryState()
            return DirectoryState(_utc(row.identity_sync_at), row.identity_sync_status, row.identity_sync_message)

    def audit_policy(self, workspace_id: int) -> IdentityAuditPolicy:
        with self._session_factory() as db:
            return IdentityAuditPolicy.from_stored(get_workspace_setting(db, workspace_id, IDENTITY_AUDIT_KEY, {}))

    def leak_state(self, connection_id: int) -> LeakState | None:
        with self._session_factory() as db:
            row = db.get(models.InventoryConnection, connection_id)
            if row is None or not row.check_leaks:
                return None
            state = (_utc(row.leak_check_at), row.leak_check_status, row.leak_check_message)
        return LeakState(*state, tuple(SqlLeakRepository(self._session_factory).exposures(connection_id)))

    def protection_state(self, connection_id: int) -> ProtectionState:
        with self._session_factory() as db:
            row = db.get(models.InventoryConnection, connection_id)
            if row is None:
                return ProtectionState()
            state = (_utc(row.protection_check_at), row.protection_check_status, row.protection_check_message)
        return ProtectionState(*state, tuple(SqlCredentialRiskRepository(self._session_factory).detections(connection_id)))

    def user_devices(self, workspace_id: int) -> dict[str, tuple[UserDevice, ...]]:
        with self._session_factory() as db:
            rows = db.query(
                models.InventoryDevice.id, models.InventoryDevice.name, models.InventoryDevice.user_principal_name
            ).filter(
                models.InventoryDevice.workspace_id == workspace_id,
                models.InventoryDevice.removed_at.is_(None),
                models.InventoryDevice.user_principal_name.isnot(None),
            ).order_by(models.InventoryDevice.name)
            devices: dict[str, list[UserDevice]] = {}
            for device_id, name, upn in rows:
                devices.setdefault(upn.lower(), []).append(UserDevice(device_id, name))
            return {upn: tuple(found) for upn, found in devices.items()}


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
            jobs = latest_audit_jobs(db, {row.connection_id for row in rows})
            issues = issue_summaries(db, jobs.values(), _ACCOUNT_LINK)
            exposures = _ExposureIndex.load(db, workspace_id)
            return [{**_account_summary(row), **issues.get(row.id, _NO_ISSUES), **exposures.account(row)} for row in rows]

    def summary(self, workspace_id: int) -> dict[str, Any]:
        """The directory dashboard: MFA coverage, exposed accounts, admins,
        and the state of each connection's checks."""
        with self._session_factory() as db:
            rows = db.query(models.DirectoryAccount).filter(
                models.DirectoryAccount.workspace_id == workspace_id, models.DirectoryAccount.removed_at.is_(None)
            ).all()
            connections = db.query(models.InventoryConnection).filter(
                models.InventoryConnection.workspace_id == workspace_id, models.InventoryConnection.collect_identities.is_(True)
            ).order_by(models.InventoryConnection.name).all()
            jobs = latest_audit_jobs(db, {c.id for c in connections})
            issues = issue_summaries(db, jobs.values(), _ACCOUNT_LINK)
            audits = {
                run.connection_id: _iso(run.audited_at)
                for run in db.query(models.InventoryAuditRun).filter(models.InventoryAuditRun.job_id.in_(list(jobs.values())))
            } if jobs else {}
            leak_connections = [c.id for c in connections if c.check_leaks]
            exposures = [exposure_of(row) for row in db.query(models.LeakExposure).filter(
                models.LeakExposure.connection_id.in_(leak_connections))] if leak_connections else []
            detections = [detection_of(row) for row in db.query(models.CredentialRiskDetection).filter(
                models.CredentialRiskDetection.connection_id.in_([c.id for c in connections]))] if connections else []
            worst = {row.external_id: issues[row.id]["highest_severity"] for row in rows if row.id in issues}
            summary = summarize_directory([_account_of(row) for row in rows], exposures, detections, worst)
            return {**summary, "connections": [_connection_state(c, audits.get(c.id)) for c in connections]}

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
            audit = latest_audit(db, row.connection_id)
            issues = issues_of(db, _ACCOUNT_LINK, row.id, audit.job_id) if audit else []
            leaks = (
                db.query(models.LeakExposure)
                .filter(models.LeakExposure.connection_id == row.connection_id,
                        models.LeakExposure.email.in_(_account_of(row).email_addresses))
                .order_by(models.LeakExposure.leaked_on.desc(), models.LeakExposure.id)
            )
            detections = (
                db.query(models.CredentialRiskDetection)
                .filter(models.CredentialRiskDetection.connection_id == row.connection_id,
                        models.CredentialRiskDetection.user_external_id == row.external_id)
                .order_by(models.CredentialRiskDetection.detected_at.desc(), models.CredentialRiskDetection.id)
            )
            return {
                **_account_summary(row),
                "first_seen_at": _iso(row.first_seen_at),
                "removed_at": _iso(row.removed_at),
                "last_audit_at": _iso(audit.audited_at) if audit else None,
                "issues": issues,
                "changes": [
                    {"kind": c.kind, "subject": c.subject, "before": c.before, "after": c.after, "detected_at": _iso(c.detected_at)}
                    for c in changes
                ],
                "devices": [{"id": d.id, "name": d.name, "platform": d.platform} for d in devices],
                "leaks": [_leak_summary(leak) for leak in leaks],
                "credential_detections": [_detection_summary(d) for d in detections],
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
        "sign_ins_known": row.sign_ins_known,
        "password_changed_at": _iso(row.password_changed_at),
        "password_never_expires": row.password_never_expires,
        "synced_from_on_premises": row.synced_from_on_premises,
        "mfa_registered": row.mfa_registered,
        "auth_methods": None if methods is None else [m.value for m in methods],
        "roles": None if roles is None else [{"name": r.name, "template_id": r.template_id} for r in roles],
        "is_admin": None if roles is None else bool(roles),
        "last_seen_at": _iso(row.last_seen_at),
    }


def _leak_summary(row: models.LeakExposure) -> dict[str, Any]:
    """No secret here: the store never had any."""
    return {
        "email": row.email, "source": row.source, "leak": row.leak, "title": row.title, "kind": row.kind,
        "leaked_on": row.leaked_on.isoformat() if row.leaked_on else None, "published_at": _iso(row.published_at),
        "data_classes": _json_list(row.data_classes_json) or [], "password_exposed": row.password_exposed,
        "websites": _json_list(row.websites_json) or [], "first_seen_at": _iso(row.first_seen_at),
    }


class _ExposureIndex:
    """What the leaks say about each account of a client, for the list: the
    connections monitoring leaks only, as the audit does."""

    def __init__(self, by_email: dict[str, list[tuple[str, bool | None]]], detected: set[tuple[int, str]]) -> None:
        self._by_email = by_email
        self._detected = detected

    @classmethod
    def load(cls, db: Session, workspace_id: int) -> _ExposureIndex:
        by_email: dict[str, list[tuple[str, bool | None]]] = {}
        rows = db.query(models.LeakExposure.email, models.LeakExposure.kind, models.LeakExposure.password_exposed).join(
            models.InventoryConnection, models.InventoryConnection.id == models.LeakExposure.connection_id
        ).filter(models.LeakExposure.workspace_id == workspace_id, models.InventoryConnection.check_leaks.is_(True))
        for email, kind, password in rows:
            by_email.setdefault(email, []).append((kind, password))
        detected = set(db.query(models.CredentialRiskDetection.connection_id, models.CredentialRiskDetection.user_external_id)
                       .filter(models.CredentialRiskDetection.workspace_id == workspace_id,
                               models.CredentialRiskDetection.risk_state.in_(list(OPEN_STATES))).all())
        return cls(by_email, detected)

    def account(self, row: models.DirectoryAccount) -> dict[str, Any]:
        found = [e for address in _account_of(row).email_addresses for e in self._by_email.get(address, ())]
        return {
            "leak_count": len(found),
            "password_leaked": any(password for _, password in found),
            "infostealer": any(kind == ExposureKind.STEALER_LOG.value for kind, _ in found),
            "entra_leaked_credentials": (row.connection_id, row.external_id) in self._detected,
        }


def _connection_state(c: models.InventoryConnection, audited_at: str | None) -> dict[str, Any]:
    return {
        "id": c.id, "name": c.name, "last_audit_at": audited_at,
        "identity_sync_at": _iso(c.identity_sync_at), "identity_sync_status": c.identity_sync_status,
        "identity_sync_message": c.identity_sync_message,
        "check_leaks": bool(c.check_leaks), "leak_check_at": _iso(c.leak_check_at),
        "leak_check_status": c.leak_check_status, "leak_check_message": c.leak_check_message,
        "entra_p2": c.entra_p2, "protection_check_at": _iso(c.protection_check_at),
        "protection_check_status": c.protection_check_status, "protection_check_message": c.protection_check_message,
    }


def _detection_summary(row: models.CredentialRiskDetection) -> dict[str, Any]:
    return {
        "id": row.detection_id, "risk_state": row.risk_state, "risk_level": row.risk_level,
        "risk_detail": row.risk_detail, "detected_at": _iso(row.detected_at), "activity_at": _iso(row.activity_at),
        "last_updated_at": _iso(row.last_updated_at), "first_seen_at": _iso(row.first_seen_at),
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
