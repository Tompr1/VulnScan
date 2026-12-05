"""
Account audit use case: stored directory accounts -> rules -> findings,
each linked to its account (directory-wide ones to none).

Findings then take the usual path (risk score, SLA, suppression, storage)
and the inventory alerts (new detections only). An audit that could not
check everything, or ran on accounts from an older collection because the
last one failed, says so with an informational finding. When the client
monitors leaks, the stored exposures of its domains are audited too, with
each user's Intune devices; so are the leaked credentials Entra ID
Protection detected, when the tenant has Entra ID P2.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from app.identity.audit.auditor import IdentityAuditor
from app.identity.audit.base import AccountIssue, IdentityAuditPolicy, UserDevice
from app.identity.domain import DirectoryAccount
from app.identity.leaks.domain import LeakExposure
from app.identity.protection.domain import LeakedCredentialDetection
from app.scanner.context import stable_fingerprint
from app.scanner.plugins.base import Finding

PLUGIN_PREFIX = "identity."
INCOMPLETE_AUDIT_RULE = "audit_incomplete"
DIRECTORY = "Directory"  # what a directory-wide finding is about


@dataclass(frozen=True)
class AuditedAccount:
    id: int  # stored account id
    account: DirectoryAccount


@dataclass(frozen=True)
class DirectoryState:
    """The last collection of the connection's directory."""

    collected_at: datetime | None = None  # last successful collection
    status: str | None = None  # ok | partial | error
    message: str | None = None


@dataclass(frozen=True)
class LeakState:
    """The leak monitoring of the connection: its last check and every
    exposure found so far."""

    checked_at: datetime | None = None  # last check that ran
    status: str | None = None  # ok | partial | error
    message: str | None = None
    exposures: tuple[LeakExposure, ...] = ()


@dataclass(frozen=True)
class ProtectionState:
    """Entra ID Protection's leaked credentials: the last check and every
    detection stored so far."""

    checked_at: datetime | None = None  # last check that ran
    status: str | None = None  # ok | no_p2 | error
    message: str | None = None
    detections: tuple[LeakedCredentialDetection, ...] = ()


class IdentityAuditStore(Protocol):
    def accounts_to_audit(self, connection_id: int) -> list[AuditedAccount]:
        """Accounts still in the directory."""

    def directory_state(self, connection_id: int) -> DirectoryState: ...

    def audit_policy(self, workspace_id: int) -> IdentityAuditPolicy: ...

    def leak_state(self, connection_id: int) -> LeakState | None:
        """None when the connection does not monitor leaks."""

    def user_devices(self, workspace_id: int) -> dict[str, tuple[UserDevice, ...]]:
        """The client's Intune devices, by lowercased UPN of their user."""

    def protection_state(self, connection_id: int) -> ProtectionState: ...


class IdentityAudit:
    def __init__(self, store: IdentityAuditStore, auditor: IdentityAuditor) -> None:
        self._store = store
        self._auditor = auditor

    def run(self, connection_id: int, workspace_id: int, job_id: int) -> list[Finding]:
        audited = self._store.accounts_to_audit(connection_id)
        state = self._store.directory_state(connection_id)
        notes = list(_collection_notes(state, bool(audited)))
        if not audited:
            return [incomplete_audit_finding(connection_id, notes)] if notes else []
        leaks = self._store.leak_state(connection_id)
        if leaks is not None:
            notes += _leak_notes(leaks)
        protection = self._store.protection_state(connection_id)
        notes += _protection_notes(protection)
        outcome = self._auditor.audit(
            [entry.account for entry in audited],
            self._store.audit_policy(workspace_id),
            leaks.exposures if leaks else (),
            self._store.user_devices(workspace_id) if leaks and leaks.exposures else {},
            protection.detections,
        )
        ids = {entry.account.external_id: entry.id for entry in audited}
        findings = [account_finding(issue, connection_id, ids) for issue in outcome.issues]
        notes += outcome.notes
        if outcome.rule_errors:
            notes.append(f"{outcome.rule_errors} account checks failed on unexpected data (see the worker logs).")
        if notes:
            findings.append(incomplete_audit_finding(connection_id, notes))
        return findings


def account_finding(issue: AccountIssue, connection_id: int, ids: dict[str, int]) -> Finding:
    account = issue.account
    if account is None:
        return Finding(
            plugin_id=PLUGIN_PREFIX + issue.rule,
            title=issue.title,
            severity=issue.severity,
            description=issue.description,
            remediation=issue.remediation,
            evidence=_lines(issue.evidence),
            fingerprint=stable_fingerprint("identity", issue.rule, connection_id, issue.subject),
            references=list(issue.references),
            affected=DIRECTORY,
        )
    return Finding(
        plugin_id=PLUGIN_PREFIX + issue.rule,
        title=f"{issue.title} — {account.user_principal_name}",
        severity=issue.severity,
        description=issue.description,
        remediation=issue.remediation,
        evidence=_lines([*_identity(account), *issue.evidence]),
        # Stable across audits (no date or count in it): the alert policy and
        # the suppression list recognise the same issue from one day to the next.
        fingerprint=stable_fingerprint("identity", issue.rule, account.external_id, issue.subject),
        references=list(issue.references),
        affected=account.user_principal_name,
        directory_account_id=ids.get(account.external_id),
        device_id=issue.device_id,
    )


def incomplete_audit_finding(connection_id: int, notes: Sequence[str]) -> Finding:
    return Finding(
        plugin_id=PLUGIN_PREFIX + INCOMPLETE_AUDIT_RULE,
        title="Account audit incomplete",
        severity="info",
        description="Part of the directory account audit could not run: an account without issues is not "
                    "necessarily well configured.\n\n" + "\n".join(f"- {note}" for note in notes),
        remediation="Grant the missing permissions to the Entra application (with admin consent) or fix the "
                    "collection error, then run the inventory sync again.",
        fingerprint=stable_fingerprint("identity", INCOMPLETE_AUDIT_RULE, connection_id),
    )


def _collection_notes(state: DirectoryState, has_accounts: bool) -> list[str]:
    if state.status != "error":
        return []
    reason = state.message or "unknown error"
    if has_accounts and state.collected_at is not None:
        return [f"The last directory collection failed ({reason}): accounts were audited as collected on "
                f"{state.collected_at.date().isoformat()}."]
    return [f"The directory could not be collected ({reason}): no account was audited."]


def _leak_notes(state: LeakState) -> list[str]:
    reason = state.message or "unknown error"
    if state.status == "error":
        if state.checked_at is None:
            return [f"Data leaks were not checked ({reason})."]
        return [f"The last data leak check failed ({reason}): the leaks found until "
                f"{state.checked_at.date().isoformat()} are still reported."]
    if state.status == "partial":
        return [f"Data leak check incomplete: {reason}"]
    return []


def _protection_notes(state: ProtectionState) -> list[str]:
    """Only a failed check is a gap: a tenant without Entra ID P2 simply has
    no such detection (said on the connection, not in every audit)."""
    if state.status != "error":
        return []
    reason = state.message or "unknown error"
    if state.checked_at is None:
        return [f"Leaked credentials detected by Entra ID Protection were not checked ({reason})."]
    return [f"The last Entra ID Protection check failed ({reason}): the detections read until "
            f"{state.checked_at.date().isoformat()} are still reported."]


def _identity(account: DirectoryAccount) -> list[tuple[str, str]]:
    lines = [("Account", account.user_principal_name)]
    if account.display_name:
        lines.append(("Name", account.display_name))
    lines.append(("Type", f"{account.account_type.value}, {'enabled' if account.enabled else 'disabled'}"
                  + (", synchronised from AD" if account.synced_from_on_premises else "")))
    if account.roles:
        lines.append(("Roles", ", ".join(role.name for role in account.roles)))
    if account.auth_methods is not None:
        lines.append(("MFA methods", ", ".join(m.value for m in account.auth_methods) or "none"))
    return lines


def _lines(details: Sequence[tuple[str, str]]) -> str:
    return "\n".join(f"{label}: {value}" for label, value in details)
