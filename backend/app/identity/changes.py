"""
What changed between two collections of a directory — pure functions, no I/O.

The journal feeds the account page ("Global Administrator granted on 04/12")
and, in later phases, the alerts and the leak checks (a password changed
after a breach closes it).

Data that was unknown on either side (a permission lost, a licence expired)
is not compared: losing the MFA report must not journal every method as
removed.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from app.identity.domain import DirectoryAccount


class AccountChangeKind(StrEnum):
    ACCOUNT_ADDED = "account_added"
    ACCOUNT_REMOVED = "account_removed"
    ACCOUNT_ENABLED = "account_enabled"
    ACCOUNT_DISABLED = "account_disabled"
    UPN_CHANGED = "upn_changed"
    PASSWORD_CHANGED = "password_changed"
    AUTH_METHOD_ADDED = "auth_method_added"
    AUTH_METHOD_REMOVED = "auth_method_removed"
    ROLE_ASSIGNED = "role_assigned"
    ROLE_REMOVED = "role_removed"


@dataclass(frozen=True)
class AccountChange:
    account_external_id: str
    kind: AccountChangeKind
    subject: str
    before: str | None = None
    after: str | None = None


def diff_directory(previous: Mapping[str, DirectoryAccount], current: Sequence[DirectoryAccount]) -> list[AccountChange]:
    """Changes from the previous collection (by external id) to the current one."""
    changes = [change for account in current for change in diff_account(previous.get(account.external_id), account)]
    current_ids = {account.external_id for account in current}
    changes += [
        AccountChange(external_id, AccountChangeKind.ACCOUNT_REMOVED, account.user_principal_name)
        for external_id, account in previous.items()
        if external_id not in current_ids
    ]
    return changes


def diff_account(before: DirectoryAccount | None, after: DirectoryAccount) -> list[AccountChange]:
    """A new account only records its arrival: its initial methods and roles
    are the baseline, not a list of changes."""
    account_id, upn = after.external_id, after.user_principal_name
    if before is None:
        return [AccountChange(account_id, AccountChangeKind.ACCOUNT_ADDED, upn)]
    changes = []
    if before.enabled != after.enabled:
        kind = AccountChangeKind.ACCOUNT_ENABLED if after.enabled else AccountChangeKind.ACCOUNT_DISABLED
        changes.append(AccountChange(account_id, kind, upn))
    if before.user_principal_name != after.user_principal_name:
        changes.append(AccountChange(account_id, AccountChangeKind.UPN_CHANGED, upn, before.user_principal_name, upn))
    if after.password_changed_at is not None and before.password_changed_at != after.password_changed_at:
        changes.append(AccountChange(
            account_id, AccountChangeKind.PASSWORD_CHANGED, upn,
            _iso(before.password_changed_at), _iso(after.password_changed_at),
        ))
    if before.auth_methods is not None and after.auth_methods is not None:
        old, new = set(before.auth_methods), set(after.auth_methods)
        changes += [AccountChange(account_id, AccountChangeKind.AUTH_METHOD_ADDED, m.value) for m in sorted(new - old)]
        changes += [AccountChange(account_id, AccountChangeKind.AUTH_METHOD_REMOVED, m.value) for m in sorted(old - new)]
    if before.roles is not None and after.roles is not None:
        old_roles, new_roles = set(before.roles), set(after.roles)
        changes += [AccountChange(account_id, AccountChangeKind.ROLE_ASSIGNED, r.name) for r in sorted(new_roles - old_roles)]
        changes += [AccountChange(account_id, AccountChangeKind.ROLE_REMOVED, r.name) for r in sorted(old_roles - new_roles)]
    return changes


def _iso(moment) -> str | None:
    return moment.isoformat() if moment else None
