"""
IdentityAuditor — runs every rule on a directory and says what it could not
check.

A rule failing on one odd account is logged and counted: it must not cost
the audit of the others. Data the tenant did not give (no licence, missing
permission) turns into notes, so that "no issue" is never read as "all
clear" when the check could not run.
"""
from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from app.identity.audit.base import (
    AccountIssue,
    AccountRule,
    AuditContext,
    DirectoryRule,
    IdentityAuditPolicy,
    UserDevice,
)
from app.identity.domain import DirectoryAccount
from app.identity.leaks.domain import LeakExposure
from app.identity.protection.domain import LeakedCredentialDetection

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class IdentityAuditOutcome:
    issues: tuple[AccountIssue, ...] = ()
    rule_errors: int = 0
    notes: tuple[str, ...] = ()  # what could not be checked, and why


class IdentityAuditor:
    def __init__(
        self,
        account_rules: Sequence[AccountRule],
        directory_rules: Sequence[DirectoryRule],
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._account_rules = list(account_rules)
        self._directory_rules = list(directory_rules)
        self._clock = clock

    def audit(
        self,
        accounts: Sequence[DirectoryAccount],
        policy: IdentityAuditPolicy,
        exposures: Sequence[LeakExposure] = (),
        devices: Mapping[str, tuple[UserDevice, ...]] | None = None,
        detections: Sequence[LeakedCredentialDetection] = (),
    ) -> IdentityAuditOutcome:
        context = AuditContext(self._clock(), policy, tuple(accounts), tuple(exposures), devices or {}, tuple(detections))
        issues: list[AccountIssue] = []
        errors = 0
        for account in accounts:
            for rule in self._account_rules:
                try:
                    issues += rule.evaluate(account, context)
                except Exception:  # one odd account must not stop the audit
                    errors += 1
                    logger.exception("Account rule %s failed on account %s", type(rule).__name__, account.external_id)
        for directory_rule in self._directory_rules:
            try:
                issues += directory_rule.evaluate(context)
            except Exception:
                errors += 1
                logger.exception("Directory rule %s failed", type(directory_rule).__name__)
        return IdentityAuditOutcome(tuple(issues), errors, coverage_notes(accounts))


def coverage_notes(accounts: Sequence[DirectoryAccount]) -> tuple[str, ...]:
    """What the audit could not check on these accounts, and what to grant."""
    notes = []
    members = [a for a in accounts if a.enabled and not a.is_guest]
    unknown_mfa = sum(1 for account in members if account.has_mfa is None)
    if unknown_mfa:
        notes.append(f"MFA registration could not be read for {unknown_mfa} {_accounts(unknown_mfa)} "
                     "(grant AuditLog.Read.All with Entra ID P1, or UserAuthenticationMethod.Read.All): "
                     "they were not checked for MFA.")
    if any(account.roles is None for account in accounts):
        notes.append("Admin roles could not be read (grant Directory.Read.All): administrators were audited as "
                     "regular accounts, and the Global Administrator count and the emergency accounts' role "
                     "were not checked.")
    if any(not account.sign_ins_known for account in accounts):
        notes.append("Last sign-ins could not be read (they need Microsoft Entra ID P1 and AuditLog.Read.All): "
                     "inactive accounts and guests were not checked.")
    return tuple(notes)


def _accounts(count: int) -> str:
    return "account" if count == 1 else "accounts"
