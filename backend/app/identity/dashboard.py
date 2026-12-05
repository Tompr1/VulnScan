"""
The directory dashboard of a client: how well its accounts are protected,
in the numbers an MSP reports — share of accounts with MFA, accounts
exposed in leaks, administrators.

Pure: it reads domain objects and the latest audit's verdicts, so the same
numbers come out whatever stores them. Unknown data is counted as unknown,
never as "fine": an MFA share is computed over the accounts whose methods
are known, and says how many are not.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from app.identity.domain import AuthMethod, DirectoryAccount
from app.identity.leaks.domain import ExposureKind, LeakExposure
from app.identity.protection.domain import LeakedCredentialDetection

_SEVERITIES = ("critical", "high", "medium", "low")


def summarize_directory(
    accounts: Sequence[DirectoryAccount],
    exposures: Iterable[LeakExposure] = (),
    detections: Iterable[LeakedCredentialDetection] = (),
    worst_issue: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    """``worst_issue``: the highest severity of each account's open issues,
    by external id (the latest audit)."""
    members = [a for a in accounts if not a.is_guest]
    active = [a for a in members if a.enabled]  # what can sign in and is the client's
    exposures = list(exposures)
    by_email: dict[str, list[LeakExposure]] = {}
    for exposure in exposures:
        by_email.setdefault(exposure.email, []).append(exposure)
    open_detection_users = {d.user_id for d in detections if d.is_open}

    return {
        "accounts": {
            "total": len(accounts),
            "members": len(members),
            "enabled_members": len(active),
            "guests": len(accounts) - len(members),
            "disabled": sum(1 for a in accounts if not a.enabled),
        },
        "mfa": _mfa(active),
        "admins": _admins([a for a in accounts if a.enabled]),
        "exposure": _exposure(active, accounts, by_email, open_detection_users),
        "issues": _issues(accounts, worst_issue or {}),
    }


def _mfa(active: Sequence[DirectoryAccount]) -> dict[str, Any]:
    known = [a for a in active if a.has_mfa is not None]
    covered = sum(1 for a in known if a.has_mfa)
    return {
        "with_mfa": covered,
        "without_mfa": len(known) - covered,
        "unknown": len(active) - len(known),
        "percent": round(100 * covered / len(known)) if known else None,
        "sms_only": sum(1 for a in known if a.second_factors == (AuthMethod.PHONE,)),
        "phishing_resistant": sum(1 for a in known if any(m.is_phishing_resistant for m in a.second_factors or ())),
    }


def _admins(enabled: Sequence[DirectoryAccount]) -> dict[str, Any]:
    if enabled and all(a.roles is None for a in enabled):
        return {"known": False, "total": None, "global": None, "without_mfa": None, "guests": None}
    privileged = [a for a in enabled if a.is_privileged]
    return {
        "known": True,
        "total": len(privileged),
        "global": sum(1 for a in privileged if a.is_global_admin),
        "without_mfa": sum(1 for a in privileged if a.has_mfa is False),
        "guests": sum(1 for a in privileged if a.is_guest),
    }


def _exposure(active: Sequence[DirectoryAccount], accounts: Sequence[DirectoryAccount],
              by_email: Mapping[str, list[LeakExposure]], detected: set[str]) -> dict[str, Any]:
    exposed = stealer = password = 0
    for account in active:
        found = [e for address in account.email_addresses for e in by_email.get(address, ())]
        in_entra = account.external_id in detected
        if found or in_entra:
            exposed += 1
        if any(e.kind is ExposureKind.STEALER_LOG for e in found):
            stealer += 1
        if in_entra or any(e.password_exposed for e in found):
            password += 1
    known = {address for account in accounts for address in account.email_addresses}
    return {
        "accounts": exposed,
        "percent": round(100 * exposed / len(active)) if active else None,
        "with_password": password,
        "infostealer": stealer,
        "entra_detections": sum(1 for a in active if a.external_id in detected),
        "addresses_without_account": len(set(by_email) - known),
    }


def _issues(accounts: Sequence[DirectoryAccount], worst: Mapping[str, str | None]) -> dict[str, int]:
    counts = dict.fromkeys(_SEVERITIES, 0)
    for account in accounts:
        severity = worst.get(account.external_id)
        if severity in counts:
            counts[severity] += 1
    counts["with_issues"] = sum(counts.values())
    return counts
