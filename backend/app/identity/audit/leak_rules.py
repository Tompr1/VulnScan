"""
Leak rules: the exposures of the client's domains crossed with its accounts.

- InfostealerRule: an address whose credentials malware captured on a
  computer — critical, it is fresh and often comes with session cookies
  that get past MFA. Linked to the user's Intune devices (the device page
  too when the user has only one).
- BreachRule: an address in a website's leaked database. The account's own
  password did not leak, but people reuse passwords: a password leaked
  AFTER the account's last password change may well be the current one
  (critical); one leaked before is an old one (medium); with no date to
  compare, high. An address leaked without a password: low (phishing).
- LeakedAddressWithoutAccountRule: leaked addresses no account has
  (former employees, shared mailboxes…), one directory-wide issue.
- EntraLeakedCredentialsRule: Microsoft Entra ID Protection found the
  account's VALID password in a leak (tenants with Entra ID P2) — critical
  while the detection is open; high when the password was changed since but
  Entra still marks the user at risk. A detection closed in Entra
  (remediated, dismissed, confirmed safe) is no issue.

Enabled member accounts only: a disabled account cannot sign in, a
guest's address belongs to another organisation. One issue per account and
leak, whichever of its addresses leaked: a new leak is a new issue, alerted
once.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from app.identity.audit.base import AccountIssue, AuditContext, UserDevice
from app.identity.domain import DirectoryAccount
from app.identity.leaks.domain import ExposureKind, LeakExposure
from app.identity.protection.domain import CONFIRMED_COMPROMISED, SOURCE_NAME, LeakedCredentialDetection

XPOSEDORNOT_REF = "https://xposedornot.com"
REVOKE_REF = "https://learn.microsoft.com/entra/identity/users/users-revoke-access"
ENTRA_LEAK_REF = "https://learn.microsoft.com/entra/id-protection/concept-identity-protection-risks#leaked-credentials"
ENTRA_REMEDIATE_REF = "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-remediate-unblock"
# Websites whose captured credentials are the Microsoft 365 account itself.
MICROSOFT_SIGN_IN = ("login.microsoftonline.com", "login.live.com", "login.windows.net", "office.com",
                     "microsoft365.com", "outlook.office.com", "outlook.office365.com", "portal.azure.com")
_MAX_LISTED = 15


@dataclass(frozen=True)
class _Leak:
    """One leak of an account, over all its addresses."""

    first: LeakExposure
    addresses: tuple[str, ...]
    password_exposed: bool | None
    websites: tuple[str, ...]

    @classmethod
    def of(cls, exposures: Sequence[LeakExposure]) -> _Leak:
        flags = [e.password_exposed for e in exposures]
        password = True if True in flags else None if None in flags else False
        websites = tuple(sorted({w for e in exposures for w in e.websites}))
        return cls(exposures[0], tuple(sorted({e.email for e in exposures})), password, websites)

    @property
    def subject(self) -> str:
        return f"{self.first.source}:{self.first.leak}"

    @property
    def references(self) -> tuple[str, ...]:
        return (XPOSEDORNOT_REF,) if self.first.source == "xposedornot" else ()


def _leaks_of(account: DirectoryAccount, context: AuditContext) -> list[_Leak]:
    grouped: dict[tuple[str, str], list[LeakExposure]] = defaultdict(list)
    for exposure in context.exposures_of(account):
        grouped[exposure.source, exposure.leak].append(exposure)
    return [_Leak.of(group) for _, group in sorted(grouped.items())]


def _monitored(account: DirectoryAccount) -> bool:
    return account.enabled and not account.is_guest


def _listed(items: Sequence[str]) -> str:
    text = ", ".join(items[:_MAX_LISTED])
    return text + (f" … and {len(items) - _MAX_LISTED} more" if len(items) > _MAX_LISTED else "")


def _device_lines(devices: Sequence[UserDevice]) -> tuple[str, str]:
    if not devices:
        return "Devices of the user", "none known (the infected computer may be a personal one)"
    return "Devices of the user", ", ".join(device.name for device in devices)


class InfostealerRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        if not _monitored(account):
            return
        devices = context.devices_of(account)
        for leak in _leaks_of(account, context):
            if leak.first.kind is not ExposureKind.STEALER_LOG:
                continue
            corporate = _corporate_sites(leak.websites, account)
            evidence = [("Addresses", ", ".join(leak.addresses)), ("Source", leak.first.title)]
            if leak.websites:
                evidence.append(("Credentials captured for", _listed(leak.websites)))
                evidence.append(("Microsoft 365 or company sign-in captured", ", ".join(corporate) if corporate else "no"))
            evidence.append(_device_lines(devices))
            yield AccountIssue(
                "infostealer_credentials", "Credentials stolen by an infostealer", "critical",
                "Malware running on a computer this person uses captured the passwords typed or saved in the "
                "browser" + (", Microsoft 365 or company sign-in included" if corporate else "") + ". Unlike a "
                "website breach, the data is recent and often includes session cookies that get past MFA.",
                "Reset the account's password and revoke its sessions (Revoke-MgUserSignInSession), check the MFA "
                "methods registered recently, and clean or reinstall the infected computer — which may be a personal "
                "one. Then change the passwords of the other sites listed.",
                account, subject=leak.subject, evidence=tuple(evidence), references=(*leak.references, REVOKE_REF),
                device_id=devices[0].id if len(devices) == 1 else None,
            )


def _corporate_sites(websites: Sequence[str], account: DirectoryAccount) -> list[str]:
    own = {address.rsplit("@", 1)[1] for address in account.email_addresses}
    hosts = (*MICROSOFT_SIGN_IN, *own)
    return [site for site in websites if any(site == host or site.endswith("." + host) for host in hosts)]


class BreachRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        if not _monitored(account):
            return
        for leak in _leaks_of(account, context):
            if leak.first.kind is not ExposureKind.BREACH:
                continue
            title, severity, description = _breach_verdict(leak, account)
            if severity == "low" and account.is_privileged:
                severity = "medium"  # an administrator's address is a phishing target of choice
            yield AccountIssue(
                "account_in_breach", f"{title} ({leak.first.title})", severity, description,
                "Change the account's password if it may be the leaked one, make sure the account has MFA, and "
                "tell the user never to reuse a work password elsewhere. Watch for phishing using the leaked data.",
                account, subject=leak.subject, evidence=_breach_evidence(leak, account), references=leak.references,
            )


def _breach_verdict(leak: _Leak, account: DirectoryAccount) -> tuple[str, str, str]:
    leaked_on, changed = leak.first.leaked_on, account.password_changed_at
    reuse = ("The leak is from a third-party service, not from Microsoft 365, but people often reuse their "
             "work password elsewhere.")
    if leak.password_exposed is True:
        if leaked_on is not None and changed is not None:
            if leaked_on > changed.date():
                return ("Password leaked after its last change", "critical",
                        f"A password of this address leaked on {leaked_on.isoformat()}, after the account's password "
                        f"was last changed ({changed.date().isoformat()}). {reuse} If it was reused, the leaked "
                        "password is the current one.")
            return ("Old password leaked", "medium",
                    f"A password of this address leaked on {leaked_on.isoformat()}, before the account's password was "
                    f"last changed ({changed.date().isoformat()}). {reuse} The leaked one is no longer current, but "
                    "it shows how the user builds passwords.")
        return ("Password leaked", "high",
                f"A password or password hash of this address leaked. {reuse} When it leaked cannot be compared with "
                "the account's last password change.")
    if leak.password_exposed is None:
        return ("Address in leaked credentials", "medium",
                "The address is in leaked data; the provider does not say whether its password came with it. " + reuse)
    return ("Address in a data breach", "low",
            "The address leaked without a password (names, phone numbers…): expect targeted phishing.")


def _breach_evidence(leak: _Leak, account: DirectoryAccount) -> tuple[tuple[str, str], ...]:
    exposure = leak.first
    lines = [("Addresses", ", ".join(leak.addresses)), ("Leak", f"{exposure.title} ({exposure.source})")]
    if exposure.leaked_on:
        lines.append(("Leaked on", exposure.leaked_on.isoformat()))
    if exposure.published_at:
        lines.append(("Published by the provider", exposure.published_at.date().isoformat()))
    if exposure.data_classes:
        lines.append(("Leaked data", ", ".join(exposure.data_classes)))
    password = {True: "yes", False: "no", None: "not said"}[leak.password_exposed]
    lines.append(("Password or hash leaked", password))
    changed = account.password_changed_at
    lines.append(("Account password last changed", changed.date().isoformat() if changed else "unknown"))
    return tuple(lines)


class LeakedAddressWithoutAccountRule:
    def evaluate(self, context: AuditContext) -> Iterator[AccountIssue]:
        known = {address for account in context.accounts for address in account.email_addresses}
        orphans = sorted({e.email for e in context.exposures if e.email not in known})
        if not orphans:
            return
        stolen = any(e.kind is ExposureKind.STEALER_LOG for e in context.exposures if e.email in orphans)
        yield AccountIssue(
            "leaked_addresses_without_account",
            f"{len(orphans)} leaked {'address matches' if len(orphans) == 1 else 'addresses match'} no account",
            "high" if stolen else "low",
            "Addresses of the client's domains are in leaked data but belong to no account of the directory: former "
            "employees, shared mailboxes, aliases, or addresses that never existed (spam lists)."
            + (" Some had credentials stolen by an infostealer." if stolen else ""),
            "Check whether these addresses still receive mail or sign in somewhere (shared mailboxes, other "
            "systems); disable what is no longer used.",
            evidence=(("Addresses", _listed(orphans)),),
        )


class EntraLeakedCredentialsRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        if not _monitored(account):
            return
        for detection in sorted(context.detections_of(account), key=lambda d: (d.detected_at, d.id)):
            if not detection.is_open:
                continue
            changed = account.password_changed_at
            detected = detection.detected_at.date().isoformat()
            if changed is not None and changed > detection.detected_at:
                title, severity = "Leaked credentials still open in Entra ID Protection", "high"
                description = (
                    f"Microsoft found a valid password of this account in a leak (detected on {detected}). The "
                    f"password was changed since ({changed.date().isoformat()}), but Entra ID Protection still marks "
                    "the user at risk: the change did not remediate the risk (admin reset, on-premises change…), "
                    "and the account may have been used with the leaked password before it."
                )
                remediation = (
                    "Check the account's sign-ins between the detection and the password change. If nothing is "
                    "suspicious, dismiss the user's risk in Entra ID Protection (Risky users); otherwise confirm the "
                    "compromise, revoke the sessions and check the MFA methods registered since."
                )
            else:
                title, severity = "Valid password found in a leak by Microsoft", "critical"
                description = (
                    f"Microsoft Entra ID Protection found this account's username and password in leaked data "
                    f"(detected on {detected}) and checked that the password is valid: anyone holding the leak can "
                    "sign in, MFA being the only barrier left."
                )
                remediation = (
                    "Reset the password now and revoke the sessions (Revoke-MgUserSignInSession); a secure password "
                    "change by the user also closes the risk. Then check the sign-ins since the leak and the MFA "
                    "methods registered recently. A Conditional Access user risk policy requiring a password change "
                    "at high risk does this automatically; for synchronised accounts, enable password hash sync and "
                    "let on-premises password changes reset the user risk."
                )
            yield AccountIssue(
                "entra_leaked_credentials", title, severity, description, remediation, account,
                subject=f"{SOURCE_NAME}:{detection.id}", evidence=_detection_evidence(detection, account),
                references=(ENTRA_LEAK_REF, ENTRA_REMEDIATE_REF, REVOKE_REF),
            )


def _detection_evidence(detection: LeakedCredentialDetection, account: DirectoryAccount) -> tuple[tuple[str, str], ...]:
    state = "confirmed compromised by an admin" if detection.risk_state == CONFIRMED_COMPROMISED else "at risk"
    lines = [("Detected by", "Microsoft Entra ID Protection (leaked credentials)"),
             ("Detected on", detection.detected_at.date().isoformat())]
    if detection.activity_at:
        lines.append(("Leak found on", detection.activity_at.date().isoformat()))
    lines.append(("Risk state", state))
    if detection.risk_level:
        lines.append(("Risk level", detection.risk_level))
    changed = account.password_changed_at
    lines.append(("Account password last changed", changed.date().isoformat() if changed else "unknown"))
    lines.append(("Detection id", detection.id))
    return tuple(lines)
