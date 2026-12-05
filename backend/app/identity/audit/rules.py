"""
Account audit rules.

Per account (AccountRule):
- MfaRule: no second factor registered (critical for a privileged role,
  high otherwise), or SMS / voice call as the only one;
- InactiveAccountRule: an enabled member account not used for N days;
- PasswordAgeRule / PasswordNeverExpiresRule;
- GuestRule: a guest holding an admin role, inactive, or whose invitation
  was never accepted.
Directory-wide (DirectoryRule):
- GlobalAdminCountRule: more Global Administrators than the policy allows;
- EmergencyAccountRule: emergency access accounts missing or misconfigured.
Leaks (app.identity.audit.leak_rules): leaked credentials detected by Entra
ID Protection, infostealers, breaches, leaked addresses without an account.

Disabled accounts cannot sign in: only the emergency rule looks at them.
Emergency accounts are left to their own rule, which knows they must stay
unused, keep their password and sign in with a FIDO2 key or a certificate.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence

from app.identity.audit.base import AccountIssue, AccountRule, AuditContext, DirectoryRule
from app.identity.audit.leak_rules import (
    BreachRule,
    EntraLeakedCredentialsRule,
    InfostealerRule,
    LeakedAddressWithoutAccountRule,
)
from app.identity.domain import AuthMethod, DirectoryAccount

LEARN = "https://learn.microsoft.com/entra/identity"
MFA_REF = f"{LEARN}/authentication/howto-mfa-getstarted"
PRIVILEGED_REF = f"{LEARN}/role-based-access-control/security-planning"
PHONE_REF = f"{LEARN}/authentication/concept-authentication-phone-options"
INACTIVE_REF = f"{LEARN}/monitoring-health/howto-manage-inactive-user-accounts"
PASSWORD_REF = "https://learn.microsoft.com/microsoft-365/admin/misc/password-policy-recommendations"
GUESTS_REF = "https://learn.microsoft.com/entra/id-governance/manage-guest-access-with-access-reviews"
ROLES_REF = f"{LEARN}/role-based-access-control/best-practices"
EMERGENCY_REF = f"{LEARN}/role-based-access-control/security-emergency-access"


def _privileged_roles(account: DirectoryAccount) -> str:
    return ", ".join(role.name for role in account.roles or () if role.is_privileged)


def _audited_member(account: DirectoryAccount, context: AuditContext) -> bool:
    """Enabled member accounts, emergency accounts aside."""
    return account.enabled and not account.is_guest and not context.policy.is_emergency_account(account)


def _date(moment) -> str:
    return moment.date().isoformat()


class MfaRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        if not _audited_member(account, context) or account.has_mfa is None:
            return
        privileged = account.is_privileged is True
        if not account.has_mfa:
            if privileged:
                yield AccountIssue(
                    "admin_without_mfa", "Administrator without MFA", "critical",
                    f"The account holds {_privileged_roles(account)} and has no second authentication factor "
                    "registered: its password alone gives control of the tenant. Administrator accounts are the "
                    "first target of password spraying and phishing.",
                    "Register a phishing-resistant method (FIDO2 key, Windows Hello, certificate) or Microsoft "
                    "Authenticator for this account, and require MFA for every administrator role with a "
                    "Conditional Access policy.",
                    account, references=(PRIVILEGED_REF, MFA_REF),
                )
            else:
                yield AccountIssue(
                    "user_without_mfa", "Account without MFA", "high",
                    "No second authentication factor is registered: a guessed, reused or phished password is "
                    "enough to take over the mailbox and files of this account.",
                    "Have the user register Microsoft Authenticator (or a FIDO2 key) and require MFA for all "
                    "users with security defaults or a Conditional Access policy.",
                    account, references=(MFA_REF,),
                )
            return
        if account.second_factors == (AuthMethod.PHONE,):
            yield AccountIssue(
                "mfa_sms_only", "MFA by SMS or voice call only", "high" if privileged else "medium",
                "The only second factor of the account is a phone number (SMS or voice call), which SIM "
                "swapping, real-time phishing and interception defeat.",
                "Register Microsoft Authenticator or a FIDO2 key, then remove the phone method or keep it only "
                "for password reset.",
                account, evidence=(("Second factors", "phone"),), references=(PHONE_REF,),
            )


class InactiveAccountRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        if not _audited_member(account, context) or not account.sign_ins_known:
            return
        last = account.last_activity_at
        since = last or account.created_at
        if since is None:
            return
        days = context.days_since(since)
        if days <= context.policy.inactive_days:
            return
        if last is not None:
            title = f"Enabled account unused for {days} days"
            evidence = (("Last sign-in", _date(last)),)
        else:
            title = "Enabled account never used"
            evidence = (("Created", _date(since)), ("Last sign-in", "none recorded"))
        yield AccountIssue(
            "account_inactive", title, "high" if account.is_privileged else "medium",
            f"The account is enabled but nobody has signed in with it for more than {context.policy.inactive_days} "
            "days (a departed employee, a test or a former service account). Nobody would notice an attacker "
            "using it.",
            "Check with its owner or manager whether the account is still needed; disable it, then delete it "
            "after the retention period.",
            account, evidence=evidence, references=(INACTIVE_REF,),
        )


class PasswordAgeRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        changed = account.password_changed_at
        if not account.enabled or account.is_guest or changed is None:
            return
        days = context.days_since(changed)
        if days <= context.policy.password_max_age_days:
            return
        yield AccountIssue(
            "password_not_changed", f"Password unchanged for {days} days", "medium" if account.is_privileged else "low",
            f"The password has not changed for more than {context.policy.password_max_age_days} days: if it ever "
            "leaked (reused on a breached site, phished, found in an infostealer log), it still works.",
            "Have the password changed, and make sure the account has MFA so that a leaked password alone is not "
            "enough.",
            account, evidence=(("Password changed", _date(changed)),), references=(PASSWORD_REF,),
        )


class PasswordNeverExpiresRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        # The cloud policy does not apply to synchronised accounts: AD decides.
        if not _audited_member(account, context) or account.synced_from_on_premises or not account.password_never_expires:
            return
        yield AccountIssue(
            "password_never_expires", "Password set to never expire", "low",
            "The account is exempted from the tenant's password expiration policy (DisablePasswordExpiration). "
            "Such per-account exceptions are often left over from service or test accounts.",
            "Remove the exception (Update-MgUser -PasswordPolicies None). If the organisation no longer expires "
            "passwords, set that on the domain instead and rely on MFA and leaked password checks.",
            account, references=(PASSWORD_REF,),
        )


class GuestRule:
    def evaluate(self, account: DirectoryAccount, context: AuditContext) -> Iterator[AccountIssue]:
        if not account.is_guest or not account.enabled:
            return
        if account.is_privileged:
            yield AccountIssue(
                "guest_privileged", "Guest account with an administrator role", "high",
                f"An external account holds {_privileged_roles(account)}. Its security (password, MFA, departure) "
                "is managed by another organisation.",
                "Remove the role, or give the person a member account of the tenant protected by your own "
                "policies.",
                account, references=(ROLES_REF,),
            )
        if not account.sign_ins_known:
            return
        last = account.last_activity_at
        if last is None:
            created = account.created_at
            if created is not None and context.days_since(created) > context.policy.guest_unused_days:
                yield AccountIssue(
                    "guest_never_used", "Guest invitation never used", "low",
                    f"The guest was invited more than {context.policy.guest_unused_days} days ago and never signed "
                    "in: the access is not needed, and whoever gets hold of the invitation can still redeem it.",
                    "Delete the guest account, or resend the invitation if the access is still needed.",
                    account, evidence=(("Invited", _date(created)),), references=(GUESTS_REF,),
                )
        elif (days := context.days_since(last)) > context.policy.guest_inactive_days:
            yield AccountIssue(
                "guest_inactive", f"Guest inactive for {days} days", "medium",
                "The guest no longer signs in but keeps access to the teams, sites and files shared with them.",
                "Remove the guest, or review guest access periodically (access reviews).",
                account, evidence=(("Last sign-in", _date(last)),), references=(GUESTS_REF,),
            )


class GlobalAdminCountRule:
    def evaluate(self, context: AuditContext) -> Iterator[AccountIssue]:
        enabled = [account for account in context.accounts if account.enabled]
        if not enabled or any(account.roles is None for account in enabled):
            return
        admins = sorted(account.user_principal_name for account in enabled if account.is_global_admin)
        if len(admins) <= context.policy.max_global_admins:
            return
        yield AccountIssue(
            "too_many_global_admins", f"{len(admins)} Global Administrators", "medium",
            f"{len(admins)} enabled accounts are Global Administrators (at most {context.policy.max_global_admins} "
            "wanted). Each one can take over the whole tenant: the more there are, the more targets.",
            "Keep two emergency access accounts and a few named administrators; give everyone else the "
            "least privileged role that fits their task (User, Exchange, Intune Administrator…).",
            evidence=(("Global Administrators", ", ".join(admins)),), references=(ROLES_REF,),
        )


class EmergencyAccountRule:
    """Emergency access ("break glass") accounts: present, and usable when
    everything else fails (federation down, AD compromised, admins locked
    out)."""

    def evaluate(self, context: AuditContext) -> Iterator[AccountIssue]:
        policy = context.policy
        found = [account for account in context.accounts if policy.is_emergency_account(account)]
        if policy.emergency_accounts:
            present = {account.user_principal_name.lower() for account in found}
            for upn in policy.emergency_accounts:
                if upn not in present:
                    yield AccountIssue(
                        "emergency_account_missing", f"Emergency access account {upn} not found", "medium",
                        "This account is declared as an emergency access account in the audit settings but is "
                        "not in the directory.",
                        "Create it again, or update the list of emergency access accounts in the settings.",
                        subject=upn, references=(EMERGENCY_REF,),
                    )
        elif not found and context.accounts:
            yield AccountIssue(
                "emergency_account_missing", "No emergency access account identified", "low",
                "No account is declared as an emergency access account and none is named like one (breakglass, "
                "emergency…). Without one, a Conditional Access mistake or a federation outage can lock every "
                "administrator out of the tenant.",
                "Create two cloud-only Global Administrator accounts on the onmicrosoft.com domain, protected by "
                "FIDO2 keys, and list them in the account audit settings.",
                references=(EMERGENCY_REF,),
            )
        for account in found:
            yield from self._problems(account)

    @staticmethod
    def _problems(account: DirectoryAccount) -> Iterator[AccountIssue]:
        def issue(subject: str, title: str, severity: str, description: str, remediation: str) -> AccountIssue:
            return AccountIssue("emergency_account_misconfigured", title, severity, description, remediation,
                                account, subject=subject, references=(EMERGENCY_REF,))

        if not account.enabled:
            yield issue("disabled", "Emergency access account disabled", "high",
                        "A disabled emergency access account cannot be used when it is needed.",
                        "Enable the account and test that it can sign in.")
        if account.synced_from_on_premises:
            yield issue("synced", "Emergency access account synchronised from Active Directory", "high",
                        "The account depends on the on-premises AD: an AD compromise or a synchronisation "
                        "outage takes it away too.",
                        "Use a cloud-only account created directly in Entra ID.")
        if account.is_global_admin is False:
            yield issue("not_global_admin", "Emergency access account is not a Global Administrator", "medium",
                        "The account cannot fix the tenant if every other administrator is locked out.",
                        "Assign it the Global Administrator role permanently (not eligible through PIM).")
        if account.has_mfa is False:
            yield issue("no_mfa", "Emergency access account without MFA", "high",
                        "Its password alone opens the tenant, and Microsoft now requires MFA to reach the admin "
                        "portals: the account may not even work in an emergency.",
                        "Register two FIDO2 security keys (or a certificate) on the account and keep them in "
                        "separate safes.")
        elif account.has_mfa and account.auth_methods is not None and not any(
            method.is_phishing_resistant for method in account.auth_methods
        ):
            yield issue("not_phishing_resistant", "Emergency access account without a FIDO2 key or certificate",
                        "medium",
                        "Its second factor depends on a person's phone or mailbox, which may be unavailable or "
                        "phished when the account is needed.",
                        "Register FIDO2 security keys (or certificate-based authentication) on the account.")
        if not account.user_principal_name.lower().endswith(".onmicrosoft.com"):
            yield issue("custom_domain", "Emergency access account on a custom domain", "low",
                        "A custom domain can be federated or lose its DNS records: the account would then be "
                        "unusable.",
                        "Use an account on the tenant's onmicrosoft.com domain.")


def default_account_rules() -> Sequence[AccountRule]:
    return (MfaRule(), InactiveAccountRule(), PasswordAgeRule(), PasswordNeverExpiresRule(), GuestRule(),
            EntraLeakedCredentialsRule(), InfostealerRule(), BreachRule())


def default_directory_rules() -> Sequence[DirectoryRule]:
    return (GlobalAdminCountRule(), EmergencyAccountRule(), LeakedAddressWithoutAccountRule())
