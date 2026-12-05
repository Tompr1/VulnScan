"""
Directory domain — what an identity provider tells us about an account.

Source-independent: Entra ID today, Google Workspace or an on-premises
Active Directory tomorrow all produce these objects, so the sync, the audit
rules and the leak checks never depend on a vendor's data model. Objects
validate themselves: an invalid one cannot be built.

"Unknown" is kept apart from "none": an account whose MFA methods could not
be read (missing permission or licence) has ``auth_methods`` None, not an
empty tuple, so no rule reports it as "without MFA".
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class AccountType(StrEnum):
    MEMBER = "member"
    GUEST = "guest"


class AuthMethod(StrEnum):
    """Authentication methods registered by an account, normalised. The
    password is not one: every cloud account has it."""

    AUTHENTICATOR_APP = "authenticator_app"
    PHONE = "phone"  # SMS or voice call
    SOFTWARE_OTP = "software_otp"
    HARDWARE_OTP = "hardware_otp"
    FIDO2 = "fido2"  # security keys and passkeys
    WINDOWS_HELLO = "windows_hello"
    PLATFORM_CREDENTIAL = "platform_credential"  # macOS Secure Enclave
    CERTIFICATE = "certificate"
    EMAIL = "email"  # password reset only
    TEMPORARY_ACCESS_PASS = "temporary_access_pass"
    SECURITY_QUESTION = "security_question"  # password reset only
    EXTERNAL = "external"  # third-party MFA provider
    OTHER = "other"

    @property
    def is_second_factor(self) -> bool:
        """Whether the method can serve as the second factor of an MFA
        sign-in (an email or a security question only resets a password;
        a temporary access pass is a one-off bootstrap)."""
        return self in _SECOND_FACTORS


    @property
    def is_phishing_resistant(self) -> bool:
        """A method bound to a hardware key or a certificate: what an
        emergency access account should sign in with."""
        return self in _PHISHING_RESISTANT


_SECOND_FACTORS = frozenset({
    AuthMethod.AUTHENTICATOR_APP, AuthMethod.PHONE, AuthMethod.SOFTWARE_OTP, AuthMethod.HARDWARE_OTP,
    AuthMethod.FIDO2, AuthMethod.WINDOWS_HELLO, AuthMethod.PLATFORM_CREDENTIAL, AuthMethod.CERTIFICATE,
    AuthMethod.EXTERNAL,
})
_PHISHING_RESISTANT = frozenset({AuthMethod.FIDO2, AuthMethod.CERTIFICATE})

GLOBAL_ADMINISTRATOR = "62e90394-69f5-4237-9190-012177145e10"
# Roles that can take over the tenant or its users, by template id: those of
# Microsoft's "Require MFA for administrators" policy template, plus Intune
# and Hybrid Identity administrators. A reader role is not one.
PRIVILEGED_ROLES = frozenset({
    GLOBAL_ADMINISTRATOR,
    "e8611ab8-c189-46e8-94e1-60213ab1f814",  # Privileged Role Administrator
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",  # Privileged Authentication Administrator
    "194ae4cb-b126-40b2-bd5b-6091b380977d",  # Security Administrator
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",  # Conditional Access Administrator
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  # Application Administrator
    "158c047a-c907-4556-b7ef-446551a6b5f7",  # Cloud Application Administrator
    "c4e39bd9-1100-46d3-8c65-fb160da0071f",  # Authentication Administrator
    "fe930be7-5e62-47db-91af-98c3a49a38b1",  # User Administrator
    "729827e3-9c14-49f7-bb1b-9608f156bbb8",  # Helpdesk Administrator
    "966707d0-3269-4727-9be2-8c3a10f19b9d",  # Password Administrator
    "29232cdf-9323-42fd-ade2-1d097af3e4de",  # Exchange Administrator
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c",  # SharePoint Administrator
    "b0f54661-2d74-4c50-afa3-1ec803f12efe",  # Billing Administrator
    "3a2c62db-5318-420d-8d74-23affee5d9d5",  # Intune Administrator
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",  # Hybrid Identity Administrator
})


@dataclass(frozen=True, order=True)
class DirectoryRole:
    """An administrative role held by an account. ``template_id`` is the
    role's id across tenants (e.g. Global Administrator), stable when the
    display name is translated or renamed."""

    name: str
    template_id: str

    def __post_init__(self) -> None:
        if not (self.template_id or "").strip():
            raise ValueError("a directory role needs its template id")
        if not (self.name or "").strip():
            raise ValueError(f"directory role {self.template_id} has no name")

    @property
    def is_privileged(self) -> bool:
        return self.template_id.lower() in PRIVILEGED_ROLES

    @property
    def is_global_admin(self) -> bool:
        return self.template_id.lower() == GLOBAL_ADMINISTRATOR


@dataclass(frozen=True)
class DirectoryAccount:
    """A user account. ``external_id`` is the directory's own immutable id."""

    external_id: str
    user_principal_name: str
    display_name: str | None = None
    mail: str | None = None
    aliases: tuple[str, ...] = ()  # other mail addresses of the account
    enabled: bool = True
    account_type: AccountType = AccountType.MEMBER
    department: str | None = None
    job_title: str | None = None
    created_at: datetime | None = None
    last_sign_in_at: datetime | None = None  # interactive
    last_non_interactive_sign_in_at: datetime | None = None  # apps and services on the user's behalf
    last_successful_sign_in_at: datetime | None = None
    # False when the directory did not say (no licence): the three dates above
    # are then unknown, not "never signed in".
    sign_ins_known: bool = True
    password_changed_at: datetime | None = None
    password_never_expires: bool = False
    synced_from_on_premises: bool = False
    auth_methods: tuple[AuthMethod, ...] | None = None  # None: could not be read
    mfa_registered: bool | None = None  # None: could not be read
    roles: tuple[DirectoryRole, ...] | None = None  # None: could not be read

    def __post_init__(self) -> None:
        if not (self.external_id or "").strip():
            raise ValueError("an account needs the id given by its directory")
        if not (self.user_principal_name or "").strip():
            raise ValueError(f"account {self.external_id} has no user principal name")
        for name in _MOMENTS:
            moment = getattr(self, name)
            if moment is not None and moment.tzinfo is None:
                raise ValueError(f"{name} must be timezone-aware")
        if not self.sign_ins_known and self.last_activity_at is not None:
            raise ValueError(f"account {self.external_id} has sign-in dates although they are unknown")
        mail = _address(self.mail)
        object.__setattr__(self, "mail", mail)
        object.__setattr__(self, "aliases", tuple(sorted({a for a in map(_address, self.aliases) if a and a != mail})))
        if self.auth_methods is not None:
            object.__setattr__(self, "auth_methods", tuple(sorted(set(self.auth_methods))))
        if self.roles is not None:
            object.__setattr__(self, "roles", tuple(sorted(set(self.roles))))

    @property
    def email_addresses(self) -> tuple[str, ...]:
        """Every address the account receives mail on — what a data leak
        would list. A guest's UPN is a rewritten external address
        (``ann_contoso.com#EXT#@tenant``) and is left out."""
        addresses = {self.mail, *self.aliases}
        upn = _address(self.user_principal_name)
        if upn and "#ext#" not in upn:
            addresses.add(upn)
        return tuple(sorted(a for a in addresses if a))

    @property
    def is_admin(self) -> bool | None:
        return None if self.roles is None else bool(self.roles)

    @property
    def is_privileged(self) -> bool | None:
        """Whether a role lets the account take over the tenant or its users."""
        return None if self.roles is None else any(role.is_privileged for role in self.roles)

    @property
    def is_global_admin(self) -> bool | None:
        return None if self.roles is None else any(role.is_global_admin for role in self.roles)

    @property
    def is_guest(self) -> bool:
        return self.account_type is AccountType.GUEST

    @property
    def second_factors(self) -> tuple[AuthMethod, ...] | None:
        return None if self.auth_methods is None else tuple(m for m in self.auth_methods if m.is_second_factor)

    @property
    def has_mfa(self) -> bool | None:
        """Whether a second factor is registered; None when unknown."""
        if self.mfa_registered is not None:
            return self.mfa_registered
        factors = self.second_factors
        return None if factors is None else bool(factors)

    @property
    def last_activity_at(self) -> datetime | None:
        """The last time the account was used: its last successful sign-in,
        else the latest interactive or non-interactive one (a failed attempt
        by someone else also counts there). None: never, or unknown — see
        ``sign_ins_known``."""
        if self.last_successful_sign_in_at is not None:
            return self.last_successful_sign_in_at
        moments = [m for m in (self.last_sign_in_at, self.last_non_interactive_sign_in_at) if m is not None]
        return max(moments, default=None)


_MOMENTS = (
    "created_at", "last_sign_in_at", "last_non_interactive_sign_in_at", "last_successful_sign_in_at",
    "password_changed_at",
)


def _address(value: str | None) -> str | None:
    value = (value or "").strip().lower()
    return value if "@" in value else None


@dataclass(frozen=True)
class DirectorySnapshot:
    """Everything one collection returned. ``skipped`` counts the source
    records that were invalid and left out (never silently);
    ``unavailable`` says which data could not be read and why (a missing
    permission or licence), so the UI can tell the user what to grant."""

    source: str
    accounts: tuple[DirectoryAccount, ...]
    collected_at: datetime
    skipped: int = 0
    unavailable: tuple[str, ...] = ()

    @classmethod
    def of(
        cls, source: str, accounts: Iterable[DirectoryAccount], collected_at: datetime,
        skipped: int = 0, unavailable: Iterable[str] = (),
    ) -> DirectorySnapshot:
        return cls(source, tuple(accounts), collected_at, skipped, tuple(unavailable))
