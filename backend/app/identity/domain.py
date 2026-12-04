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


_SECOND_FACTORS = frozenset({
    AuthMethod.AUTHENTICATOR_APP, AuthMethod.PHONE, AuthMethod.SOFTWARE_OTP, AuthMethod.HARDWARE_OTP,
    AuthMethod.FIDO2, AuthMethod.WINDOWS_HELLO, AuthMethod.PLATFORM_CREDENTIAL, AuthMethod.CERTIFICATE,
    AuthMethod.EXTERNAL,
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
