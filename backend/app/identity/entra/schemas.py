"""
Microsoft Graph resources used by the Entra ID directory connector, parsed
at the boundary. Only the fields we use are declared; others are ignored, so
a new Graph field never breaks the sync.

- user:                    https://learn.microsoft.com/graph/api/resources/user
- signInActivity:          https://learn.microsoft.com/graph/api/resources/signinactivity
- userRegistrationDetails: https://learn.microsoft.com/graph/api/resources/userregistrationdetails
- authenticationMethod:    https://learn.microsoft.com/graph/api/resources/authenticationmethod
- directoryRole:           https://learn.microsoft.com/graph/api/resources/directoryrole
"""
from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.identity.domain import AuthMethod

# Graph uses this date for "never".
_GRAPH_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)


def _moment(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    value = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None if value <= _GRAPH_EPOCH else value


class _GraphModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)


class GraphSignInActivity(_GraphModel):
    last_sign_in: datetime | None = Field(alias="lastSignInDateTime", default=None)
    last_non_interactive_sign_in: datetime | None = Field(alias="lastNonInteractiveSignInDateTime", default=None)
    last_successful_sign_in: datetime | None = Field(alias="lastSuccessfulSignInDateTime", default=None)

    @field_validator("*")
    @classmethod
    def _never_is_none(cls, value: datetime | None) -> datetime | None:
        return _moment(value)


class GraphUser(_GraphModel):
    # Lengths match the directory_accounts columns: an oversized value is
    # rejected here (record skipped and counted) rather than failing the save.
    id: str = Field(min_length=1, max_length=128)
    user_principal_name: str = Field(alias="userPrincipalName", min_length=1, max_length=255)
    display_name: str | None = Field(alias="displayName", default=None, max_length=255)
    mail: str | None = Field(default=None, max_length=255)
    proxy_addresses: list[str] = Field(alias="proxyAddresses", default_factory=list)
    account_enabled: bool | None = Field(alias="accountEnabled", default=None)
    user_type: str | None = Field(alias="userType", default=None)
    department: str | None = Field(default=None, max_length=255)
    job_title: str | None = Field(alias="jobTitle", default=None, max_length=255)
    created: datetime | None = Field(alias="createdDateTime", default=None)
    password_changed: datetime | None = Field(alias="lastPasswordChangeDateTime", default=None)
    password_policies: str | None = Field(alias="passwordPolicies", default=None)
    on_premises_sync_enabled: bool | None = Field(alias="onPremisesSyncEnabled", default=None)
    # Only present when asked for: it needs AuditLog.Read.All and Entra ID P1.
    sign_in_activity: GraphSignInActivity | None = Field(alias="signInActivity", default=None)

    @field_validator("proxy_addresses", mode="before")
    @classmethod
    def _none_is_empty(cls, value):
        return value or []

    @field_validator("created", "password_changed")
    @classmethod
    def _never_is_none(cls, value: datetime | None) -> datetime | None:
        return _moment(value)

    @property
    def smtp_aliases(self) -> list[str]:
        """Mail addresses among the proxy addresses ("SMTP:primary",
        "smtp:alias"; SIP, X500… are not mail)."""
        return [p.split(":", 1)[1] for p in self.proxy_addresses if p.lower().startswith("smtp:")]

    @property
    def password_never_expires(self) -> bool:
        return "disablepasswordexpiration" in (self.password_policies or "").lower()


class GraphRegistrationDetails(_GraphModel):
    """One row of the authentication methods registration report."""

    id: str = Field(min_length=1)
    is_mfa_registered: bool | None = Field(alias="isMfaRegistered", default=None)
    methods_registered: list[str] = Field(alias="methodsRegistered", default_factory=list)

    @field_validator("methods_registered", mode="before")
    @classmethod
    def _none_is_empty(cls, value):
        return value or []


class GraphAuthenticationMethod(_GraphModel):
    odata_type: str = Field(alias="@odata.type", min_length=1)


class GraphDirectoryRole(_GraphModel):
    id: str = Field(min_length=1)
    display_name: str = Field(alias="displayName", min_length=1, max_length=255)
    role_template_id: str = Field(alias="roleTemplateId", min_length=1, max_length=64)


class GraphDirectoryObject(_GraphModel):
    id: str = Field(min_length=1)
    odata_type: str = Field(alias="@odata.type", default="")

    @property
    def kind(self) -> str:
        """"user", "group", "servicePrincipal"…"""
        return self.odata_type.rsplit(".", 1)[-1]


def _select(model: type[_GraphModel], *excluded: str) -> str:
    return ",".join(field.alias or name for name, field in model.model_fields.items() if name not in excluded)


USER_FIELDS = _select(GraphUser, "sign_in_activity")
SIGN_IN_FIELD = "signInActivity"
ROLE_FIELDS = _select(GraphDirectoryRole)


# Method names of the registration report (methodsRegistered) and resource
# types of /users/{id}/authentication/methods, mapped to the domain.
_REPORT_METHODS = {
    "microsoftauthenticatorpush": AuthMethod.AUTHENTICATOR_APP,
    "microsoftauthenticatorpasswordless": AuthMethod.AUTHENTICATOR_APP,
    "mobilephone": AuthMethod.PHONE,
    "alternatemobilephone": AuthMethod.PHONE,
    "officephone": AuthMethod.PHONE,
    "softwareonetimepasscode": AuthMethod.SOFTWARE_OTP,
    "hardwareonetimepasscode": AuthMethod.HARDWARE_OTP,
    "fido2securitykey": AuthMethod.FIDO2,
    "passkeydevicebound": AuthMethod.FIDO2,
    "passkeydeviceboundauthenticator": AuthMethod.FIDO2,
    "passkeydeviceboundwindowshello": AuthMethod.WINDOWS_HELLO,
    "windowshelloforbusiness": AuthMethod.WINDOWS_HELLO,
    "macossecureenclavekey": AuthMethod.PLATFORM_CREDENTIAL,
    "email": AuthMethod.EMAIL,
    "temporaryaccesspass": AuthMethod.TEMPORARY_ACCESS_PASS,
    "securityquestion": AuthMethod.SECURITY_QUESTION,
    "externalauthmethod": AuthMethod.EXTERNAL,
}
_RESOURCE_METHODS = {
    "microsoftauthenticatorauthenticationmethod": AuthMethod.AUTHENTICATOR_APP,
    "phoneauthenticationmethod": AuthMethod.PHONE,
    "softwareoathauthenticationmethod": AuthMethod.SOFTWARE_OTP,
    "hardwareoathauthenticationmethod": AuthMethod.HARDWARE_OTP,
    "fido2authenticationmethod": AuthMethod.FIDO2,
    "windowshelloforbusinessauthenticationmethod": AuthMethod.WINDOWS_HELLO,
    "platformcredentialauthenticationmethod": AuthMethod.PLATFORM_CREDENTIAL,
    "x509certificateauthenticationmethod": AuthMethod.CERTIFICATE,
    "emailauthenticationmethod": AuthMethod.EMAIL,
    "temporaryaccesspassauthenticationmethod": AuthMethod.TEMPORARY_ACCESS_PASS,
    "externalauthenticationmethod": AuthMethod.EXTERNAL,
}


def method_of_report(name: str) -> AuthMethod:
    return _REPORT_METHODS.get(name.strip().lower(), AuthMethod.OTHER)


def method_of_resource(odata_type: str) -> AuthMethod | None:
    """None for the password, which the registration report does not list
    either: both readers give the same methods."""
    kind = odata_type.rsplit(".", 1)[-1].lower()
    if kind == "passwordauthenticationmethod":
        return None
    return _RESOURCE_METHODS.get(kind, AuthMethod.OTHER)
