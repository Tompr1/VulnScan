"""
Entra ID directory source: the tenant's user accounts and their security
attributes, read with the Entra application already used for Intune.

Only the account list is required (User.Read.All). Everything else is read
when the tenant allows it and left unknown otherwise, with a note saying
what to grant:

- last sign-ins: ``signInActivity`` needs AuditLog.Read.All and Entra ID P1;
- MFA methods: the registration report (AuditLog.Read.All, Entra ID P1) in
  one request, else one request per member account
  (UserAuthenticationMethod.Read.All, any licence);
- admin roles: active directory roles and their members, groups expanded
  (Directory.Read.All). Roles only eligible through PIM are not listed.

The access test also says whether the tenant has Entra ID P2 and whether
the leaked credentials detected by Microsoft can be read
(app.identity.entra.protection, read by its own job step).

Readers are injected, so a strategy can change (e.g. PIM eligibility)
without touching the source.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

import httpx
from pydantic import ValidationError

from app.identity.domain import AccountType, AuthMethod, DirectoryAccount, DirectoryRole, DirectorySnapshot
from app.identity.entra.protection import EntraProtectionReader
from app.identity.entra.schemas import (
    ROLE_FIELDS,
    SIGN_IN_FIELD,
    USER_FIELDS,
    GraphAuthenticationMethod,
    GraphDirectoryObject,
    GraphDirectoryRole,
    GraphRegistrationDetails,
    GraphUser,
    method_of_report,
    method_of_resource,
)
from app.identity.source import DirectoryCheck
from app.inventory.intune.graph_client import GraphClient, GraphError, GraphLicenseError, GraphPermissionError

logger = logging.getLogger(__name__)

SOURCE_NAME = "entra_id"
USERS_PATH = "/users"
REGISTRATION_REPORT_PATH = "/reports/authenticationMethods/userRegistrationDetails"
ROLES_PATH = "/directoryRoles"

USERS_PERMISSION = "User.Read.All"
AUDIT_PERMISSION = "AuditLog.Read.All"
METHODS_PERMISSION = "UserAuthenticationMethod.Read.All"
DIRECTORY_PERMISSION = "Directory.Read.All"

# The Entra ID P1 requirement, said once for every note that needs it.
_P1 = "Microsoft Entra ID P1"


@dataclass(frozen=True)
class Registration:
    methods: tuple[AuthMethod, ...]
    mfa_registered: bool


@dataclass(frozen=True)
class Readout:
    """What an optional reader returns: its data by user id, or None with
    the reason it could not be read."""

    by_user: dict[str, Any] | None
    unavailable: str | None = None

    @classmethod
    def missing(cls, what: str, error: GraphError) -> Readout:
        return cls(None, f"{what}: {error}")


class AuthMethodsReader(Protocol):
    def read(self, users: Sequence[GraphUser]) -> Readout:
        """{user id: Registration} for the users whose methods are known."""


class RolesReader(Protocol):
    def read(self) -> Readout:
        """{user id: tuple of DirectoryRole} for the users holding a role."""


class RegistrationReportReader:
    """The authentication methods registration report: one paged request."""

    def __init__(self, client: GraphClient) -> None:
        self._client = client

    def read(self, users: Sequence[GraphUser]) -> Readout:
        try:
            rows = list(self._client.get_all(REGISTRATION_REPORT_PATH, permission=AUDIT_PERMISSION))
        except GraphPermissionError as exc:
            return Readout.missing("MFA registration report", exc)
        registrations = {}
        for raw in rows:
            row = _parse(GraphRegistrationDetails, raw)
            if row is None:
                continue
            methods = tuple(method_of_report(name) for name in row.methods_registered)
            mfa = row.is_mfa_registered if row.is_mfa_registered is not None else _has_second_factor(methods)
            registrations[row.id] = Registration(methods, mfa)
        return Readout(registrations)


class PerUserMethodsReader:
    """One request per member account: slower, but needs no licence.
    Guests register their methods in their home tenant: left unknown."""

    def __init__(self, client: GraphClient) -> None:
        self._client = client

    def read(self, users: Sequence[GraphUser]) -> Readout:
        registrations = {}
        for user in users:
            if _account_type(user) is AccountType.GUEST:
                continue
            try:
                raw = list(self._client.get_all(f"{USERS_PATH}/{user.id}/authentication/methods", permission=METHODS_PERMISSION))
            except GraphPermissionError as exc:
                return Readout.missing("MFA methods", exc)
            except GraphError as exc:  # e.g. deleted since the user list was read
                logger.info("Entra ID: MFA methods of %s not read: %s", user.id, exc)
                continue
            parsed = (_parse(GraphAuthenticationMethod, item) for item in raw)
            methods = tuple(m for m in (method_of_resource(p.odata_type) for p in parsed if p) if m is not None)
            registrations[user.id] = Registration(methods, _has_second_factor(methods))
        return Readout(registrations)


class FallbackMethodsReader:
    """The first reader that can read; the reasons of both when none can."""

    def __init__(self, preferred: AuthMethodsReader, fallback: AuthMethodsReader) -> None:
        self._preferred = preferred
        self._fallback = fallback

    def read(self, users: Sequence[GraphUser]) -> Readout:
        first = self._preferred.read(users)
        if first.by_user is not None:
            return first
        logger.info("Entra ID: %s — reading MFA methods account by account", first.unavailable)
        second = self._fallback.read(users)
        if second.by_user is not None:
            return second
        return Readout(None, f"{first.unavailable}; {second.unavailable}")


class DirectoryRolesReader:
    """Active directory roles and their members. A role given to a group is
    held by every user in it, nested groups included."""

    def __init__(self, client: GraphClient) -> None:
        self._client = client

    def read(self) -> Readout:
        roles_by_user: dict[str, set[DirectoryRole]] = defaultdict(set)
        try:
            for raw in self._client.get_all(ROLES_PATH, {"$select": ROLE_FIELDS}, permission=DIRECTORY_PERMISSION):
                graph_role = _parse(GraphDirectoryRole, raw)
                if graph_role is None:
                    continue
                role = DirectoryRole(graph_role.display_name, graph_role.role_template_id)
                for user_id in self._holders(graph_role.id):
                    roles_by_user[user_id].add(role)
        except GraphPermissionError as exc:
            return Readout.missing("admin roles", exc)
        return Readout({user: tuple(sorted(roles)) for user, roles in roles_by_user.items()})

    def _holders(self, role_id: str) -> Iterable[str]:
        members = self._client.get_all(f"{ROLES_PATH}/{role_id}/members", {"$select": "id"}, permission=DIRECTORY_PERMISSION)
        for member in filter(None, (_parse(GraphDirectoryObject, raw) for raw in members)):
            if member.kind == "user":
                yield member.id
            elif member.kind == "group":
                users = self._client.get_all(
                    f"/groups/{member.id}/transitiveMembers/microsoft.graph.user", {"$select": "id"},
                    permission=DIRECTORY_PERMISSION,
                )
                yield from (user.id for user in filter(None, (_parse(GraphDirectoryObject, raw) for raw in users)))


class EntraDirectorySource:
    name = SOURCE_NAME

    def __init__(
        self,
        client: GraphClient,
        methods: AuthMethodsReader | None = None,
        roles: RolesReader | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._client = client
        self._methods = methods or FallbackMethodsReader(RegistrationReportReader(client), PerUserMethodsReader(client))
        self._roles = roles or DirectoryRolesReader(client)
        self._clock = clock

    def check_access(self) -> list[DirectoryCheck]:
        first_user: list[str] = []

        def users() -> None:
            page = self._client.get(USERS_PATH, {"$top": 1, "$select": "id"}, permission=USERS_PERMISSION)
            first_user.extend(item.get("id") for item in page.get("value") or [] if item.get("id"))

        def methods() -> None:
            if not first_user:
                raise GraphError("no account to read the methods of")
            self._client.get(f"{USERS_PATH}/{first_user[0]}/authentication/methods", permission=METHODS_PERMISSION)

        return [
            _check("users", True, f"Accounts ({USERS_PERMISSION})", users),
            _check("sign_in_activity", False, f"Last sign-ins ({AUDIT_PERMISSION} + {_P1})",
                   lambda: self._client.get(USERS_PATH, {"$top": 1, "$select": f"id,{SIGN_IN_FIELD}"}, permission=AUDIT_PERMISSION)),
            _check("mfa_report", False, f"MFA registration report ({AUDIT_PERMISSION} + {_P1})",
                   lambda: self._client.get(REGISTRATION_REPORT_PATH, {"$top": 1}, permission=AUDIT_PERMISSION)),
            _check("mfa_methods", False, f"MFA methods account by account ({METHODS_PERMISSION})", methods),
            _check("roles", False, f"Admin roles ({DIRECTORY_PERMISSION})",
                   lambda: self._client.get(ROLES_PATH, {"$select": "id"}, permission=DIRECTORY_PERMISSION)),
            *EntraProtectionReader(self._client).checks(),
        ]

    def collect(self) -> DirectorySnapshot:
        collected_at = self._clock()
        unavailable: list[str] = []
        users, skipped, sign_ins_known = self._users(unavailable)
        methods = self._methods.read(users)
        roles = self._roles.read()
        unavailable += [r.unavailable for r in (methods, roles) if r.unavailable]
        accounts = []
        for user in users:
            account = _account(user, methods.by_user, roles.by_user, sign_ins_known)
            if account is None:
                skipped += 1
            else:
                accounts.append(account)
        logger.info("Entra ID: %d accounts (%d skipped as invalid, %d data unavailable)", len(accounts), skipped, len(unavailable))
        return DirectorySnapshot.of(SOURCE_NAME, accounts, collected_at, skipped, unavailable)

    def _users(self, unavailable: list[str]) -> tuple[list[GraphUser], int, bool]:
        """(valid users, invalid ones, whether their last sign-ins were read)."""
        sign_ins_known = True
        try:
            raw = list(self._client.get_all(
                USERS_PATH, {"$select": f"{USER_FIELDS},{SIGN_IN_FIELD}"}, permission=AUDIT_PERMISSION
            ))
        except GraphPermissionError as exc:
            sign_ins_known = False
            if isinstance(exc, GraphLicenseError):
                unavailable.append(f"last sign-ins: they need {_P1}")
            else:
                unavailable.append(f"last sign-ins: {exc}")
            raw = list(self._client.get_all(USERS_PATH, {"$select": USER_FIELDS}, permission=USERS_PERMISSION))
        parsed = [_parse(GraphUser, item) for item in raw]
        users = [user for user in parsed if user is not None]
        return users, len(parsed) - len(users), sign_ins_known


def _check(name: str, required: bool, label: str, probe: Callable[[], Any]) -> DirectoryCheck:
    try:
        probe()
    except (GraphError, httpx.HTTPError) as exc:
        return DirectoryCheck(name, False, required, f"{label}: {exc}")
    return DirectoryCheck(name, True, required, label)


def _account(
    user: GraphUser,
    registrations: dict[str, Registration] | None,
    roles: dict[str, tuple[DirectoryRole, ...]] | None,
    sign_ins_known: bool = True,
) -> DirectoryAccount | None:
    registration = (registrations or {}).get(user.id)
    activity = user.sign_in_activity if sign_ins_known else None
    try:
        return DirectoryAccount(
            external_id=user.id,
            user_principal_name=user.user_principal_name,
            display_name=(user.display_name or "").strip() or None,
            mail=user.mail,
            aliases=tuple(user.smtp_aliases),
            enabled=user.account_enabled is not False,  # unknown counts as enabled: audited, not hidden
            account_type=_account_type(user),
            department=(user.department or "").strip() or None,
            job_title=(user.job_title or "").strip() or None,
            created_at=user.created,
            last_sign_in_at=activity.last_sign_in if activity else None,
            last_non_interactive_sign_in_at=activity.last_non_interactive_sign_in if activity else None,
            last_successful_sign_in_at=activity.last_successful_sign_in if activity else None,
            sign_ins_known=sign_ins_known,
            password_changed_at=user.password_changed,
            password_never_expires=user.password_never_expires,
            synced_from_on_premises=bool(user.on_premises_sync_enabled),
            auth_methods=registration.methods if registration else None,
            mfa_registered=registration.mfa_registered if registration else None,
            roles=None if roles is None else roles.get(user.id, ()),
        )
    except ValueError as exc:
        logger.warning("Skipping invalid Entra ID account %s: %s", user.id, exc)
        return None


def _account_type(user: GraphUser) -> AccountType:
    return AccountType.GUEST if (user.user_type or "").lower() == "guest" else AccountType.MEMBER


def _has_second_factor(methods: Iterable[AuthMethod]) -> bool:
    return any(method.is_second_factor for method in methods)


def _parse(model: type, raw: Any):
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        logger.warning("Skipping invalid Entra ID %s: %s", model.__name__, exc.errors()[0].get("msg"))
        return None
