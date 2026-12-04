"""
Microsoft Graph payloads of an Entra ID tenant, shaped like the real API
(field names, "@odata.type", proxy address prefixes, Graph's "never" date).
"""

ADMIN = {
    "id": "u-admin",
    "userPrincipalName": "admin@contoso.onmicrosoft.com",
    "displayName": "Admin Contoso",
    "mail": "Admin@Contoso.com",
    "proxyAddresses": ["SMTP:Admin@Contoso.com", "smtp:it@contoso.com", "SIP:admin.voice@contoso.com", "X500:/o=ExchangeLabs/cn=admin"],
    "accountEnabled": True,
    "userType": "Member",
    "department": "IT",
    "jobTitle": "Administrateur",
    "createdDateTime": "2024-01-15T09:00:00Z",
    "lastPasswordChangeDateTime": "2026-06-01T10:00:00Z",
    "passwordPolicies": "DisablePasswordExpiration",
    "onPremisesSyncEnabled": None,
    "signInActivity": {
        "lastSignInDateTime": "2026-12-03T08:00:00Z",
        "lastNonInteractiveSignInDateTime": "2026-12-04T05:00:00Z",
        "lastSuccessfulSignInDateTime": "2026-12-03T08:00:00Z",
    },
}

JMARTIN = {
    "id": "u-jmartin",
    "userPrincipalName": "j.martin@contoso.com",
    "displayName": "Jeanne Martin",
    "mail": "j.martin@contoso.com",
    "proxyAddresses": ["SMTP:j.martin@contoso.com"],
    "accountEnabled": True,
    "userType": "Member",
    "createdDateTime": "2025-03-02T09:00:00Z",
    "lastPasswordChangeDateTime": "2025-03-02T09:00:00Z",
    "passwordPolicies": None,
    "onPremisesSyncEnabled": True,
    "signInActivity": {"lastSignInDateTime": None, "lastNonInteractiveSignInDateTime": "0001-01-01T00:00:00Z"},
}

GUEST = {
    "id": "u-guest",
    "userPrincipalName": "ann_fabrikam.com#EXT#@contoso.onmicrosoft.com",
    "displayName": "Ann (Fabrikam)",
    "mail": "ann@fabrikam.com",
    "proxyAddresses": None,
    "accountEnabled": False,
    "userType": "Guest",
    "createdDateTime": "2025-09-10T09:00:00Z",
}

INVALID_USER = {"id": "u-broken", "userPrincipalName": ""}

USERS = (ADMIN, JMARTIN, GUEST)


def without_sign_ins(*users):
    return [{k: v for k, v in user.items() if k != "signInActivity"} for user in users]


REGISTRATIONS = [
    {"id": "u-admin", "isMfaRegistered": True, "methodsRegistered": ["microsoftAuthenticatorPush", "fido2SecurityKey", "email"]},
    {"id": "u-jmartin", "isMfaRegistered": False, "methodsRegistered": ["email"]},
    {"id": "u-guest", "isMfaRegistered": False, "methodsRegistered": []},
]

METHODS = {
    "u-admin": [
        {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "p"},
        {"@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod", "id": "a"},
        {"@odata.type": "#microsoft.graph.fido2AuthenticationMethod", "id": "f"},
    ],
    "u-jmartin": [
        {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "p"},
        {"@odata.type": "#microsoft.graph.phoneAuthenticationMethod", "id": "s"},
    ],
}

GLOBAL_ADMIN_ROLE = {"id": "role-ga", "displayName": "Global Administrator", "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10"}
HELPDESK_ROLE = {"id": "role-hd", "displayName": "Helpdesk Administrator", "roleTemplateId": "729827e3-9c14-49f7-bb1b-9608f156bbb8"}

ROLE_MEMBERS = {
    "role-ga": [
        {"@odata.type": "#microsoft.graph.user", "id": "u-admin"},
        {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-backup"},
    ],
    "role-hd": [{"@odata.type": "#microsoft.graph.group", "id": "g-helpdesk"}],
}

GROUP_USERS = {"g-helpdesk": [{"@odata.type": "#microsoft.graph.user", "id": "u-jmartin"}]}
