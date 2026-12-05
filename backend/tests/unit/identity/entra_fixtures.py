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


# ── Licences and Entra ID Protection ─────────────────────────────────────────
# subscribedSku rows (GET /subscribedSkus): P2 comes as its own product or
# inside a bundle; the service plan id is the same everywhere.
P2_PLAN = {"servicePlanId": "eec0eb4f-6444-4f95-aba0-50c24d67f998", "servicePlanName": "AAD_PREMIUM_P2",
           "provisioningStatus": "Success", "appliesTo": "User"}
P1_PLAN = {"servicePlanId": "41781fb2-bc02-4b7c-bd55-b576c07bb09d", "servicePlanName": "AAD_PREMIUM",
           "provisioningStatus": "Success", "appliesTo": "User"}
EXCHANGE_PLAN = {"servicePlanId": "efb87545-963c-4e0d-99df-69c6916d9eb0", "servicePlanName": "EXCHANGE_S_ENTERPRISE",
                 "provisioningStatus": "Success", "appliesTo": "User"}


def sku(part_number, *plans, status="Enabled", enabled=25, warning=0):
    return {"skuId": "00000000-0000-0000-0000-000000000000", "skuPartNumber": part_number, "appliesTo": "User",
            "capabilityStatus": status, "consumedUnits": 3,
            "prepaidUnits": {"enabled": enabled, "lockedOut": 0, "suspended": 0, "warning": warning},
            "servicePlans": list(plans)}


BUSINESS_PREMIUM = sku("SPB", P1_PLAN, EXCHANGE_PLAN)  # Microsoft 365 Business Premium: P1 only
E5 = sku("SPE_E5", P1_PLAN, P2_PLAN, EXCHANGE_PLAN)


def risk_detection(detection_id="det-1", user_id="u-jmartin", state="atRisk", event="leakedCredentials", **values):
    """A riskDetection as Graph returns it."""
    return {
        "id": detection_id, "requestId": None, "correlationId": None, "riskEventType": event, "riskState": state,
        "riskLevel": values.get("level", "high"), "riskDetail": values.get("detail", "none"), "source": "IdentityProtection",
        "detectionTimingType": "offline", "activity": "user", "tokenIssuerType": "AzureAD", "ipAddress": None,
        "location": None, "activityDateTime": values.get("activity", "2026-11-28T00:00:00Z"),
        "detectedDateTime": values.get("detected", "2026-11-30T09:15:00Z"),
        "lastUpdatedDateTime": values.get("updated", "2026-11-30T09:15:00Z"),
        "userId": user_id, "userDisplayName": "Jeanne Martin", "userPrincipalName": "J.Martin@contoso.com",
        "additionalInfo": "[]",
    }
