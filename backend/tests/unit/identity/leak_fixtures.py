"""
Leak provider payloads shaped like the real ones.

- HIBP: breach model rows as GET /api/v3/breaches returns them (fields
  checked against the live catalog), domain search and stealer log
  answers as documented (alias -> breach names / websites).
- h8mail: a JSON file produced by h8mail 2.5.6's own save_results_json
  from what its Snusbase and Leak-Lookup modules append in domain mode
  (an address written once, a repeated database as "N/A", Leak-Lookup
  mixing addresses).
"""
from collections.abc import Callable

import httpx

ADOBE = {
    "Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
    "AddedDate": "2013-12-04T00:00:00Z", "ModifiedDate": "2022-05-15T23:52:49Z", "PwnCount": 152445165,
    "Description": "In October 2013, 153 million Adobe accounts were breached…",
    "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
    "IsVerified": True, "IsFabricated": False, "IsSensitive": False, "IsRetired": False, "IsSpamList": False,
    "IsMalware": False, "IsSubscriptionFree": False, "IsStealerLog": False, "LogoPath": "https://…/Adobe.png",
}
RECENT_SAAS = {**ADOBE, "Name": "RecentSaaS", "Title": "Recent SaaS", "BreachDate": "2026-09-01",
               "AddedDate": "2026-10-02T08:00:00Z", "DataClasses": ["Email addresses", "Passwords"]}
NEWSLETTER = {**ADOBE, "Name": "Newsletter", "Title": "Newsletter", "BreachDate": "2024-02-01",
              "DataClasses": ["Email addresses", "Names", "Phone numbers"]}
SPAM_LIST = {**ADOBE, "Name": "SpamList", "Title": "Spam list", "IsSpamList": True, "DataClasses": ["Email addresses"]}
STEALER_CORPUS = {**ADOBE, "Name": "AlienStealerLogs", "Title": "Alien Stealer Logs", "BreachDate": "2025-02-15",
                  "DataClasses": ["Email addresses", "Passwords"], "IsStealerLog": True}
CATALOG = [ADOBE, RECENT_SAAS, NEWSLETTER, SPAM_LIST, STEALER_CORPUS]

DOMAIN_SEARCH = {
    "j.martin": ["Adobe", "RecentSaaS", "SpamList"],
    "admin": ["Newsletter", "AlienStealerLogs"],
    "ancien": ["Adobe"],
}
STEALER_LOGS = {"j.martin": ["login.microsoftonline.com", "netflix.com"]}
PRO = {"SubscriptionName": "Pro 1", "IncludesStealerLogs": True, "Rpm": 50}
BASIC = {"SubscriptionName": "Pwned 1", "IncludesStealerLogs": False, "Rpm": 10}

H8MAIL_RESULTS = {"targets": [{"target": "contoso.com", "pwn_num": 0, "data": [
    ["SNUS_RELATED:j.martin@contoso.com", "SNUS_PASSWORD:Winter2024!", "SNUS_NAME:X", "SNUS_SOURCE:canva_2019"],
    ["SNUS_RELATED:a.durand@contoso.com", "SNUS_NAME:X", "SNUS_SOURCE:N/A"],
    ["SNUS_HASH:5f4dcc3b5aa765d61d8327deb882cf99", "SNUS_NAME:X", "SNUS_SOURCE:linkedin"],
    ["LKLP_RELATED:old.user@contoso.com", "LKLP_RELATED:rh@contoso.com", "LKLP_PASSWORD:secret", "LKLP_SOURCE:dropbox.com"],
    ["SNUS_RELATED:someone@other.example", "SNUS_PASSWORD:x", "SNUS_SOURCE:other"],
]}]}


class FakeHibp:
    """httpx.MockTransport handler: {path: response, list of responses or callable}."""

    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.removeprefix("/api/v3")
        route = self.routes.get(path)
        if route is None:
            return httpx.Response(404)
        if isinstance(route, list):
            return route.pop(0) if len(route) > 1 else route[0]
        if isinstance(route, Callable):
            return route(request)
        return route

    def paths(self) -> list[str]:
        return [r.url.path.removeprefix("/api/v3") for r in self.requests]


def ok(body) -> httpx.Response:
    return httpx.Response(200, json=body)


def hibp(domain_search=None, stealer_logs=None, status=PRO, catalog=CATALOG, domain="contoso.com", **extra) -> FakeHibp:
    return FakeHibp({
        "/breaches": ok(catalog),
        "/subscription/status": ok(status),
        f"/breachedDomain/{domain}": ok(DOMAIN_SEARCH if domain_search is None else domain_search),
        f"/stealerLogsByEmailDomain/{domain}": ok(STEALER_LOGS if stealer_logs is None else stealer_logs),
        **extra,
    })
