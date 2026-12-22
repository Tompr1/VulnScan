"""
Leak provider payloads shaped like the real ones.

- XposedOrNot: catalog rows as GET /v1/breaches returns them (fields
  checked against the live catalog), domain breaches as documented and as
  its public source code builds them.
- h8mail: a JSON file produced by h8mail 2.5.6's own save_results_json
  from what its Snusbase and Leak-Lookup modules append in domain mode
  (an address written once, a repeated database as "N/A", Leak-Lookup
  mixing addresses).
"""
from collections.abc import Callable

import httpx

ADOBE = {
    "breachID": "Adobe", "breachedDate": "2013-10-04T00:00:00+00:00", "addedDate": "2023-01-15T10:20:30+00:00",
    "domain": "adobe.com", "industry": "Information Technology", "logo": "https://xposedornot.com/static/logos/Adobe.png",
    "passwordRisk": "easytocrack", "searchable": True, "sensitive": False, "verified": True, "breachType": "DataBreach",
    "exposedData": ["Email addresses", "Usernames", "Passwords"], "exposedRecords": 152375851,
    "exposureDescription": "In October 2013, 153 million Adobe accounts were breached…", "referenceURL": "",
}
RECENT_SAAS = {**ADOBE, "breachID": "RecentSaaS", "breachedDate": "2026-09-01T00:00:00+00:00",
               "addedDate": "2026-10-02T08:00:00+00:00", "exposedData": ["Email addresses", "Passwords"]}
NEWSLETTER = {**ADOBE, "breachID": "Newsletter", "breachedDate": "2024-02-01T00:00:00+00:00", "passwordRisk": "unknown",
              "exposedData": ["Email addresses", "Names", "Phone numbers"]}
STEALER_CORPUS = {**ADOBE, "breachID": "AlienStealerLogs", "breachedDate": "2025-02-15T00:00:00+00:00",
                  "passwordRisk": "plaintext", "breachType": "StealerLogs", "exposedData": ["Email addresses", "Passwords"]}
CATALOG = [ADOBE, RECENT_SAAS, NEWSLETTER, STEALER_CORPUS]

DOMAIN_SEARCH = {
    "j.martin": ["Adobe", "RecentSaaS", "AlienStealerLogs"],
    "admin": ["Newsletter"],
    "ancien": ["Adobe"],
}


def domain_breaches(found: dict[str, dict[str, list[str]]]) -> dict:
    """The answer of POST /v1/domain-breaches/ for {verified domain: {alias: breaches}}."""
    details = [{"email": f"{alias}@{domain}", "domain": domain, "breach": name}
               for domain, aliases in found.items() for alias, names in aliases.items() for name in names]
    names = [row["breach"] for row in details]
    return {"status": "success", "metrics": {
        "Yearly_Metrics": {"2025": 0, "2026": len(details)},
        "Domain_Summary": {domain: sum(row["domain"] == domain for row in details) for domain in found},
        "Breach_Summary": {name: names.count(name) for name in names},
        "Breaches_Details": details,
        "Top10_Breaches": {name: names.count(name) for name in names},
        "Detailed_Breach_Info": {},
    }}

H8MAIL_RESULTS = {"targets": [{"target": "contoso.com", "pwn_num": 0, "data": [
    ["SNUS_RELATED:j.martin@contoso.com", "SNUS_PASSWORD:Winter2024!", "SNUS_NAME:X", "SNUS_SOURCE:canva_2019"],
    ["SNUS_RELATED:a.durand@contoso.com", "SNUS_NAME:X", "SNUS_SOURCE:N/A"],
    ["SNUS_HASH:5f4dcc3b5aa765d61d8327deb882cf99", "SNUS_NAME:X", "SNUS_SOURCE:linkedin"],
    ["LKLP_RELATED:old.user@contoso.com", "LKLP_RELATED:rh@contoso.com", "LKLP_PASSWORD:secret", "LKLP_SOURCE:dropbox.com"],
    ["SNUS_RELATED:someone@other.example", "SNUS_PASSWORD:x", "SNUS_SOURCE:other"],
]}]}


class FakeXposedOrNot:
    """httpx.MockTransport handler: {path: response, list of responses or callable}."""

    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.removeprefix("/v1")
        route = self.routes.get(path)
        if route is None:
            return httpx.Response(404)
        if isinstance(route, list):
            return route.pop(0) if len(route) > 1 else route[0]
        if isinstance(route, Callable):
            return route(request)
        return route

    def paths(self) -> list[str]:
        return [r.url.path.removeprefix("/v1") for r in self.requests]


def ok(body) -> httpx.Response:
    return httpx.Response(200, json=body)


def xposedornot(domain_search=None, catalog=CATALOG, domain="contoso.com", **extra) -> FakeXposedOrNot:
    return FakeXposedOrNot({
        "/breaches": ok({"exposedBreaches": catalog, "status": "success"}),
        "/domain-breaches/": ok(domain_breaches({domain: DOMAIN_SEARCH if domain_search is None else domain_search})),
        **extra,
    })
