"""
Have I Been Pwned (API v3) as a leak source.

- Domain search (GET /breachedDomain/{domain}): every breached alias of a
  domain in one call. The domain must be verified in the HIBP dashboard of
  the API key's account, and its size fit the subscription (403 otherwise).
- Infostealer logs (GET /stealerLogsByEmailDomain/{domain}): which aliases
  had credentials captured by malware, for which websites. Pro subscription
  and above; skipped with a note when /subscription/status says the plan
  does not include them.
- The account (GET /subscription/status, /subscribedDomains): the plan and
  the domains verified in its dashboard, for the Root check.
- The breach catalog (GET /breaches) gives each breach's date, what leaked
  and whether it is a stealer log. Spam lists and fabricated breaches are
  left out: an address in them leaked nothing of the account.

Rate limits (429) are retried after the Retry-After delay. Breach data is
CC BY 4.0: findings name haveibeenpwned.com as their reference.
"""
from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.identity.leaks.domain import ExposureKind, LeakExposure, LeakReport
from app.identity.leaks.source import LeakSourceError

logger = logging.getLogger(__name__)

SOURCE_NAME = "hibp"
BASE_URL = "https://haveibeenpwned.com/api/v3"
USER_AGENT = "v0cday-leak-monitor"
REFERENCE = "https://haveibeenpwned.com"
STEALER_LOGS = "stealer_logs"  # our id of HIBP's infostealer corpus
PASSWORD_CLASSES = frozenset({"Passwords", "Historical passwords"})
_MAX_RETRIES = 3
_MAX_WAIT_SECONDS = 60


class HibpBreach(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)

    name: str = Field(alias="Name", min_length=1, max_length=255)
    title: str = Field(default="", alias="Title", max_length=512)
    breach_date: date | None = Field(default=None, alias="BreachDate")
    added_date: datetime | None = Field(default=None, alias="AddedDate")
    data_classes: tuple[str, ...] = Field(default=(), alias="DataClasses")
    is_spam_list: bool = Field(default=False, alias="IsSpamList")
    is_fabricated: bool = Field(default=False, alias="IsFabricated")
    is_stealer_log: bool = Field(default=False, alias="IsStealerLog")

    @property
    def leaks_nothing_of_the_account(self) -> bool:
        return self.is_spam_list or self.is_fabricated


@dataclass(frozen=True)
class HibpAccount:
    """What the API key's account gives: its plan and verified domains."""

    subscription: str | None
    subscribed_until: str | None
    includes_stealer_logs: bool | None
    max_breached_accounts: int | None  # the largest domain it can search
    verified_domains: tuple[str, ...]


def hibp_account(client: HibpClient) -> HibpAccount:
    """Raises LeakSourceError when the key is refused or HIBP unreachable."""
    try:
        status = client.get("/subscription/status") or {}
        domains = client.get("/subscribedDomains") or []
    except HibpForbidden as exc:
        raise LeakSourceError(f"HIBP refused the subscription details: {exc}") from exc
    status = status if isinstance(status, dict) else {}
    names = {str(row.get("DomainName") or "").strip().lower() for row in domains if isinstance(row, dict)}
    largest = status.get("DomainSearchMaxBreachedAccounts")
    stealer = status.get("IncludesStealerLogs")
    return HibpAccount(
        subscription=status.get("SubscriptionName") or None,
        subscribed_until=status.get("SubscribedUntil") or None,
        includes_stealer_logs=stealer if isinstance(stealer, bool) else None,
        max_breached_accounts=largest if isinstance(largest, int) and not isinstance(largest, bool) else None,
        verified_domains=tuple(sorted(name for name in names if name)),
    )


class HibpForbidden(Exception):
    """403: the domain is not verified, too big for the plan, or the plan
    does not include the API (the body says which)."""


class HibpClient:
    def __init__(
        self,
        api_key: str,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._http = http or httpx.Client(timeout=30.0)
        self._headers = {"hibp-api-key": api_key, "user-agent": USER_AGENT}
        self._sleep = sleep

    def get(self, path: str) -> Any:
        """The JSON answer, None for 404 (nothing found)."""
        for attempt in range(_MAX_RETRIES + 1):
            try:
                response = self._http.get(f"{BASE_URL}{path}", headers=self._headers)
            except httpx.HTTPError as exc:
                raise LeakSourceError(f"HIBP unreachable: {exc}") from exc
            if response.status_code == 429 and attempt < _MAX_RETRIES:
                self._sleep(_retry_after(response))
                continue
            return _json_or_raise(response)
        raise LeakSourceError("HIBP rate limit still exceeded after retries")  # pragma: no cover - loop returns


def _retry_after(response: httpx.Response) -> float:
    try:
        return min(float(response.headers.get("retry-after", "2")), _MAX_WAIT_SECONDS)
    except ValueError:
        return 2.0


def _json_or_raise(response: httpx.Response) -> Any:
    status = response.status_code
    if status == 200:
        return response.json()
    if status == 404:
        return None
    if status == 401:
        raise LeakSourceError("HIBP refused the API key (401): check it in Root > leak sources")
    if status == 403:
        raise HibpForbidden(_message(response))
    if status == 429:
        raise LeakSourceError("HIBP rate limit still exceeded after retries")
    raise LeakSourceError(f"HIBP answered {status}: {_message(response)}")


def _message(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return (response.text or "").strip()[:200] or f"HTTP {response.status_code}"
    if isinstance(body, dict):
        return str(body.get("message") or body)[:200]
    return str(body)[:200]


class HibpLeakSource:
    name = SOURCE_NAME

    def __init__(self, client: HibpClient) -> None:
        self._client = client

    def search_domains(self, domains: Sequence[str]) -> LeakReport:
        catalog = self._catalog()
        stealer_logs, unavailable = self._stealer_logs_included()
        exposures: list[LeakExposure] = []
        for domain in domains:
            try:
                exposures += self._breaches(domain, catalog)
            except HibpForbidden as exc:
                unavailable.append(f"{domain}: HIBP refused the domain search ({exc}). Verify the domain in the "
                                   "HIBP dashboard of the API key and check that its size fits the subscription.")
                continue
            if stealer_logs:
                try:
                    exposures += self._stealer_log_exposures(domain)
                except HibpForbidden as exc:
                    unavailable.append(f"{domain}: infostealer logs refused by HIBP ({exc}).")
        return LeakReport.of(SOURCE_NAME, exposures, unavailable)

    def _catalog(self) -> dict[str, HibpBreach]:
        try:
            rows = self._client.get("/breaches") or []
        except HibpForbidden as exc:
            raise LeakSourceError(f"HIBP breach catalog refused: {exc}") from exc
        catalog = {}
        for row in rows:
            try:
                breach = HibpBreach.model_validate(row)
            except ValidationError:
                logger.warning("Skipping an invalid HIBP breach: %s", str(row)[:200])
                continue
            catalog[breach.name] = breach
        return catalog

    def _stealer_logs_included(self) -> tuple[bool, list[str]]:
        """Whether to ask for infostealer logs; a note when the plan lacks them."""
        try:
            status = self._client.get("/subscription/status") or {}
        except (HibpForbidden, LeakSourceError) as exc:
            logger.info("HIBP subscription status unavailable (%s): asking for infostealer logs anyway", exc)
            return True, []
        if status.get("IncludesStealerLogs") is False:
            plan = status.get("SubscriptionName") or "this"
            return False, [f"Infostealer logs not checked: the HIBP {plan} subscription does not include them (Pro and above)."]
        return True, []

    def _breaches(self, domain: str, catalog: dict[str, HibpBreach]) -> list[LeakExposure]:
        found = self._client.get(f"/breachedDomain/{domain}") or {}
        exposures = []
        for alias, names in found.items():
            for name in names or ():
                breach = catalog.get(name)
                if breach is not None and breach.leaks_nothing_of_the_account:
                    continue
                exposure = _exposure(f"{alias}@{domain}", name, breach)
                if exposure is not None:
                    exposures.append(exposure)
        return exposures

    def _stealer_log_exposures(self, domain: str) -> list[LeakExposure]:
        found = self._client.get(f"/stealerLogsByEmailDomain/{domain}") or {}
        exposures = []
        for alias, websites in found.items():
            try:
                exposures.append(LeakExposure(
                    f"{alias}@{domain}", SOURCE_NAME, STEALER_LOGS, "Infostealer logs (HIBP)",
                    kind=ExposureKind.STEALER_LOG, password_exposed=True, websites=tuple(websites or ()),
                ))
            except ValueError:
                logger.warning("Skipping an invalid HIBP stealer log alias on %s", domain)
        return exposures


def _exposure(email: str, name: str, breach: HibpBreach | None) -> LeakExposure | None:
    try:
        if breach is None:  # not in the catalog read a moment ago: keep what we know
            return LeakExposure(email, SOURCE_NAME, name, name)
        return LeakExposure(
            email, SOURCE_NAME, breach.name, breach.title or breach.name,
            kind=ExposureKind.STEALER_LOG if breach.is_stealer_log else ExposureKind.BREACH,
            leaked_on=breach.breach_date,
            published_at=breach.added_date,
            data_classes=breach.data_classes,
            password_exposed=bool(PASSWORD_CLASSES & set(breach.data_classes)),
        )
    except ValueError:
        logger.warning("Skipping an invalid HIBP alias for breach %s", name)
        return None
