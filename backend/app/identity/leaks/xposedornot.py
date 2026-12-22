"""
XposedOrNot (https://xposedornot.com/api_doc) as a leak source.

- Domain breaches (POST /v1/domain-breaches/, x-api-key): every breached
  address of every domain verified on the key's account, in one call. No
  domain is sent: the key decides, so the answer holds the domains of all
  the MSP's clients and only those asked for are kept.
- The breach catalog (GET /v1/breaches, no key) gives each breach's date,
  what leaked and whether it is a stealer log.

A domain that is not verified is absent from Domain_Summary (a verified one
without any leak is there with 0): it is reported as not checked. Unlike a
stealer log search, the answer does not name the captured websites.

Rate limits of the free key: 2 requests per second, 25 per hour, 50 per
day. A short 429 is retried after the Retry-After delay; an exhausted
hourly or daily quota is an error, as waiting for it would block the job.
"""
from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.identity.leaks.domain import ExposureKind, LeakExposure, LeakReport
from app.identity.leaks.source import LeakSourceError

logger = logging.getLogger(__name__)

SOURCE_NAME = "xposedornot"
BASE_URL = "https://api.xposedornot.com/v1"
USER_AGENT = "v0cday-leak-monitor"
PASSWORD_CLASSES = frozenset({"Passwords", "Historical passwords", "Passwords history"})
# How the leaked passwords were stored: a known storage means they did leak,
# even for the few breaches whose exposedData forgets them.
KNOWN_PASSWORD_RISKS = frozenset({"plaintext", "easytocrack", "hardtocrack"})
STEALER_LOGS_TYPE = "StealerLogs"
_MAX_RETRIES = 3
_MAX_WAIT_SECONDS = 60


class XonBreach(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)

    name: str = Field(alias="breachID", min_length=1, max_length=255)
    breached_at: datetime | None = Field(default=None, alias="breachedDate")
    added_at: datetime | None = Field(default=None, alias="addedDate")
    breach_type: str | None = Field(default=None, alias="breachType")
    password_risk: str | None = Field(default=None, alias="passwordRisk")
    data_classes: tuple[str, ...] = Field(default=(), alias="exposedData")

    @field_validator("breached_at", "added_at")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value

    @property
    def is_stealer_log(self) -> bool:
        return self.breach_type == STEALER_LOGS_TYPE

    @property
    def leaks_passwords(self) -> bool:
        return self.password_risk in KNOWN_PASSWORD_RISKS or bool(PASSWORD_CLASSES & set(self.data_classes))


@dataclass(frozen=True)
class DomainBreaches:
    """What the key's account gives: its verified domains and, for all of
    them, each (address, breach name) found."""

    verified_domains: frozenset[str]
    found: tuple[tuple[str, str], ...] = ()


class XposedOrNotClient:
    def __init__(
        self,
        api_key: str,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._http = http or httpx.Client(timeout=60.0)
        self._api_key = api_key
        self._sleep = sleep

    def catalog(self) -> dict[str, XonBreach]:
        body = self._request("GET", "/breaches")
        rows = body.get("exposedBreaches") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            raise LeakSourceError("XposedOrNot returned an unexpected breach catalog")
        catalog = {}
        for row in rows:
            try:
                breach = XonBreach.model_validate(row)
            except ValidationError:
                logger.warning("Skipping an invalid XposedOrNot breach: %s", str(row)[:200])
                continue
            catalog[breach.name] = breach
        return catalog

    def domain_breaches(self) -> DomainBreaches:
        body = self._request("POST", "/domain-breaches/", {"x-api-key": self._api_key})
        metrics = body.get("metrics") if isinstance(body, dict) else None
        summary = metrics.get("Domain_Summary") if isinstance(metrics, dict) else None
        details = metrics.get("Breaches_Details") if isinstance(metrics, dict) else None
        if not isinstance(summary, dict) or not isinstance(details, list):  # must not pass for "no leak"
            raise LeakSourceError("XposedOrNot returned an unexpected domain breaches answer")
        return DomainBreaches(
            frozenset(name for name in (str(domain).strip().lower() for domain in summary) if name),
            tuple((str(row.get("email") or ""), str(row.get("breach") or "")) for row in details if isinstance(row, dict)),
        )

    def _request(self, method: str, path: str, headers: dict[str, str] | None = None) -> Any:
        for attempt in range(_MAX_RETRIES + 1):
            try:
                response = self._http.request(method, f"{BASE_URL}{path}", headers={"user-agent": USER_AGENT, **(headers or {})})
            except httpx.HTTPError as exc:
                raise LeakSourceError(f"XposedOrNot unreachable: {exc}") from exc
            if response.status_code != 429:
                return _json_or_raise(response)
            wait = _retry_after(response)
            if attempt == _MAX_RETRIES or wait > _MAX_WAIT_SECONDS:
                break
            self._sleep(wait)
        raise LeakSourceError("XposedOrNot rate limit exceeded (a free key allows 25 requests per hour and 50 per day): "
                              "try again later")


def _retry_after(response: httpx.Response) -> float:
    try:
        return max(float(response.headers.get("retry-after", "2")), 0.0)
    except ValueError:
        return 2.0


def _json_or_raise(response: httpx.Response) -> Any:
    if response.status_code == 401:
        raise LeakSourceError("XposedOrNot refused the API key (401): check it in Root > leak sources")
    if response.status_code != 200:
        raise LeakSourceError(f"XposedOrNot answered {response.status_code}: {_message(response)}")
    try:
        return response.json()
    except ValueError as exc:
        raise LeakSourceError("XposedOrNot returned an answer that is not JSON") from exc


def _message(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return (response.text or "").strip()[:200] or f"HTTP {response.status_code}"
    if isinstance(body, dict):
        return str(body.get("detail") or body.get("message") or body)[:200]
    return str(body)[:200]


class XposedOrNotLeakSource:
    name = SOURCE_NAME

    def __init__(self, client: XposedOrNotClient) -> None:
        self._client = client

    def search_domains(self, domains: Sequence[str]) -> LeakReport:
        catalog = self._client.catalog()
        answer = self._client.domain_breaches()
        unavailable = [f"{domain}: not verified on the XposedOrNot account of the API key. Verify it in the "
                       "XposedOrNot dashboard." for domain in domains if domain not in answer.verified_domains]
        wanted = set(domains) & answer.verified_domains
        exposures = []
        for email, name in answer.found:
            exposure = _exposure(email, name, catalog.get(name))
            if exposure is not None and exposure.domain in wanted:  # the others belong to other clients
                exposures.append(exposure)
        return LeakReport.of(SOURCE_NAME, exposures, unavailable)


def _exposure(email: str, name: str, breach: XonBreach | None) -> LeakExposure | None:
    try:
        if breach is None:  # not in the catalog read a moment ago: keep what we know
            return LeakExposure(email, SOURCE_NAME, name, name)
        return LeakExposure(
            email, SOURCE_NAME, breach.name, breach.name,
            kind=ExposureKind.STEALER_LOG if breach.is_stealer_log else ExposureKind.BREACH,
            leaked_on=breach.breached_at.date() if breach.breached_at else None,
            published_at=breach.added_at,
            data_classes=breach.data_classes,
            password_exposed=breach.leaks_passwords,
        )
    except ValueError:
        logger.warning("Skipping an invalid XposedOrNot address for breach %s", name)
        return None
