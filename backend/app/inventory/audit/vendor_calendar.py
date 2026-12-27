"""
End of support published by the vendor itself, for what endoflife.date does
not follow: Sophos's retirement calendar, which has a JSON form. Only the page
is asked for: nothing about a client is in the request.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from datetime import date
from typing import Any

import httpx

from app.inventory.audit.catalog import EndOfLifeDateCatalog
from app.inventory.audit.lifecycle import CatalogUnavailableError, SupportCycle

logger = logging.getLogger(__name__)

SOPHOS_CALENDAR = "https://docs.sophos.com/nsg/product-retirement-calendar/"
_DATA = SOPHOS_CALENDAR + "data/retirement-calendar.json"
_TIMEOUT_SECONDS = 20
_PREFIX = "sophos/"
SOPHOS_FIREWALL, SOPHOS_SWITCH = _PREFIX + "firewall-software", _PREFIX + "switch-firmware"


class SophosCalendar:
    def __init__(self, http: httpx.Client | None = None) -> None:
        self._http = http or httpx.Client(timeout=_TIMEOUT_SECONDS, headers={"User-Agent": "v0cday"})
        self._families: dict[str, tuple[SupportCycle, ...]] | CatalogUnavailableError | None = None

    def cycles(self, product: str) -> tuple[SupportCycle, ...]:
        if self._families is None:
            try:
                self._families = self._fetch()
            except CatalogUnavailableError as exc:
                logger.warning("%s", exc)
                self._families = exc
        if isinstance(self._families, CatalogUnavailableError):
            raise self._families
        found = self._families.get(product.removeprefix(_PREFIX))
        if not found:
            raise CatalogUnavailableError(f"Sophos's retirement calendar no longer lists {product}")
        return found

    def _fetch(self) -> dict[str, tuple[SupportCycle, ...]]:
        try:
            response = self._http.get(_DATA)
            response.raise_for_status()
            families = response.json()["families"]
            return {f["id"]: tuple(c for item in f["items"] for c in _cycles(item)) for f in families}
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise CatalogUnavailableError(f"Sophos's retirement calendar could not be read: {type(exc).__name__}") from exc


def _cycles(item: Any) -> Iterator[SupportCycle]:
    """ "SFOS 21.0 MR1/MR2" is 21.0.1 and 21.0.2; "SFOS 20.0 GA", 20.0.0."""
    name = re.sub(r"\(.*?\)", "", str(item.get("model", "")))
    version = re.search(r"\d+(?:\.\d+)*", name)
    if version is None:
        return
    end = date.fromisoformat(item["eol"]) if item.get("eol") else None
    # "2.1.1986 MR2.1", a switch: the version is already whole.
    releases = re.findall(r"\bGA\b|\bMR(\d+)", name) if version[0].count(".") == 1 else []
    for number in dict.fromkeys(releases) or [None]:
        yield SupportCycle(version[0] if number is None else f"{version[0]}.{number or 0}", support_ends_on=end)


class SupportCatalogs:
    """The lifecycle source of an audit: each product where it is published."""

    def __init__(self) -> None:
        self._sophos, self._others = SophosCalendar(), EndOfLifeDateCatalog()

    def cycles(self, product: str) -> tuple[SupportCycle, ...]:
        return (self._sophos if product.startswith(_PREFIX) else self._others).cycles(product)
