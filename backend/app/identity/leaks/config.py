"""
Leak provider keys: a platform setting (the MSP's own subscriptions, shared
by every client), set from Root. Stored encrypted, never returned: the API
only says which providers are configured.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.core.platform_settings import get_platform_setting, set_platform_setting
from app.identity.leaks.h8mail import PROVIDER_KEYS, H8mailLeakSource
from app.identity.leaks.source import LeakSource
from app.identity.leaks.xposedornot import XposedOrNotClient, XposedOrNotLeakSource

LEAK_SOURCES_KEY = "leak_sources"
XPOSEDORNOT_KEY = "xposedornot_api_key"
_RETIRED_KEYS = ("hibp_api_key",)  # Have I Been Pwned, replaced by XposedOrNot


@dataclass(frozen=True)
class LeakSourceKeys:
    xposedornot_api_key: str | None = None
    h8mail: Mapping[str, str] = field(default_factory=dict)  # h8mail_config.ini names -> values

    def sources(self) -> list[LeakSource]:
        """The providers these keys enable: XposedOrNot first, h8mail's next."""
        sources: list[LeakSource] = []
        if self.xposedornot_api_key:
            sources.append(XposedOrNotLeakSource(XposedOrNotClient(self.xposedornot_api_key)))
        if any(self.h8mail.values()):
            sources.append(H8mailLeakSource(self.h8mail))
        return sources

    def configured(self) -> dict[str, Any]:
        return {"xposedornot": bool(self.xposedornot_api_key), "h8mail": {name: bool(self.h8mail.get(name)) for name in PROVIDER_KEYS}}


def load_keys(db: Session, decrypt: Callable[[str], str]) -> LeakSourceKeys:
    stored = get_platform_setting(db, LEAK_SOURCES_KEY, {})
    xposedornot = stored.get(XPOSEDORNOT_KEY)
    h8mail = stored.get("h8mail") if isinstance(stored.get("h8mail"), dict) else {}
    return LeakSourceKeys(
        decrypt(xposedornot) if isinstance(xposedornot, str) and xposedornot else None,
        {name: decrypt(value) for name, value in h8mail.items() if name in PROVIDER_KEYS and isinstance(value, str) and value},
    )


def save_keys(db: Session, changes: Mapping[str, str | None], encrypt: Callable[[str], str]) -> None:
    """Set the given keys: a value replaces the stored one, "" or None
    removes it, an absent name keeps it. Names: xposedornot_api_key and h8mail's."""
    stored = get_platform_setting(db, LEAK_SOURCES_KEY, {})
    for name in _RETIRED_KEYS:
        stored.pop(name, None)
    h8mail = dict(stored.get("h8mail") or {})
    for name, value in changes.items():
        target, key = (stored, XPOSEDORNOT_KEY) if name == XPOSEDORNOT_KEY else (h8mail, name)
        if name != XPOSEDORNOT_KEY and name not in PROVIDER_KEYS:
            raise ValueError(f"unknown leak provider key {name!r}")
        if value:
            target[key] = encrypt(value)
        else:
            target.pop(key, None)
    set_platform_setting(db, LEAK_SOURCES_KEY, {**stored, "h8mail": h8mail})
