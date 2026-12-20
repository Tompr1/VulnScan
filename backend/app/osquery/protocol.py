"""
What osquery's TLS remote API sends, read defensively: the body comes from
any device holding the client's secret, so every value is checked and cut
to the size of its column.

https://osquery.readthedocs.io/en/stable/deployment/remote/
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class HostFacts:
    """What a device tells about itself when it enrolls (host_details)."""

    hostname: str | None = None
    hardware_uuid: str | None = None
    hardware_serial: str | None = None
    platform: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    osquery_version: str | None = None

    @classmethod
    def of(cls, host_details: Any) -> HostFacts:
        details = host_details if isinstance(host_details, dict) else {}
        system = _table(details, "system_info")
        os_version = _table(details, "os_version")
        osquery = _table(details, "osquery_info")
        return cls(
            hostname=_text(system.get("hostname") or system.get("computer_name"), 255),
            hardware_uuid=_text(system.get("uuid"), 64),
            hardware_serial=_text(system.get("hardware_serial"), 255),
            platform=_text(os_version.get("platform") or details.get("platform_type"), 32),
            os_name=_text(os_version.get("name"), 128),
            os_version=_text(os_version.get("version"), 128),
            osquery_version=_text(osquery.get("version"), 32),
        )


def _table(details: dict, name: str) -> dict:
    value = details.get(name)
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int) -> str | None:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    text = "".join(ch for ch in str(value).strip() if ch.isprintable())
    return text[:limit] or None


def invalid(reason: str | None = None) -> dict[str, Any]:
    """The answer that makes osquery drop its node key and enroll again."""
    body: dict[str, Any] = {"node_invalid": True}
    if reason:
        body["error"] = reason
    return body
