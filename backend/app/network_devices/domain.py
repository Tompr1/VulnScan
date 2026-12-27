"""
Vocabulary of the network devices. No database and no network here.
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.scanner.target import InvalidTargetError, ScanTarget

DEFAULT_SSH_PORT = 22
# The host key of a device read over HTTPS: its certificate's fingerprint.
TLS_CERTIFICATE = "tls-certificate"


class Vendor(StrEnum):
    FORTINET = "fortinet"
    HPE_ARUBA = "hpe_aruba"
    CISCO = "cisco"
    SOPHOS = "sophos"

    @property
    def label(self) -> str:
        return {Vendor.FORTINET: "Fortinet", Vendor.HPE_ARUBA: "HPE Aruba", Vendor.CISCO: "Cisco",
                Vendor.SOPHOS: "Sophos"}[self]


class DeviceKind(StrEnum):
    FIREWALL = "firewall"
    SWITCH = "switch"
    ROUTER = "router"
    WIRELESS_CONTROLLER = "wireless_controller"
    ACCESS_POINT = "access_point"

    @property
    def label(self) -> str:
        return self.value.replace("_", " ").capitalize()


def uses_api(vendor: Vendor, kind: DeviceKind, port: int) -> bool:
    """Whether a device is read over HTTPS instead of SSH. A Sophos Firewall
    has both, and its SSH is always on port 22: exact version, but only for
    its "admin" account; its API: the configuration, for a read-only one."""
    return vendor is Vendor.SOPHOS and kind is DeviceKind.FIREWALL and port != DEFAULT_SSH_PORT


class Outcome(StrEnum):
    """How a connection test ended."""

    CONNECTED = "connected"
    # The two outcomes where nobody signed in: the key is to be approved first.
    HOST_KEY_UNKNOWN = "host_key_unknown"
    HOST_KEY_CHANGED = "host_key_changed"
    UNREACHABLE = "unreachable"
    NOT_SSH = "not_ssh"  # or not the HTTPS API expected there
    AUTH_FAILED = "auth_failed"
    SESSION_REFUSED = "session_refused"
    CREDENTIAL_UNUSABLE = "credential_unusable"
    OUT_OF_SCOPE = "out_of_scope"
    # Set by the platform: no probe took the test, or it never reported.
    NO_ANSWER = "no_answer"
    ERROR = "error"

    @property
    def awaits_approval(self) -> bool:
        return self in (Outcome.HOST_KEY_UNKNOWN, Outcome.HOST_KEY_CHANGED)


_KEY_TYPE = re.compile(r"^[a-z0-9][a-z0-9@.\-]{1,63}$")
_FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


@dataclass(frozen=True)
class HostKey:
    """An SSH host key as OpenSSH shows it: its type and SHA-256 fingerprint.
    For HTTPS, the certificate's."""

    type: str
    fingerprint: str

    def __post_init__(self) -> None:
        if not _KEY_TYPE.match(self.type) or not _FINGERPRINT.match(self.fingerprint):
            raise ValueError("not an SSH host key fingerprint")

    @classmethod
    def of(cls, key_type: str, blob: bytes) -> HostKey:
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        return cls(key_type, f"SHA256:{digest}")

    @classmethod
    def from_dict(cls, data: Any) -> HostKey | None:
        if data is None:
            return None
        if not isinstance(data, dict):
            raise ValueError("a host key is an object")
        return cls(str(data.get("type", "")), str(data.get("fingerprint", "")))

    def to_dict(self) -> dict[str, str]:
        return {"type": self.type, "fingerprint": self.fingerprint}


def device_host(target: str) -> str:
    """The single host a target designates. Raises
    :class:`InvalidTargetError` for a range or a list: a device is one
    machine, with its own credential and host key."""
    text = (target or "").strip()
    has_scheme = text.lower().startswith(("http://", "https://"))
    if "," in text or any(c.isspace() for c in text) or ("/" in text and not has_scheme):
        raise InvalidTargetError(f"'{text}' is not a single machine")
    if not has_scheme and text.count(":") > 1 and not text.startswith("["):
        return text  # a bare IPv6 address
    return ScanTarget.parse(text).host
