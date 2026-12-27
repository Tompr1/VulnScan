"""
What the platform and a probe exchange about a connection test, as plain
JSON documents. No database here: the probe imports this module.

    platform -> probe   DeviceCheckAssignment   host, port, vendor, approved host key, credential, allowlist,
                                                    whether to read the configuration
    probe -> platform   DeviceCheckReport       outcome, host key seen, SSH banner, what the device is,
                                                    its configuration without its secrets

The credential travels IN CLEAR (encrypted, authenticated channel only), and
only once people approved the device's host key: without one there is nobody
to sign in to.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any

from app.network_devices.configuration import Configuration
from app.network_devices.domain import HostKey, Outcome, Vendor
from app.network_devices.identity import DeviceIdentity
from app.scanner.resources import ScanCredential

KIND = "device_check"
MAX_TEXT = 500


def clean_text(value: Any, limit: int = MAX_TEXT) -> str | None:
    """Text coming from a device or a probe: printable, cut to size."""
    if value is None:
        return None
    return "".join(c for c in str(value)[:limit] if c.isprintable()).strip() or None


@dataclass(frozen=True)
class DeviceCheckAssignment:
    check_id: int
    workspace_id: int
    host: str
    port: int
    allowlist: str | None
    host_key: HostKey | None = None
    credential: ScanCredential | None = None
    # Declared by people. None (an older platform): sign in, read nothing.
    vendor: Vendor | None = None
    # Off unless the client's administrators turned it on. Older probes ignore it.
    read_configuration: bool = False
    # Over HTTPS instead of SSH. Older probes ignore it, and find no SSH there.
    api: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": KIND,
            "check_id": self.check_id,
            "workspace_id": self.workspace_id,
            "host": self.host,
            "port": self.port,
            "allowlist": self.allowlist,
            "host_key": self.host_key.to_dict() if self.host_key else None,
            "credential": asdict(self.credential) if self.credential else None,
            "vendor": self.vendor.value if self.vendor else None,
            "read_configuration": self.read_configuration,
            "api": self.api,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeviceCheckAssignment:
        credential = data.get("credential")
        return cls(
            check_id=int(data["check_id"]),
            workspace_id=int(data["workspace_id"]),
            host=str(data["host"]),
            port=int(data["port"]),
            allowlist=data.get("allowlist"),
            host_key=HostKey.from_dict(data.get("host_key")),
            credential=ScanCredential(**credential) if credential else None,
            vendor=Vendor(data["vendor"]) if data.get("vendor") else None,
            read_configuration=data.get("read_configuration") is True,
            api=data.get("api") is True,
        )


@dataclass(frozen=True)
class DeviceCheckReport:
    check_id: int
    outcome: Outcome
    detail: str | None = None
    host_key: HostKey | None = None
    # What the SSH server says it is ("SSH-2.0-…"), before any sign-in.
    server_banner: str | None = None
    identity: DeviceIdentity | None = None
    configuration: Configuration | None = None
    configuration_problem: str | None = None  # why it was asked for and is not there

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": KIND,
            "check_id": self.check_id,
            "outcome": self.outcome.value,
            "detail": self.detail,
            "host_key": self.host_key.to_dict() if self.host_key else None,
            "server_banner": self.server_banner,
            "identity": self.identity.to_dict() if self.identity else None,
            "configuration": self.configuration.to_dict() if self.configuration else None,
            "configuration_problem": self.configuration_problem,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeviceCheckReport:
        """Raises ValueError, KeyError or TypeError for an unreadable report."""
        return cls(
            check_id=int(data["check_id"]),
            outcome=Outcome(data["outcome"]),
            detail=clean_text(data.get("detail")),
            host_key=HostKey.from_dict(data.get("host_key")),
            server_banner=clean_text(data.get("server_banner"), 255),
            identity=DeviceIdentity.from_dict(data.get("identity")),
            configuration=Configuration.from_dict(data.get("configuration")),
            configuration_problem=clean_text(data.get("configuration_problem")),
        )
