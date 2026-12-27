"""
What a network device says it is: operating system, version, model, serial
number, name, uptime. Pure: reads texts, talks to nobody.

Each parser takes what it finds and leaves the rest empty: accounts, models
and releases do not all show the same fields.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from app.network_devices.commands import Platform

_TEXT_FIELDS = {"version": 64, "build": 64, "model": 128, "serial_number": 64, "hostname": 255}


@dataclass(frozen=True)
class DeviceIdentity:
    platform: Platform
    version: str
    build: str | None = None
    model: str | None = None
    serial_number: str | None = None
    hostname: str | None = None
    uptime_seconds: int | None = None

    def completed(self, **found: Any) -> DeviceIdentity:
        """With the fields found since; one already known is kept."""
        return replace(self, **{k: v for k, v in found.items() if v is not None and getattr(self, k) is None})

    def to_dict(self) -> dict[str, Any]:
        return {"platform": self.platform.value, "uptime_seconds": self.uptime_seconds,
                **{name: getattr(self, name) for name in _TEXT_FIELDS}}

    @classmethod
    def from_dict(cls, data: Any) -> DeviceIdentity | None:
        """Comes from a probe, which read it on a device: checked and cut to
        size. Raises ValueError, KeyError or TypeError."""
        if data is None:
            return None
        if not isinstance(data, Mapping):
            raise ValueError("an identity is an object")
        texts = {name: _text(data.get(name), limit) for name, limit in _TEXT_FIELDS.items()}
        if texts["version"] is None:
            raise ValueError("an identity has a version")
        uptime = data.get("uptime_seconds")
        if uptime is not None and not 0 <= int(uptime) < 2**31:
            raise ValueError("uptime out of range")
        return cls(Platform(data["platform"]), uptime_seconds=None if uptime is None else int(uptime), **texts)


def _text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    return "".join(c for c in str(value)[:limit] if c.isprintable()).strip() or None


def _find(pattern: str, text: str) -> str | None:
    found = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
    return (found[1].strip() or None) if found else None


_UNITS = {"year": 365 * 86400, "week": 7 * 86400, "day": 86400, "hour": 3600, "min": 60, "sec": 1}


def uptime_seconds(text: str | None) -> int | None:
    """"12 days, 1 hours, 30 minutes" in seconds."""
    parts = re.findall(r"(\d+)\s*(year|week|day|hour|min|sec)", text or "", re.IGNORECASE)
    if not parts:
        return 0 if text and "under a minute" in text else None
    return sum(int(number) * _UNITS[unit.lower()] for number, unit in parts)


# ── The first command: which system is it? ──────────────────────────────────

def identify(output: str) -> DeviceIdentity | None:
    """From the first commands of app.network_devices.drivers."""
    for reader in (_fortinet, _aos_cx, _wireless, _aos_s, _comware, _cisco_ios, _cisco_nxos, _cisco_asa, _sophos_sfos,
                   _sophos_switch):
        identity = reader(output)
        if identity is not None:
            return identity
    return None


def _fortinet(output: str) -> DeviceIdentity | None:
    # Version: FortiGate-60F v7.4.8,build2795,250523 (GA.M)
    found = re.search(r"^Version:\s*(Forti(?:Gate|WiFi|GateRugged|WiFiRugged|Switch\w*)\S*)\s+v(\d[\d.]*)(?:,\s*build(\d+))?",
                      output, re.MULTILINE)
    if found is None:
        return None
    model, version, build = found.groups()
    return DeviceIdentity(
        Platform.FORTISWITCH if model.startswith("FortiSwitch") else Platform.FORTIOS, version, build, model,
        _find(r"^Serial-Number:[ \t]*(\S+)", output), _find(r"^Hostname:[ \t]*(\S+)", output),
    )


def _aos_cx(output: str) -> DeviceIdentity | None:
    if not re.search(r"^\s*(?:ArubaOS|AOS)-CX\s*$", output, re.MULTILINE):
        return None
    version = _find(r"^\s*Version\s*:[ \t]*(\S+)", output)
    return DeviceIdentity(Platform.AOS_CX, version) if version else None


def _wireless(output: str) -> DeviceIdentity | None:
    # ArubaOS (MODEL: 515), Version 8.10.0.6 LSR — controllers and access points alike.
    found = re.search(r"\(MODEL:\s*([^)]+?)\s*\),\s*Version\s+(\d\S*)", output)
    if found is None:
        return None
    access_point = re.search(r"^\s*AP uptime is", output, re.MULTILINE)
    return DeviceIdentity(
        Platform.ARUBA_INSTANT if access_point else Platform.ARUBAOS, found[2], _find(r"\(build (\d+)\)", output), found[1],
        uptime_seconds=uptime_seconds(_find(r"^\s*(?:AP|Switch|Controller) uptime is (.+)$", output)),
    )


def _aos_s(output: str) -> DeviceIdentity | None:
    # Image stamp: <path, maybe wrapped>, a date, then the version alone on its line.
    found = re.search(r"Image stamp:.*?^\s*([A-Z]{1,2}\.\d+\.\d+(?:\.\d+)?\w*)\s*$", output, re.MULTILINE | re.DOTALL)
    return DeviceIdentity(Platform.AOS_S, found[1]) if found else None


def _comware(output: str) -> DeviceIdentity | None:
    # HPE Comware Software, Version 7.1.070, Release 3507P02
    found = re.search(r"Comware (?:Platform )?Software,\s*Version\s+([\d.]+)(?:,\s*(\w+ \w+))?", output, re.IGNORECASE)
    if found is None:
        return None
    model, uptime = None, None
    up = re.search(r"^\s*(.+?) uptime is (.+)$", output, re.MULTILINE)
    if up:
        model, uptime = up[1], uptime_seconds(up[2])
    return DeviceIdentity(Platform.COMWARE, found[1], found[2], model, uptime_seconds=uptime)


def _cisco_ios(output: str) -> DeviceIdentity | None:
    """IOS and IOS XE. Not IOS XR, another system."""
    # Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)
    found = _find(r"^(?:Cisco IOS Software|IOS \(tm\)).*?\bVersion ([^\s,]+)", output)
    xe = _find(r"^Cisco IOS[ -]XE Software, Version ([^\s,]+)", output)
    if not (found or xe):
        return None
    is_xe = xe or re.search(r"\bIOS[ -]XE\b", output, re.IGNORECASE)
    version = xe or found
    if is_xe:  # 17.09.04a and 03.06.05.E, which NVD and Cisco also write 17.9.4a and 3.6.5E
        version = re.sub(r"\b0+(?=\d)", "", re.sub(r"\.(?=[A-Za-z])", "", version))
    up = re.search(r"^(\S+) uptime is (.+)$", output, re.MULTILINE)
    return DeviceIdentity(
        Platform.CISCO_IOS_XE if is_xe else Platform.CISCO_IOS, version,
        # cisco C9200L-24P-4G (ARM64) processor with …
        model=_find(r"^cisco (\S+) \([^)\n]*\)(?: processor| with)", output),
        serial_number=_find(r"^System serial number\s*:[ \t]*(\S+)", output) or _find(r"^Processor board ID (\S+)", output),
        hostname=up[1] if up else None, uptime_seconds=uptime_seconds(up[2]) if up else None,
    )


def _cisco_nxos(output: str) -> DeviceIdentity | None:
    # "NXOS: version 10.4(5) [Maintenance Release]", "system: version 7.3(13)N1(1)" before Nexus 9000.
    version = _find(r"^\s*(?:NXOS|system):\s+version (\S+)", output)
    if version is None or "Nexus Operating System" not in output:
        return None
    return DeviceIdentity(
        Platform.CISCO_NXOS, version, model=_find(r"^\s*cisco (Nexus.*?) Chassis\b", output),
        serial_number=_find(r"^\s*Processor Board ID (\S+)", output), hostname=_find(r"^\s*Device name:[ \t]*(\S+)", output),
        uptime_seconds=uptime_seconds(_find(r"^\s*Kernel uptime is (.+)$", output)),
    )


def _cisco_asa(output: str) -> DeviceIdentity | None:
    version = _find(r"^Cisco Adaptive Security Appliance Software Version (\S+)", output)
    if version is None or "Threat Defense" in output:  # Firepower shows the ASA it is made from
        return None
    up = re.search(r"^(\S+) up (\d.*)$", output, re.MULTILINE)
    return DeviceIdentity(
        Platform.CISCO_ASA, version, model=_find(r"^Hardware:\s+([^\s,]+)", output),
        serial_number=_find(r"^Serial Number:[ \t]*(\S+)", output),
        hostname=up[1] if up else None, uptime_seconds=uptime_seconds(up[2]) if up else None,
    )


def _sophos_sfos(output: str) -> DeviceIdentity | None:
    # Firmware Version: SFOS 21.0.1 MR-1-Build277. The third number is the maintenance release's.
    found = re.search(r"^\s*Firmware Version\s*:?\s*SFOS\s+(\d+\.\d+(?:\.\d+)?)(?:[ -]+(?:GA|MR)[\w-]*?-Build ?(\w+))?",
                      output, re.MULTILINE | re.IGNORECASE)
    if found is None:
        return None
    # Sophos also fixes vulnerabilities between two versions, by hotfix.
    hotfix = _find(r"^\s*Hot ?fix tag\s*:[ \t]*(HF[\w.]+)", output)
    return DeviceIdentity(
        Platform.SOPHOS_SFOS, found[1], ", ".join(filter(None, (found[2], hotfix and f"hotfix {hotfix}"))) or None,
        _find(r"^\s*(?:Appliance )?Model\s*:[ \t]*(\S+)", output), _find(r"^\s*Serial Number\s*:[ \t]*(\S+)", output),
    )


def _sophos_switch(output: str) -> DeviceIdentity | None:
    """``show system information``. Sophos documents the command, not what it
    shows: only the labels are looked for, wherever they are."""
    model = _find(r"\b(CS\d{3}-\d+\w*)", output)
    if model is None and not re.search(r"\bsophos\b", output, re.IGNORECASE):
        return None
    version = _find(r"^\s*(?:Firmware|Software)(?: Version)?\s*[:=][ \t]*v?(\d+(?:\.\d+)+)", output)
    if version is None:
        return None
    return DeviceIdentity(
        Platform.SOPHOS_SWITCH, version, model=model,
        serial_number=_find(r"^\s*(?:Hardware |System |Device )?Serial (?:Number|No\.?)\s*[:=][ \t]*(\S+)", output),
        hostname=_find(r"^\s*(?:System|Switch|Device) Name\s*[:=][ \t]*(\S.*?)[ \t]*$", output),
        uptime_seconds=uptime_seconds(_find(r"^\s*(?:System )?Up ?Time\s*[:=][ \t]*(.+)$", output)),
    )


# ── The next commands: what is still missing ────────────────────────────────

def details(output: str) -> dict[str, Any]:
    """The fields any of the detail commands may show, whatever the system.
    Their labels do not overlap; see app.network_devices.drivers."""
    return {
        # AOS-CX "show system" | AOS-S "show system information" | ArubaOS "show hostname"
        "hostname": _find(r"^\s*(?:Hostname|System Name)\s*:[ \t]*(\S.*?)\s*$", output) or _find(r"^\s*Hostname is (\S+)", output),
        # AOS-CX | AOS-S "show modules" | ArubaOS "show inventory" | Comware "display device manuinfo"
        "model": (_find(r"^\s*Product Name\s*:[ \t]*(\S.*?)\s*$", output)
                  or _squeezed(_find(r"^\s*Chassis:[ \t]*(\S.*?)\s+Serial Number:", output))
                  or _find(r"^\s*SC Model#\s*:[ \t]*(\S+)", output)
                  or _find(r"^\s*DEVICE_NAME\s*:[ \t]*(\S.*?)\s*$", output)),
        # The first one: that of the chassis, or of the stack's first member.
        "serial_number": _find(r"(?:Chassis Serial Nbr|Serial Number|System Serial#|DEVICE_SERIAL_NUMBER)"
                               r"[ \t]*:[ \t]*([^\s:]+)", output)
                         or _find(r"^PID:.*\bSN:[ \t]*(\S+)", output),  # Cisco "show inventory"
        # FortiOS "get system performance status" | AOS-CX, AOS-S (its line goes on with the memory)
        "uptime_seconds": uptime_seconds(_find(r"^\s*Up ?Time\s*:[ \t]*(.+?)(?:\s+Memory\b.*)?$", output)),
    }


def _squeezed(text: str | None) -> str | None:
    return re.sub(r"\s+", " ", text) if text else None
