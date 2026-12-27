"""
One driver per vendor: which commands of the closed list read a device's
identity, then its configuration, and in which order. The first ones tell the system; the next ones,
which depend on it, complete what is missing.

A command the account may not run, or the device does not know, costs a
field, never the reading.
"""
from __future__ import annotations

import logging
from typing import Protocol

from app.network_devices.commands import (
    COMMAND_SETS,
    FORTIOS_ENTER_GLOBAL,
    FORTIOS_LEAVE_GLOBAL,
    Platform,
)
from app.network_devices.configuration import Configuration, NotAConfiguration
from app.network_devices.domain import Vendor
from app.network_devices.identity import DeviceIdentity, details, identify

logger = logging.getLogger("v0cday.network_devices")

# What tells the system apart, before it is known.
_FIRST: dict[Vendor, tuple[str, ...]] = {
    Vendor.FORTINET: ("get system status",),
    Vendor.HPE_ARUBA: ("show version", "display version"),
    Vendor.CISCO: ("show version",),
    Vendor.SOPHOS: ("system diagnostics show version-info", "show system information"),
}

# field missing -> commands that may show it, in order.
_NEXT: dict[Platform, tuple[tuple[str, tuple[str, ...]], ...]] = {
    Platform.FORTIOS: (("uptime_seconds", ("get system performance status",)),),
    Platform.FORTISWITCH: (("uptime_seconds", ("get system performance status",)),),
    Platform.AOS_CX: (("serial_number", ("show system",)),),
    Platform.AOS_S: (
        ("serial_number", ("show system information", "show system-information", "show system")),
        ("model", ("show modules",)),
    ),
    Platform.ARUBAOS: (("serial_number", ("show inventory",)), ("hostname", ("show hostname",))),
    Platform.ARUBA_INSTANT: (("serial_number", ("show activate status",)),),
    Platform.COMWARE: (("serial_number", ("display device manuinfo",)),),
    Platform.CISCO_IOS: (("serial_number", ("show inventory",)),),
    Platform.CISCO_IOS_XE: (("serial_number", ("show inventory",)),),
    Platform.CISCO_NXOS: (("serial_number", ("show inventory",)),),
    Platform.CISCO_ASA: (("serial_number", ("show inventory",)),),
    Platform.SOPHOS_SFOS: (),
    Platform.SOPHOS_SWITCH: (),
}

# What shows the whole configuration. On FortiOS, what differs from the factory
# settings, as in its own backups: with the defaults it is ten times longer.
_CONFIGURATION: dict[Platform, str] = {
    Platform.FORTIOS: "show",
    Platform.FORTISWITCH: "show",
    Platform.AOS_CX: "show running-config",
    Platform.AOS_S: "show running-config",
    Platform.ARUBAOS: "show running-config",
    Platform.ARUBA_INSTANT: "show running-config",
    Platform.COMWARE: "display current-configuration",
    Platform.CISCO_IOS: "show running-config",
    Platform.CISCO_IOS_XE: "show running-config",
    Platform.CISCO_NXOS: "show running-config",
    Platform.CISCO_ASA: "show running-config",
    Platform.SOPHOS_SWITCH: "show current running-config",
}

_ALLOWED = frozenset(
    [c.text for commands in COMMAND_SETS.values() for c in commands.commands]
    + [text for commands in COMMAND_SETS.values() for text in commands.session]
    + [FORTIOS_ENTER_GLOBAL, FORTIOS_LEAVE_GLOBAL]
)


class Shell(Protocol):
    # The prompt the device shows now, and the name in it.
    prompt: str
    name: str | None

    def send(self, line: str) -> str: ...


def run(shell: Shell, command: str) -> str:
    """The only way a command reaches a device."""
    if command not in _ALLOWED:
        raise ValueError(f"'{command}' is not in the closed list of commands")
    return shell.send(command)


def read_identity(shell: Shell, declared: Vendor) -> DeviceIdentity | None:
    """What the device is, or None when it is no system known here. The
    declared vendor is tried first, not trusted: people pick the wrong one."""
    vendors = sorted(Vendor, key=lambda v: v is not declared)
    # Vendors share some of these commands: each is sent once.
    for command in dict.fromkeys(command for vendor in vendors for command in _FIRST[vendor]):
        identity = identify(run(shell, command))
        if identity is not None:
            return _complete(shell, identity)
    return None


def read_configuration(shell: Shell, platform: Platform) -> Configuration:
    """The configuration, its secrets masked. After :func:`read_identity`,
    which turned the pager off. Raises NotAConfiguration, or OSError."""
    if platform not in _CONFIGURATION:
        raise NotAConfiguration("a Sophos Firewall does not show it over SSH. Its API does, to a read-only account: "
                                "set the port of its web administration (4444) instead of 22")
    return Configuration.of(run(shell, _CONFIGURATION[platform]), platform)


def _complete(shell: Shell, identity: DeviceIdentity) -> DeviceIdentity:
    try:
        for command in COMMAND_SETS[identity.platform].session:
            run(shell, command)
        for field, commands in _NEXT[identity.platform]:
            for command in commands:
                if getattr(identity, field) is not None:
                    break
                output = _in_global(shell, command) if identity.platform is Platform.FORTIOS else run(shell, command)
                identity = identity.completed(**details(output))
    except OSError as exc:  # silent or gone: keep what is known
        logger.warning("Identity left incomplete: %s", exc)
    return identity.completed(hostname=shell.name)


def _in_global(shell: Shell, command: str) -> str:
    """With virtual domains, a FortiGate answers this only in its global part."""
    output = run(shell, command)
    if details(output)["uptime_seconds"] is not None:
        return output
    run(shell, FORTIOS_ENTER_GLOBAL)
    if "(global)" not in shell.prompt:  # no virtual domain, or an account bound to one
        return output
    try:
        return run(shell, command)
    finally:
        run(shell, FORTIOS_LEAVE_GLOBAL)
