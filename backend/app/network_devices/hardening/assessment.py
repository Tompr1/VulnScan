"""The rules of a system, on a configuration. Pure."""
from __future__ import annotations

from app.network_devices.commands import Platform
from app.network_devices.domain import Vendor
from app.network_devices.hardening import aruba, cisco, fortinet, sophos
from app.network_devices.hardening.model import Assessment, Checked, Rule
from app.network_devices.hardening.reading import ArubaConfig, AsaConfig, CiscoConfig, FortinetConfig, LineConfig, SophosConfig

RULES: dict[Platform, tuple[Rule, ...]] = {
    Platform.FORTIOS: fortinet.FORTIOS_RULES,
    Platform.FORTISWITCH: fortinet.FORTISWITCH_RULES,
    Platform.AOS_CX: aruba.AOS_CX_RULES,
    Platform.AOS_S: aruba.AOS_S_RULES,
    Platform.ARUBAOS: aruba.ARUBAOS_RULES,
    Platform.ARUBA_INSTANT: aruba.ARUBA_INSTANT_RULES,
    Platform.COMWARE: aruba.COMWARE_RULES,
    Platform.CISCO_IOS: cisco.IOS_RULES,
    Platform.CISCO_IOS_XE: cisco.IOS_XE_RULES,
    Platform.CISCO_NXOS: cisco.NXOS_RULES,
    Platform.CISCO_ASA: cisco.ASA_RULES,
    Platform.SOPHOS_SFOS: sophos.SFOS_RULES,
    Platform.SOPHOS_SWITCH: sophos.SWITCH_RULES,
}


def assess(text: str, platform: Platform, version: str) -> Assessment:
    """``text``: a masked configuration; ``version``: the one it ran with."""
    config = _read(text, platform, version)
    return Assessment(tuple(Checked(rule, rule.check(config)) for rule in RULES[platform]))


def _read(text: str, platform: Platform, version: str) -> FortinetConfig | SophosConfig | LineConfig:
    if platform.vendor is Vendor.FORTINET:
        return FortinetConfig(text)
    if platform is Platform.SOPHOS_SFOS:
        return SophosConfig(text)
    if platform is Platform.SOPHOS_SWITCH:
        return LineConfig(text, version)
    if platform is Platform.CISCO_ASA:
        return AsaConfig(text, version)
    return (CiscoConfig if platform.vendor is Vendor.CISCO else ArubaConfig)(text, version)
