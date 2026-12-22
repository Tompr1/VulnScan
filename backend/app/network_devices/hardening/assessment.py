"""The rules of a system, on a configuration. Pure."""
from __future__ import annotations

from app.network_devices.commands import Platform
from app.network_devices.domain import Vendor
from app.network_devices.hardening import aruba, fortinet
from app.network_devices.hardening.model import Assessment, Checked, Rule
from app.network_devices.hardening.reading import ArubaConfig, FortinetConfig

RULES: dict[Platform, tuple[Rule, ...]] = {
    Platform.FORTIOS: fortinet.FORTIOS_RULES,
    Platform.FORTISWITCH: fortinet.FORTISWITCH_RULES,
    Platform.AOS_CX: aruba.AOS_CX_RULES,
    Platform.AOS_S: aruba.AOS_S_RULES,
    Platform.ARUBAOS: aruba.ARUBAOS_RULES,
    Platform.ARUBA_INSTANT: aruba.ARUBA_INSTANT_RULES,
    Platform.COMWARE: aruba.COMWARE_RULES,
}


def assess(text: str, platform: Platform, version: str) -> Assessment:
    """``text``: a masked configuration; ``version``: the one it ran with."""
    config = FortinetConfig(text) if platform.vendor is Vendor.FORTINET else ArubaConfig(text, version)
    return Assessment(tuple(Checked(rule, rule.check(config)) for rule in RULES[platform]))
