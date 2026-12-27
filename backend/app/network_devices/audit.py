"""
What is known of the operating system a network device runs: published CVEs
(NVD), those attackers already use (CISA KEV), and the end of its support;
and the gaps in its configuration, when administrators have it read.

Reads what the device said the last time (app.network_devices.checks) and
talks to no device. Findings are read by everyone and may reach the AI: they
say which gap, never where; the page of the device names the places, for
administrators only. What could not be checked is said in a finding of its
own: a silent gap would read as "nothing to report".
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timezone

from sqlalchemy.orm import Session

from app.cve.cpe import Cpe
from app.db import models
from app.inventory.audit.base import ReferenceData
from app.inventory.audit.cves import KnownVulnerability, summarize
from app.inventory.audit.lifecycle import CatalogUnavailableError, SupportCycle
from app.inventory.audit.vendor_calendar import SOPHOS_CALENDAR, SOPHOS_FIREWALL, SOPHOS_SWITCH
from app.inventory.audit.rules import cve_severity, exploited_first
from app.network_devices import configurations
from app.network_devices.commands import Platform
from app.network_devices.hardening.model import Assessment, Checked, Status, by_severity, grade
from app.network_devices.versions import (
    VersionKey, cisco_key, is_affected, possible_keys, sophos_names, version_key,
)
from app.scanner.context import stable_fingerprint
from app.scanner.plugins.base import Finding

PLUGIN_PREFIX = "network_device."
# Replacing the release of a firewall is planned months ahead.
SUPPORT_WARNING_DAYS = 180
MAX_LISTED = 15


@dataclass(frozen=True)
class Product:
    """A system as NVD and endoflife.date name it."""

    title: str
    cpes: tuple[tuple[str, str], ...] = ()  # (vendor, product); none: NVD does not follow it by version
    lifecycle: str | None = None  # product of app.inventory.audit.vendor_calendar; None: it has none
    key_of: Callable[[str | None], VersionKey | None] = version_key  # how it numbers its releases
    names: Callable[[Cpe, VersionKey], bool] | None = None  # how NVD names one release, when not by its number
    note: str = ""  # what the version alone does not say

    @property
    def follows_every_release(self) -> bool:
        return self.lifecycle in (SOPHOS_FIREWALL, SOPHOS_SWITCH)

    @property
    def calendar(self) -> tuple[str, str]:
        """Who publishes its end of support, and where."""
        if self.follows_every_release:
            return "Sophos's retirement calendar", SOPHOS_CALENDAR
        return "endoflife.date", f"https://endoflife.date/{self.lifecycle}"


# Checked against NVD (December 2026). HPE Aruba's products are filed under
# several vendors, according to the year of the CVE.
_ARUBAOS = Product("ArubaOS", (("arubanetworks", "arubaos"), ("hp", "arubaos"), ("hpe", "arubaos")))
PRODUCTS: dict[Platform, Product] = {
    Platform.FORTIOS: Product("FortiOS", (("fortinet", "fortios"),), "fortios"),
    Platform.FORTISWITCH: Product("FortiSwitchOS", (("fortinet", "fortiswitch"), ("fortinet", "fortiswitchos"))),
    Platform.AOS_CX: Product("AOS-CX", (("hpe", "arubaos-cx"), ("arubanetworks", "arubaos-cx"), ("arubanetworks", "aos-cx"))),
    Platform.AOS_S: Product("AOS-S", (("hpe", "arubaos-switch"), ("arubanetworks", "arubaos-switch"))),
    Platform.ARUBAOS: _ARUBAOS,
    Platform.ARUBA_INSTANT: Product("Aruba Instant", (("arubanetworks", "instant"), ("arubanetworks", "aruba_instant"),
                                                      ("hp", "instantos"), ("hpe", "instantos"))),
    # NVD files Comware's CVEs under each switch model, without its releases.
    Platform.COMWARE: Product("Comware"),
    Platform.CISCO_IOS: Product("Cisco IOS", (("cisco", "ios"),), key_of=cisco_key),
    Platform.CISCO_IOS_XE: Product("Cisco IOS XE", (("cisco", "ios_xe"),), "cisco-ios-xe", cisco_key),
    Platform.CISCO_NXOS: Product("Cisco NX-OS", (("cisco", "nx-os"),), key_of=cisco_key),
    Platform.CISCO_ASA: Product("Cisco ASA", (("cisco", "adaptive_security_appliance_software"),
                                              ("cisco", "adaptive_security_appliance")), key_of=cisco_key),
    Platform.SOPHOS_SFOS: Product(
        "Sophos Firewall", (("sophos", "sfos"), ("sophos", "firewall_firmware"), ("sophos", "xg_firewall_firmware"),
                            ("sophos", "firewall")), SOPHOS_FIREWALL, names=sophos_names,
        note="Sophos also fixes vulnerabilities by hotfix, without a new version: the hotfix installed, shown next to the "
             "version when it could be read, may already fix some of these. Compare it with Sophos's advisories."),
    # NVD holds no CVE of these switches.
    Platform.SOPHOS_SWITCH: Product("Sophos Switch", lifecycle=SOPHOS_SWITCH),
}


def product_of(platform: Platform, version: str) -> Product:
    key = version_key(version)
    if platform is Platform.ARUBA_INSTANT and key and key[0] >= 10:
        return _ARUBAOS  # access points run ArubaOS itself since version 10
    return PRODUCTS[platform]


@dataclass(frozen=True)
class ReadDevice:
    target: str
    platform: Platform
    version: str
    read_at: datetime
    build: str | None = None
    model: str | None = None
    serial_number: str | None = None
    hostname: str | None = None
    # When administrators have the configuration read: its assessment, or why there is none.
    configuration: Assessment | None = None
    configuration_read_at: datetime | None = None
    configuration_problem: str | None = None

    @property
    def installed(self) -> str:
        return f"{product_of(self.platform, self.version).title} {self.version}"


class DeviceNotRead(ValueError):
    pass


class NetworkDeviceAudit:
    def __init__(
        self,
        session_factory: Callable[[], Session],
        reference: Callable[[], ReferenceData],  # read again for every audit
        today: Callable[[], date] = lambda: datetime.now(timezone.utc).date(),
    ) -> None:
        self._session_factory = session_factory
        self._reference = reference
        self._today = today

    def run(self, workspace_id: int, device_id: int) -> list[Finding]:
        """Raises :class:`DeviceNotRead` when there is nothing to audit."""
        return audit(self._load(workspace_id, device_id), self._reference(), self._today())

    def _load(self, workspace_id: int, device_id: int) -> ReadDevice:
        with self._session_factory() as db:
            row = (
                db.query(models.NetworkDeviceIdentity, models.AssetTarget.target, models.NetworkDevice)
                .join(models.NetworkDevice, models.NetworkDevice.id == models.NetworkDeviceIdentity.device_id)
                .join(models.AssetTarget, models.AssetTarget.id == models.NetworkDevice.target_id)
                .filter(models.NetworkDevice.workspace_id == workspace_id, models.NetworkDevice.id == device_id)
                .first()
            )
            if row is None:
                raise DeviceNotRead("The version of this network device is not known: read the device first, "
                                    "from the page of its target")
            identity, target, declared = row
            return ReadDevice(target, Platform(identity.platform), identity.version, _utc(identity.read_at), identity.build,
                              identity.model, identity.serial_number, identity.hostname, *_assessed(db, declared))


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _assessed(db: Session, device: models.NetworkDevice) -> tuple[Assessment | None, datetime | None, str | None]:
    """The last configuration's assessment, its score kept for the pages."""
    if not device.read_configuration:
        return None, None, None
    last = next(iter(configurations.kept(db, device)), None)
    if last is None:
        return None, None, "The configuration was not read: it was not checked. The page of the device says why."
    try:
        assessment = configurations.assess_kept(last)
    except configurations.UnreadableConfiguration as exc:
        return None, None, f"{exc}. Read the device again."
    last.score, last.gap_count = assessment.score, len(assessment.having(Status.FAILED))
    db.commit()
    return assessment, _utc(last.last_read_at), None


def audit(device: ReadDevice, reference: ReferenceData, today: date) -> list[Finding]:
    product = product_of(device.platform, device.version)
    # Several when the device only gave its release line.
    keys = possible_keys(device.version, product.key_of) if product.names else [k for k in [product.key_of(device.version)] if k]
    findings, gaps = [_identified(device)], []

    if not keys:
        gaps.append(f"The version '{device.version}' cannot be compared with published ones: "
                    "neither its CVEs nor its support were checked.")
    else:
        if product.cpes:
            vulnerabilities, possible = _sorted_out(product, keys, reference)
            if vulnerabilities:
                findings.append(_vulnerable(device, product, vulnerabilities))
            if possible:
                findings.append(_to_confirm(device, product, possible))
            gaps += reference.notes
        else:
            gaps.append(f"NVD does not list the {product.title} releases each CVE affects: its CVEs were not checked. "
                        "See the vendor's security bulletins.")
        if product.lifecycle:
            try:
                cycles = reference.lifecycle.cycles(product.lifecycle)
                if len(keys) == 1:
                    support = list(_support(device, product, keys[0], cycles, today))
                    findings += support
                    # Sophos lists every release: one it does not list has no known date.
                    if product.follows_every_release and not support and not any(
                            _line(keys[0], c) == version_key(c.name) for c in cycles):
                        gaps.append(f"Sophos's retirement calendar does not list {device.installed}: check its end of support there.")
                else:
                    findings += _line_support(device, product, keys, cycles, today)
            except CatalogUnavailableError:
                gaps.append(f"{product.calendar[0]} could not be read: the end of support was not checked.")
        else:
            gaps.append(f"No public source gives the end of support of {product.title}: check it with the vendor.")
    if device.configuration_problem:
        gaps.append(device.configuration_problem)
    if device.configuration is not None:
        findings += [_configuration_gap(device, c) for c in by_severity(device.configuration.having(Status.FAILED))]
        gaps += _not_assessed(device)
    if gaps:
        findings.append(_incomplete(device, gaps))
    return findings


def known_vulnerabilities(product: Product, installed: VersionKey, reference: ReferenceData) -> list[KnownVulnerability]:
    """The CVEs of this version, most urgent first."""
    keys = {Cpe("o", vendor, name).product_key for vendor, name in product.cpes}
    found = []
    for record in reference.cves.records_for(keys):
        match = next((m for m in record.matches if m.cpe.product_key in keys and is_affected(m, installed, product.key_of, product.names)), None)
        if match is not None:
            found.append(KnownVulnerability(record, match, reference.kev.get(record.cve_id)))
    return sorted(found, key=lambda v: v.urgency)


def _sorted_out(product: Product, keys: Sequence[VersionKey],
                reference: ReferenceData) -> tuple[list[KnownVulnerability], list[KnownVulnerability]]:
    """The CVEs of every version it may be, and those of some only."""
    found = [{v.cve_id: v for v in known_vulnerabilities(product, key, reference)} for key in keys]
    every = {cve: v for one in found for cve, v in one.items()}
    certain = [v for cve, v in every.items() if all(cve in one for one in found)]
    possible = [v for cve, v in every.items() if not all(cve in one for one in found)]
    return sorted(certain, key=lambda v: v.urgency), sorted(possible, key=lambda v: v.urgency)


def fixed_in(vulnerabilities: Sequence[KnownVulnerability], product: Product) -> str | None:
    """The version fixing every one of them; None when NVD does not give
    the fix of one (it may only give the last version affected)."""
    fixes = [v.match.versions.end_excluding for v in vulnerabilities]
    return max(fixes, key=product.key_of) if fixes and all(fixes) else None


# ── Findings ────────────────────────────────────────────────────────────────

def _finding(device: ReadDevice, rule: str, subject: str, title: str, severity: str, description: str, remediation: str,
             evidence: Sequence[tuple[str, str | None]] = (), **more) -> Finding:
    lines = [("Device", device.hostname or device.target), ("Model", device.model), ("Serial number", device.serial_number),
             ("Installed", device.installed + (f" (build {device.build})" if device.build else "")),
             ("Read on", device.read_at.isoformat(timespec="minutes")), *evidence]
    return Finding(
        plugin_id=PLUGIN_PREFIX + rule, title=title, severity=severity, description=description, remediation=remediation,
        evidence="\n".join(f"{label}: {value}" for label, value in lines if value),
        # No version in it: the same issue from one scan to the next.
        fingerprint=stable_fingerprint("network_device", rule, device.target, subject),
        affected=device.target, **more,
    )


def _identified(device: ReadDevice) -> Finding:
    score = device.configuration.score if device.configuration else None
    return _finding(device, "identity", "identity", f"Network device running {device.installed}", "info",
                    f"The device said it runs {device.installed}.", "",
                    (("Configuration score", f"{grade(score)} ({score}/100)" if score is not None else None),))


def _configuration_gap(device: ReadDevice, checked: Checked) -> Finding:
    rule, count = checked.rule, len(checked.answer.places)
    return _finding(
        device, f"config.{rule.id}", rule.id, rule.gap, rule.severity, f"{rule.why}\n\nExpected: {rule.name}.", rule.fix,
        (("Configuration read on", device.configuration_read_at.isoformat(timespec="minutes")),
         ("Places concerned", f"{count} (named on the page of the device, for administrators)" if count > 1 else None)),
        confidence=0.9,
    )


def _not_assessed(device: ReadDevice) -> list[str]:
    notes = [f"Configuration, '{c.rule.name}': {c.answer.reason}." for c in device.configuration.having(Status.UNKNOWN)]
    if device.configuration.score is None:
        notes.append("Too few points of the configuration could be checked to give it a score.")
    if device.configuration_read_at < device.read_at:
        notes.append(f"The configuration could not be read the last time: the one checked is from "
                     f"{device.configuration_read_at.date().isoformat()}.")
    return notes


def _vulnerable(device: ReadDevice, product: Product, vulnerabilities: Sequence[KnownVulnerability]) -> Finding:
    count, exploited = len(vulnerabilities), [v for v in vulnerabilities if v.kev is not None]
    title = f"{device.installed} has {count} known {'vulnerability' if count == 1 else 'vulnerabilities'}"
    if exploited:
        title += f", {len(exploited)} actively exploited"
    scores = [v.record.cvss for v in vulnerabilities if v.record.cvss is not None]
    highest, fix = max(scores, default=None), fixed_in(vulnerabilities, product)
    action = (f"Update {product.title} to {fix} or later." if fix else
              f"Update {product.title} to the latest release the vendor recommends for this model "
              "(each CVE names its fixed release).")
    return _finding(
        device, "os_vulnerable",
        # Becoming actively exploited is a new issue.
        product.title + (":kev" if exploited else ""),
        title, cve_severity(highest, bool(exploited)),
        "\n".join([
            f"{device.installed} is affected by:", *summarize(vulnerabilities, MAX_LISTED), "",
            "Found from the version alone: some of these CVEs may concern a model or a feature this device does not use.",
            *filter(None, [product.note]),
        ]),
        exploited_first(exploited) + action,
        (
            ("Known vulnerabilities", str(count)),
            ("Actively exploited (CISA KEV)", ", ".join(v.cve_id for v in exploited) or "none"),
            ("Highest CVSS", f"{highest:.1f}" if highest is not None else "not scored"),
            ("Fixed in", fix or "see each CVE"),
        ),
        confidence=0.9,
        references=[f"https://nvd.nist.gov/vuln/detail/{v.cve_id}" for v in vulnerabilities[:5]],
        cve=vulnerabilities[0].cve_id, cves=[v.cve_id for v in vulnerabilities],
        cvss=highest, is_kev=bool(exploited),
    )


def _to_confirm(device: ReadDevice, product: Product, vulnerabilities: Sequence[KnownVulnerability]) -> Finding:
    """In no list of CVEs: the device may well have none of them."""
    count, exploited = len(vulnerabilities), [v for v in vulnerabilities if v.kev is not None]
    fix = fixed_in(vulnerabilities, product)
    return _finding(
        device, "os_to_confirm", product.title,
        f"{device.installed}: {count} {'vulnerability depends' if count == 1 else 'vulnerabilities depend'} on its exact version",
        "medium",
        "\n".join(["The API of the firewall only gives its release line. Some of its maintenance releases are affected by:",
                   *summarize(vulnerabilities, MAX_LISTED), "", product.note]),
        "Look up the exact version on the control center of the firewall"
        + (f": {fix} or later has all of these fixes." if fix else ", and compare it with Sophos's advisories."),
        (("To confirm", str(count)), ("Actively exploited (CISA KEV)", ", ".join(v.cve_id for v in exploited) or "none")),
        confidence=0.4, references=[f"https://nvd.nist.gov/vuln/detail/{v.cve_id}" for v in vulnerabilities[:5]],
    )


def _line_support(device: ReadDevice, product: Product, keys: Sequence[VersionKey], cycles: Sequence[SupportCycle],
                  today: date) -> Iterator[Finding]:
    """The end of support of a release line, each maintenance release having its own."""
    named = [(key, cycle) for cycle in cycles if (key := version_key(cycle.name))]
    ends = {cycle for installed in keys for key, cycle in named if _line(installed, cycle) == key}
    ended = [c for c in ends if c.is_unsupported(today)]
    line = device.version.removesuffix(".x")
    if ended and len(ended) == len(ends):
        last = max((c.support_ends_on for c in ended if c.support_ends_on), default=None)
        yield _unsupported(device, product, line, last.isoformat() if last else "over (date not published)")
    elif ended:
        yield _finding(
            device, "os_support_to_confirm", f"{product.title}:{line}",
            f"{product.title} {line}: some of its maintenance releases are no longer supported", "low",
            "The API of the firewall only gives its release line. No longer supported: "
            + ", ".join(sorted(c.name for c in ended)) + ".",
            "Look up the exact version on the control center of the firewall, and update it if it is one of these.",
            references=[product.calendar[1]],
        )


def _support(device: ReadDevice, product: Product, installed: VersionKey, cycles: Sequence[SupportCycle],
             today: date) -> Iterator[Finding]:
    known = sorted(((key, cycle) for cycle in cycles if (key := version_key(cycle.name))), key=lambda known: known[0])
    cycle = next((c for key, c in reversed(known) if _line(installed, c) == key), None)
    if cycle is None:
        # Releases too old to be listed ended before the oldest one listed.
        if known and installed < known[0][0] and known[0][1].is_unsupported(today):
            yield _unsupported(device, product, ".".join(device.version.split(".")[:2]),
                               f"before {product.title} {known[0][1].name}, itself out of support")
        return
    if cycle.is_unsupported(today):
        end = cycle.support_ends_on.isoformat() if cycle.support_ends_on else "over (date not published)"
        yield _unsupported(device, product, cycle.name, end)
        return
    days = cycle.days_left(today)
    if days is not None and days <= SUPPORT_WARNING_DAYS:
        yield _finding(
            device, "os_support_ending", f"{product.title}:{cycle.name}",
            f"{product.title} {cycle.name} support ends in {days} day{'' if days == 1 else 's'}", "low",
            f"{product.title} {cycle.name} stops receiving security updates on {cycle.support_ends_on.isoformat()}.",
            f"Plan the upgrade to a newer {product.title} release before that date.",
            (("End of support", cycle.support_ends_on.isoformat()),), references=[product.calendar[1]],
        )


def _line(installed: VersionKey, cycle: SupportCycle) -> VersionKey | None:
    """The release line of a version, as precise as the cycle names it."""
    parts = cycle.name.count(".") + 1
    padded = (*installed, *([0] * parts))[:parts]
    return version_key(".".join(map(str, padded)))


def _unsupported(device: ReadDevice, product: Product, line: str, end: str) -> Finding:
    return _finding(
        device, "os_unsupported", f"{product.title}:{line}", f"{product.title} {line} is no longer supported", "high",
        f"{product.title} {line} no longer receives security updates: vulnerabilities found since the end of its support "
        "will never be fixed on this device.",
        f"Upgrade the device to a supported {product.title} release, or replace it if the hardware cannot run one.",
        (("End of support", end),), references=[product.calendar[1]],
    )


def _incomplete(device: ReadDevice, gaps: Sequence[str]) -> Finding:
    return _finding(
        device, "audit_incomplete", "audit_incomplete", "Network device checks incomplete", "info",
        "Not everything could be checked: no finding does not mean nothing to fix.\n\n" + "\n".join(f"- {gap}" for gap in gaps),
        "Check the points above with the vendor's bulletins and support notices.",
    )
