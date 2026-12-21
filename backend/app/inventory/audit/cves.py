"""
Which known CVEs affect a device: its OS build and installed applications,
identified as NVD CPE products and matched against the catalog's version
ranges (app.cve.matcher), with CISA KEV for exploitation.

Identification is a curated table, checked against NVD (CPE dictionary and
the version ranges used by recent CVEs): a wrong CPE silently finds
nothing, a loose one floods false positives. Left out on purpose:
- Microsoft 365 Apps / Office, Java, Citrix Workspace: NVD gives no build
  range comparable with what devices report (versionless, "2016",
  "1.8.0 update_x", "2402" vs "24.2.0");
- Android: its CVEs are fixed by security patch level, not by version
  (AndroidPatchLevelRule covers it).
NVD entries naming no version at all are ignored for every product: they
cannot tell a patched device from a vulnerable one.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from app.cve.cpe import ANY, Cpe, CpeMatch, ProductKey
from app.cve.kev import InMemoryKevCatalog, KevCatalog, KevEntry
from app.cve.matcher import CveCatalog, CveRecord, InMemoryCveCatalog, ProductCandidate, find_vulnerabilities
from app.cve.version_cmp import parse as parse_version
from app.inventory.audit.lifecycle import leading_version
from app.inventory.domain import Device, InstalledApp, Platform


@dataclass(frozen=True)
class SoftwareIdentity:
    """A product as NVD names it; some are filed under several CPEs."""

    title: str
    cpes: tuple[tuple[str, str, str], ...]  # (part, vendor, product)
    # The version of the installed program is in its name ("Python 3.12.4
    # (64-bit)"), its version field being the installer's ("3.12.4150.0").
    version_in_name: bool = False
    # Only version ranges count. The catalog keeps "3.15.0" of a CVE that
    # names "3.15.0 beta 2": the final release would inherit it.
    ranges_only: bool = False
    # The platforms its CVEs are about; empty = any.
    platforms: tuple[Platform, ...] = ()

    @property
    def key(self) -> str:
        """Stable identifier (finding subject): the first CPE."""
        _, vendor, product = self.cpes[0]
        return f"{vendor}:{product}"

    @property
    def product_keys(self) -> list[ProductKey]:
        return [Cpe(part, vendor, product).product_key for part, vendor, product in self.cpes]

    def candidates(self, version: str) -> list[ProductCandidate]:
        return [ProductCandidate(Cpe(part, vendor, product, version), version) for part, vendor, product in self.cpes]


def _app(title: str, *cpes: str) -> SoftwareIdentity:
    return SoftwareIdentity(title, tuple(("a", *cpe.split(":", 1)) for cpe in cpes))


# Matched against the lower-cased display name (Windows and macOS spellings).
APP_CPES: tuple[tuple[re.Pattern[str], SoftwareIdentity], ...] = tuple(
    (re.compile(pattern), identity)
    for pattern, identity in (
        (r"^google chrome$", _app("Google Chrome", "google:chrome")),
        (r"^microsoft edge$", _app("Microsoft Edge", "microsoft:edge_chromium")),
        # ESR apart: Firefox ranges ("< 139.0.4") would flag an up-to-date ESR 128.
        (r"^(mozilla )?firefox esr\b", _app("Mozilla Firefox ESR", "mozilla:firefox_esr")),
        (r"^(mozilla )?firefox\b", _app("Mozilla Firefox", "mozilla:firefox")),
        (r"^(mozilla )?thunderbird\b", _app("Mozilla Thunderbird", "mozilla:thunderbird")),
        (r"^7-zip\b", _app("7-Zip", "7-zip:7-zip")),
        (r"^notepad\+\+", _app("Notepad++", r"notepad-plus-plus:notepad\+\+")),
        (r"^vlc( media player)?$", _app("VLC media player", "videolan:vlc_media_player")),
        (r"^adobe acrobat reader\b", _app("Adobe Acrobat Reader", "adobe:acrobat_reader_dc", "adobe:acrobat_reader")),
        (r"^adobe acrobat\b(?!.*reader)", _app("Adobe Acrobat", "adobe:acrobat_dc", "adobe:acrobat")),
        (r"^(zoom workplace|zoom|zoom\.us)\b(?!.*(rooms|plugin|outlook|add-in))", _app("Zoom Workplace", "zoom:workplace_desktop", "zoom:zoom")),
        (r"^winrar\b", _app("WinRAR", "rarlab:winrar")),
        (r"^git( version [\d.]+)?$", _app("Git", "git-scm:git", "git_for_windows_project:git_for_windows")),
        (r"^wireshark\b", _app("Wireshark", "wireshark:wireshark")),
        (r"^microsoft visual studio code\b|^visual studio code$", _app("Visual Studio Code", "microsoft:visual_studio_code")),
        (r"^forticlient\b", _app("FortiClient", "fortinet:forticlient")),
        (r"^powershell 7", _app("PowerShell", "microsoft:powershell")),
        (r"^putty\b", _app("PuTTY", "simon_tatham:putty", "putty:putty")),
        (r"^winscp\b", _app("WinSCP", "winscp:winscp")),
        (r"^filezilla\b(?!.*server)", _app("FileZilla", "filezilla-project:filezilla_client")),
        (r"^keepass\b", _app("KeePass", "keepass:keepass")),
        (r"^node\.js\b", _app("Node.js", "nodejs:node.js")),
        (r"^teamviewer\b", _app("TeamViewer", "teamviewer:teamviewer")),
        (r"^anydesk\b", _app("AnyDesk", "anydesk:anydesk")),
        (r"^libreoffice\b", _app("LibreOffice", "libreoffice:libreoffice")),
        (r"^docker desktop\b", _app("Docker Desktop", "docker:desktop")),
        (r"^cisco (secure client|anyconnect)\b", _app("Cisco Secure Client", "cisco:secure_client", "cisco:anyconnect_secure_mobility_client")),
    )
)

_VERSION_IN_NAME = re.compile(r"\d+\.\d+(?:\.\d+)*")
_DISTRIBUTION_PUBLISHER = re.compile(r"ubuntu|debian|@canonical\.com|red hat|rocky enterprise|almalinux|fedora", re.IGNORECASE)


def _desktop(title: str, *cpes: str, version_in_name: bool = False, only: Platform | None = None) -> SoftwareIdentity:
    return SoftwareIdentity(title, _app(title, *cpes).cpes, version_in_name, ranges_only=True, platforms=(only,) if only else ())


# Windows and macOS programs. Each CPE has CVEs since 2023 with version ranges
# comparable with what programs report (checked against NVD, 2026-12-21).
# Left out, so shown as not checked rather than wrongly clean or vulnerable:
# - Brave, Opera, Vivaldi: Chromium's CVEs are not filed under their name;
# - Visual Studio, SQL Server, Ivanti Secure Access, AutoCAD, Lenovo Vantage:
#   they report another numbering than the one of NVD's ranges;
# - Teams, OneDrive, GlobalProtect, Zscaler, OpenVPN Connect, Windows App: ranges differ
#   by platform, which the CVE catalog does not keep;
# - ScreenConnect, Zabbix, Wazuh: their CVEs are mostly the server's, devices
#   have the client;
# - Jenkins: a patched LTS release is inside the range of the weekly ones.
DESKTOP_APP_CPES: tuple[tuple[re.Pattern[str], SoftwareIdentity], ...] = tuple(
    (re.compile(pattern), identity)
    for pattern, identity in (
        # Languages, runtimes and servers
        (r"^python \d+\.\d+\.\d+ \(", _desktop("Python", "python:python", version_in_name=True)),
        (r"^go programming language\b", _desktop("Go", "golang:go")),
        (r"^microsoft (\.net|windows desktop) runtime - \d", _desktop(".NET", "microsoft:.net", version_in_name=True)),
        (r"^microsoft asp\.net core \d+\.\d+\.\d+ - shared framework", _desktop("ASP.NET Core", "microsoft:asp.net_core", version_in_name=True)),
        (r"^apache tomcat \d", _desktop("Apache Tomcat", "apache:tomcat")),
        (r"^mysql server \d", _desktop("MySQL Server", "oracle:mysql_server", "oracle:mysql")),
        (r"^mariadb \d", _desktop("MariaDB Server", "mariadb:mariadb")),
        (r"^postgresql \d+\s*$", _desktop("PostgreSQL", "postgresql:postgresql")),
        (r"^(microsoft )?sql server management studio\b(?!.*language)", _desktop("SQL Server Management Studio", "microsoft:sql_server_management_studio")),
        (r"^postman\b(?!.*agent)", _desktop("Postman", "postman:postman")),
        (r"^cursor( \(user\))?$", _desktop("Cursor", "anysphere:cursor")),
        # 3 and later: "1.1.1w" loses its letter, the patch level, to the pattern.
        (r"^openssl ([3-9]|\d\d)\.\d+\.\d+\b.*bit\)", _desktop("OpenSSL", "openssl:openssl", version_in_name=True)),
        (r"^tortoisegit\b(?!.*language)", _desktop("TortoiseGit", "tortoisegit:tortoisegit")),
        (r"^jetbrains toolbox\b", _desktop("JetBrains Toolbox", "jetbrains:toolbox")),
        (r"^powertoys\b", _desktop("Microsoft PowerToys", "microsoft:powertoys")),
        (r"^ollama\b", _desktop("Ollama", "ollama:ollama")),
        (r"^nmap \d", _desktop("Nmap", "nmap:nmap")),
        (r"^xcode$", _desktop("Xcode", "apple:xcode", only=Platform.MACOS)),
        # Remote access and VPN
        (r"^tightvnc\b", _desktop("TightVNC", "tightvnc:tightvnc")),
        (r"^ultravnc\b", _desktop("UltraVNC", "uvnc:ultravnc")),
        (r"^mremoteng\b", _desktop("mRemoteNG", "mremoteng:mremoteng")),
        (r"^rustdesk\b", _desktop("RustDesk", "rustdesk:rustdesk")),
        (r"^splashtop streamer\b", _desktop("Splashtop Streamer", "splashtop:streamer", only=Platform.WINDOWS)),
        (r"^openvpn \d+\.\d+", _desktop("OpenVPN", "openvpn:openvpn", version_in_name=True)),
        (r"^(dell )?sonicwall netextender\b", _desktop("SonicWall NetExtender", "sonicwall:netextender", only=Platform.WINDOWS)),
        (r"^remote desktop$", _desktop("Remote Desktop client", "microsoft:remote_desktop_client", only=Platform.WINDOWS)),
        (r"^mobaxterm\b", _desktop("MobaXterm", "mobatek:mobaxterm")),
        # Agents and backup
        (r"^veeam agent for microsoft windows$", _desktop("Veeam Agent for Windows", "veeam:veeam_agent_for_windows")),
        (r"^veeam backup & replication$", _desktop("Veeam Backup & Replication", r"veeam:veeam_backup_\&_replication")),
        (r"^(splunk )?universal ?forwarder$", _desktop("Splunk Universal Forwarder", "splunk:universal_forwarder")),
        (r"^eset endpoint security$", _desktop("ESET Endpoint Security", "eset:endpoint_security", only=Platform.WINDOWS)),
        # Documents, images and files
        (r"^foxit (pdf )?reader\b", _desktop("Foxit PDF Reader", "foxit:pdf_reader")),
        (r"^foxit pdf editor\b", _desktop("Foxit PDF Editor", "foxit:pdf_editor")),
        (r"^sumatrapdf\b", _desktop("SumatraPDF", "sumatrapdfreader:sumatrapdf")),
        (r"^irfanview\b(?!.*plugin)", _desktop("IrfanView", "irfanview:irfanview")),
        (r"^gimp\b", _desktop("GIMP", "gimp:gimp")),
        (r"^inkscape\b", _desktop("Inkscape", "inkscape:inkscape")),
        (r"^blender\b", _desktop("Blender", "blender:blender")),
        (r"^adobe creative cloud$", _desktop("Adobe Creative Cloud", "adobe:creative_cloud", "adobe:creative_cloud_desktop_application")),
        (r"^adobe photoshop( cc)?( \d{4})?$", _desktop("Adobe Photoshop", "adobe:photoshop")),
        (r"^adobe illustrator( cc)?( \d{4})?$", _desktop("Adobe Illustrator", "adobe:illustrator")),
        (r"^adobe indesign( cc)?( \d{4})?$", _desktop("Adobe InDesign", "adobe:indesign")),
        (r"^adobe premiere pro( cc)?( \d{4})?$", _desktop("Adobe Premiere Pro", "adobe:premiere_pro")),
        (r"^adobe after effects( cc)?( \d{4})?$", _desktop("Adobe After Effects", "adobe:after_effects")),
        (r"^peazip\b", _desktop("PeaZip", "peazip:peazip")),
        (r"^calibre( 64bit)?$", _desktop("calibre", "calibre-ebook:calibre")),
        (r"^obsidian$", _desktop("Obsidian", "obsidian:obsidian")),
        (r"^qbittorrent\b", _desktop("qBittorrent", "qbittorrent:qbittorrent")),
        (r"^nextcloud( desktop client)?$", _desktop("Nextcloud Desktop", "nextcloud:desktop")),
        # Browsers, messaging, media, passwords
        (r"^safari$", _desktop("Safari", "apple:safari", only=Platform.MACOS)),
        (r"^itunes$", _desktop("iTunes", "apple:itunes", only=Platform.WINDOWS)),
        (r"^signal( \d[\d.]*)?$", _desktop("Signal Desktop", "signal:signal-desktop")),
        (r"^keepassxc\b", _desktop("KeePassXC", "keepassxc:keepassxc")),
        (r"^bitwarden$", _desktop("Bitwarden", "bitwarden:bitwarden")),
        (r"^1password$", _desktop("1Password", "1password:1password", only=Platform.MACOS)),
        # Virtual machines
        (r"^vmware workstation\b", _desktop("VMware Workstation", "vmware:workstation")),
        (r"^vmware fusion$", _desktop("VMware Fusion", "vmware:fusion", only=Platform.MACOS)),
        (r"^vmware tools$", _desktop("VMware Tools", "vmware:tools")),
        # Not "ranges only": Oracle names each affected release exactly.
        (r"^(oracle (vm )?)?virtualbox\b(?!.*(guest|extension))", _app("Oracle VirtualBox", "oracle:vm_virtualbox")),
        (r"^parallels desktop$", _desktop("Parallels Desktop", "parallels:parallels_desktop", only=Platform.MACOS)),
        (r"^vagrant$", _desktop("Vagrant", "hashicorp:vagrant")),
        # Tools of PC makers
        (r"^dell supportassist$", _desktop("Dell SupportAssist", "dell:supportassist_for_home_pcs")),
        (r"^dell supportassist for business pcs$", _desktop("Dell SupportAssist for Business PCs", "dell:supportassist_for_business_pcs")),
        (r"^dell command \| update\b", _desktop("Dell Command | Update", "dell:command_update")),
        (r"^hp support assistant$", _desktop("HP Support Assistant", "hp:support_assistant")),
        (r"^lenovo system update$", _desktop("Lenovo System Update", "lenovo:system_update")),
        (r"^intel(®|\(r\))? driver &&? support assistant$", _desktop("Intel Driver & Support Assistant", r"intel:driver_\&_support_assistant")),
    )
)

# Linux packages of a vendor's own repository, by package name.
LINUX_APP_CPES: dict[str, SoftwareIdentity] = {
    "google-chrome-stable": _desktop("Google Chrome", "google:chrome"),
    "microsoft-edge-stable": _desktop("Microsoft Edge", "microsoft:edge_chromium"),
    "firefox": _desktop("Mozilla Firefox", "mozilla:firefox"),
    "thunderbird": _desktop("Mozilla Thunderbird", "mozilla:thunderbird"),
    "code": _desktop("Visual Studio Code", "microsoft:visual_studio_code"),
    "zoom": _desktop("Zoom Workplace", "zoom:workplace_desktop", "zoom:zoom"),
    "teamviewer": _desktop("TeamViewer", "teamviewer:teamviewer"),
    "anydesk": _desktop("AnyDesk", "anydesk:anydesk"),
    "nodejs": _desktop("Node.js", "nodejs:node.js"),
    "nginx": _desktop("nginx", "nginx:nginx"),
    "mysql-community-server": _desktop("MySQL Server", "oracle:mysql_server", "oracle:mysql"),
    "mariadb-server": _desktop("MariaDB Server", "mariadb:mariadb"),
}

# Windows releases are separate NVD products, ranged by full build number
# ("versionEndExcluding": "10.0.22631.6060").
WINDOWS_BUILDS: dict[str, tuple[str, str]] = {
    "10.0.17763": ("Windows 10 1809", "windows_10_1809"),
    "10.0.19042": ("Windows 10 20H2", "windows_10_20h2"),
    "10.0.19043": ("Windows 10 21H1", "windows_10_21h1"),
    "10.0.19044": ("Windows 10 21H2", "windows_10_21h2"),
    "10.0.19045": ("Windows 10 22H2", "windows_10_22h2"),
    "10.0.22000": ("Windows 11 21H2", "windows_11_21h2"),
    "10.0.22621": ("Windows 11 22H2", "windows_11_22h2"),
    "10.0.22631": ("Windows 11 23H2", "windows_11_23h2"),
    "10.0.26100": ("Windows 11 24H2", "windows_11_24h2"),
    "10.0.26200": ("Windows 11 25H2", "windows_11_25h2"),
}
WINDOWS_SERVER_BUILDS: dict[str, tuple[str, str]] = {
    "10.0.14393": ("Windows Server 2016", "windows_server_2016"),
    "10.0.17763": ("Windows Server 2019", "windows_server_2019"),
    "10.0.20348": ("Windows Server 2022", "windows_server_2022"),
    "10.0.25398": ("Windows Server 23H2", "windows_server_2022_23h2"),
    "10.0.26100": ("Windows Server 2025", "windows_server_2025"),
}
MACOS = SoftwareIdentity("macOS", (("o", "apple", "macos"), ("o", "apple", "mac_os_x")))
IOS = SoftwareIdentity("iOS", (("o", "apple", "iphone_os"),))
IPADOS = SoftwareIdentity("iPadOS", (("o", "apple", "ipados"),))


@dataclass(frozen=True)
class InstalledSoftware:
    identity: SoftwareIdentity
    version: str
    name: str  # as reported by the fleet manager
    is_os: bool = False


def installed_software(device: Device) -> list[InstalledSoftware]:
    """The device's OS and applications that can be matched to CVEs. Every
    installed copy counts: an old copy left next to the new one is still
    exploitable."""
    found = []
    system = _operating_system(device)
    if system is not None:
        found.append(system)
    for app in device.auditable_apps:
        identity = identify_software(app.name, device.platform)
        version = usable_version(identity, app) if identity else None
        if version:
            found.append(InstalledSoftware(identity, version, app.name))
    if device.platform is Platform.LINUX:
        for app in device.apps:
            identity = identify_linux_app(app)
            if identity is not None and app.version:
                found.append(InstalledSoftware(identity, _upstream_version(app.version), app.name))
    return list(dict.fromkeys(found))  # same identity and version once


def identify_software(name: str, platform: Platform | None = None) -> SoftwareIdentity | None:
    """``platform``: a phone's application may share the name of a desktop
    one, not its versions."""
    lowered = name.strip().lower()
    table = APP_CPES if platform in (Platform.IOS, Platform.ANDROID) else (*APP_CPES, *DESKTOP_APP_CPES)
    return next((
        identity for pattern, identity in table
        if pattern.search(lowered) and (not identity.platforms or platform in identity.platforms)
    ), None)


def usable_version(identity: SoftwareIdentity, app: InstalledApp) -> str | None:
    if identity.version_in_name:
        found = _VERSION_IN_NAME.search(app.name)
        return found.group() if found else None
    return app.version


def identify_linux_app(app: InstalledApp) -> SoftwareIdentity | None:
    """Packages of a vendor's own repository keep its upstream versions, that
    NVD ranges describe; those of the distribution do not."""
    identity = LINUX_APP_CPES.get(app.name.lower())
    if identity is None or _DISTRIBUTION_PUBLISHER.search(app.publisher or ""):
        return None
    return identity


def _upstream_version(package_version: str) -> str:
    """"1:131.0.6778.204-1" -> "131.0.6778.204"."""
    return re.split(r"[-~+]", package_version.split(":")[-1])[0]


def _operating_system(device: Device) -> InstalledSoftware | None:
    version = leading_version(device.os_version)
    if not version:
        return None
    if device.platform is Platform.WINDOWS:
        builds = WINDOWS_SERVER_BUILDS if device.is_windows_server else WINDOWS_BUILDS
        parts = version.split(".")
        release = builds.get(".".join(parts[:3]))
        # Without its last part, the monthly update, a version is older than
        # every fix: it would have all the CVEs of its release.
        if release is None or len(parts) < 4:
            return None
        title, product = release
        return InstalledSoftware(SoftwareIdentity(title, (("o", "microsoft", product),)), version, device.os_name, is_os=True)
    identity = {Platform.MACOS: MACOS, Platform.IOS: IPADOS if device.os_name.lower().startswith("ipados") else IOS}.get(device.platform)
    return InstalledSoftware(identity, version, device.os_name, is_os=True) if identity else None


@dataclass(frozen=True)
class KnownVulnerability:
    record: CveRecord
    match: CpeMatch
    kev: KevEntry | None = None

    @property
    def cve_id(self) -> str:
        return self.record.cve_id

    @property
    def urgency(self) -> tuple:
        """Sort key, most urgent first: exploited, then CVSS, then newest."""
        return (self.kev is None, -(self.record.cvss or 0.0), _negated_id(self.cve_id))


@dataclass(frozen=True)
class SoftwareVulnerabilities:
    software: InstalledSoftware
    vulnerabilities: tuple[KnownVulnerability, ...]  # most urgent first

    @property
    def exploited(self) -> list[KnownVulnerability]:
        return [v for v in self.vulnerabilities if v.kev is not None]

    @property
    def highest_cvss(self) -> float | None:
        scores = [v.record.cvss for v in self.vulnerabilities if v.record.cvss is not None]
        return max(scores) if scores else None

    @property
    def fixed_in(self) -> str | None:
        """The version fixing every listed CVE, when NVD gives each fix
        ("versionEndExcluding"); None when one of them is not bounded so."""
        fixes = [v.match.versions.end_excluding for v in self.vulnerabilities]
        if not fixes or any(fix is None or parse_version(fix) is None for fix in fixes):
            return None
        return max(fixes, key=parse_version)


class VulnerabilityIndex:
    """CVEs of the fleet's software, read from the catalog once per audit."""

    def __init__(self, catalog: CveCatalog, kev: KevCatalog) -> None:
        self._catalog = catalog
        self._kev = kev
        self._cache: dict[tuple[SoftwareIdentity, str], tuple[KnownVulnerability, ...]] = {}

    @classmethod
    def empty(cls) -> VulnerabilityIndex:
        return cls(InMemoryCveCatalog([]), InMemoryKevCatalog())

    @classmethod
    def build(cls, devices: Iterable[Device], cves: CveCatalog, kev: KevCatalog) -> VulnerabilityIndex:
        """One catalog query for every product of the fleet, then in memory."""
        keys = {key for device in devices for software in installed_software(device) for key in software.identity.product_keys}
        return cls(InMemoryCveCatalog(cves.records_for(keys)) if keys else InMemoryCveCatalog([]), kev)

    def for_device(self, device: Device) -> list[SoftwareVulnerabilities]:
        found = []
        for software in installed_software(device):
            vulnerabilities = self._vulnerabilities(software)
            if vulnerabilities:
                found.append(SoftwareVulnerabilities(software, vulnerabilities))
        return found

    def _vulnerabilities(self, software: InstalledSoftware) -> tuple[KnownVulnerability, ...]:
        # 300 devices mostly share a handful of versions: match each once.
        key = (software.identity, software.version)
        if key not in self._cache:
            self._cache[key] = self._match(software)
        return self._cache[key]

    def _match(self, software: InstalledSoftware) -> tuple[KnownVulnerability, ...]:
        by_cve: dict[str, KnownVulnerability] = {}
        for hit in find_vulnerabilities(self._catalog, software.identity.candidates(software.version)):
            if software.identity.ranges_only and hit.match.versions.is_unbounded:
                continue
            if _names_a_version(hit.match) and hit.record.cve_id not in by_cve:
                by_cve[hit.record.cve_id] = KnownVulnerability(hit.record, hit.match, self._kev.get(hit.record.cve_id))
        return tuple(sorted(by_cve.values(), key=lambda v: v.urgency))


def _names_a_version(match: CpeMatch) -> bool:
    """NVD entries such as "cpe:2.3:a:microsoft:365_apps:-" affect "every
    version": they cannot tell a patched device from a vulnerable one."""
    return not (match.versions.is_unbounded and match.cpe.version in (ANY, "-"))


def _negated_id(cve_id: str) -> tuple[int, int]:
    """CVE-2025-1234 sorts before CVE-2024-9999 (newest first)."""
    parts = cve_id.split("-")
    try:
        return -int(parts[1]), -int(parts[2])
    except (IndexError, ValueError):
        return 0, 0


def summarize(vulnerabilities: Sequence[KnownVulnerability], limit: int) -> list[str]:
    lines = []
    for vulnerability in vulnerabilities[:limit]:
        record = vulnerability.record
        score = f"CVSS {record.cvss:.1f}" if record.cvss is not None else "not scored yet"
        exploited = ", actively exploited (CISA KEV)" if vulnerability.kev else ""
        summary = " ".join(record.summary.split())
        lines.append(f"- {record.cve_id} ({score}{exploited}): {summary[:200]}{'…' if len(summary) > 200 else ''}")
    if len(vulnerabilities) > limit:
        lines.append(f"- … and {len(vulnerabilities) - limit} more")
    return lines
