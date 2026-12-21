"""
A client's installer for one platform: one archive holding

    <official package, unmodified>
    osquery.flags      where the agent connects: the client's address
    enroll_secret      the client's enrollment secret
    v0cday-ca.pem      the platform's CA, when it uses its own (Caddy internal)
    install.sh | install.ps1   silent installation, checking the package first
    osquery-update.sh | .ps1   the program that updates osquery (app.osquery.updater)
    osquery-uninstall.sh | .ps1   removes everything, installed with the rest
    README.txt
    SHA256SUMS

zip for Windows, tar.gz elsewhere (it keeps the script executable and the
secret readable by its owner only). The archive holds the enrollment secret:
it is handed only to the client's administrators and through download links.

The same files make the single-file installers, which are opened with a
double-click (app.osquery.setup).
"""
from __future__ import annotations

import hashlib
import io
import re
import tarfile
import time
import zipfile
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import BinaryIO

from app.osquery.live.sensitive import SENSITIVE_TABLES
from app.osquery.packages import PLATFORM_BY_ID, Asset, Platform

# The agents ask for their configuration every 5 minutes and send their logs
# every minute: a device silent for 15 minutes (collection.ONLINE_WINDOW)
# missed three in a row.
CONFIG_REFRESH_SECONDS = 300
LOGGER_PERIOD_SECONDS = 60
# How often a device asks for live queries.
LIVE_INTERVAL_SECONDS = 60


@dataclass(frozen=True)
class Layout:
    """Where an installation puts the client's files, per system."""

    flags: str
    secret: str
    ca: str
    script: str
    template: str
    updater: str
    updater_template: str
    uninstaller: str
    uninstaller_template: str


LAYOUTS = {
    "linux": Layout("/etc/osquery/osquery.flags", "/etc/osquery/enroll_secret", "/etc/osquery/v0cday-ca.pem",
                    "install.sh", "install-linux.sh", "osquery-update.sh", "update-unix.sh",
                    "osquery-uninstall.sh", "uninstall-unix.sh"),
    "macos": Layout("/private/var/osquery/osquery.flags", "/private/var/osquery/enroll_secret",
                    "/private/var/osquery/v0cday-ca.pem", "install.sh", "install-macos.sh",
                    "osquery-update.sh", "update-unix.sh", "osquery-uninstall.sh", "uninstall-unix.sh"),
    "windows": Layout(r"C:\Program Files\osquery\osquery.flags", r"C:\Program Files\osquery\enroll_secret",
                      r"C:\Program Files\osquery\certs\v0cday-ca.pem", "install.ps1", "install-windows.ps1",
                      "osquery-update.ps1", "update-windows.ps1", "osquery-uninstall.ps1", "uninstall-windows.ps1"),
}


_INCLUDE = re.compile(r"^@@INCLUDE ([a-z-]+\.(?:sh|ps1|nsh))@@$", re.MULTILINE)
_URL = re.compile(r"https://[A-Za-z0-9.:\[\]-]+(/[A-Za-z0-9_-]+)+")


@dataclass(frozen=True)
class AgentAddress:
    tls_hostname: str  # host[:port] of the platform, as osquery's --tls_hostname
    path_prefix: str  # /agent/<public_id>/v1


def agent_flags(platform: Platform, address: AgentAddress, with_ca: bool) -> str:
    """osquery's flag file for this client's devices on this system."""
    layout = LAYOUTS[platform.system]
    lines = [
        f"--tls_hostname={address.tls_hostname}",
        *([f"--tls_server_certs={layout.ca}"] if with_ca else []),
        f"--enroll_secret_path={layout.secret}",
        f"--enroll_tls_endpoint={address.path_prefix}/enroll",
        "--config_plugin=tls",
        f"--config_tls_endpoint={address.path_prefix}/config",
        f"--config_refresh={CONFIG_REFRESH_SECONDS}",
        "--logger_plugin=tls",
        f"--logger_tls_endpoint={address.path_prefix}/log",
        f"--logger_tls_period={LOGGER_PERIOD_SECONDS}",
        # The hardware UUID: stable across reinstallations and renames.
        "--host_identifier=uuid",
        # Live queries: the device comes and asks for them.
        "--disable_distributed=false",
        "--distributed_plugin=tls",
        f"--distributed_tls_read_endpoint={address.path_prefix}/distributed/read",
        f"--distributed_tls_write_endpoint={address.path_prefix}/distributed/write",
        f"--distributed_interval={LIVE_INTERVAL_SECONDS}",
        # What no query may read, whoever asks; no file leaves the device.
        f"--disable_tables={','.join(sorted(SENSITIVE_TABLES))}",
        "--disable_carver=true",
    ]
    newline = "\r\n" if platform.system == "windows" else "\n"
    return newline.join(lines) + newline


def safe_label(name: str) -> str:
    """A client name as it may appear in a script or a file name: letters,
    digits, spaces and . _ - only (a name is never run as code)."""
    cleaned = re.sub(r"[^A-Za-z0-9 ._-]+", "-", name or "").strip(" .-")
    return cleaned[:60] or "client"


def slug(client: str) -> str:
    """The client's name in a file name."""
    return re.sub(r"[ ._-]+", "-", safe_label(client)).strip("-").lower() or "client"


def bundle_name(client: str, platform: Platform, version: str) -> str:
    extension = "zip" if platform.system == "windows" else "tar.gz"
    return f"v0cday-osquery-{slug(client)}-{platform.id}-{version}.{extension}"


def filled(template: str, system: str, **values: str) -> str:
    """One of the scripts of installers/, with the parts it shares with the
    others and its @@PLACEHOLDERS@@ filled in."""
    folder = resources.files("app.osquery").joinpath("installers")
    text = _INCLUDE.sub(lambda found: folder.joinpath(found[1]).read_text().rstrip("\n"), folder.joinpath(template).read_text())
    for name, value in values.items():
        text = text.replace(f"@@{name}@@", value)
    return text.replace("\n", "\r\n") if system == "windows" else text


def install_script(platform: Platform, asset: Asset, version: str, client: str) -> str:
    return filled(LAYOUTS[platform.system].template, platform.system, PACKAGE=asset.name, SHA256=asset.sha256, VERSION=version,
                  CLIENT=safe_label(client))


def update_program(platform: Platform, address: AgentAddress, client: str) -> str:
    """The program that keeps this client's osquery up to date."""
    return filled(LAYOUTS[platform.system].updater_template, platform.system, UPDATE_URL=_update_url(address), PLATFORM=platform.id,
                  CLIENT=safe_label(client))


def uninstall_script(system: str, address: AgentAddress, client: str) -> str:
    """Removes osquery and all that was installed with it. Holds no secret."""
    return filled(LAYOUTS[system].uninstaller_template, system, UPDATE_URL=_update_url(address), SYSTEM=system,
                  ENROLL_PATH=f"{address.path_prefix}/enroll", CLIENT=safe_label(client))


def _update_url(address: AgentAddress) -> str:
    url = f"https://{address.tls_hostname}{address.path_prefix}/update"
    if not _URL.fullmatch(url):
        raise ValueError("the platform's address cannot be written in a script")
    return url


def readme(platform: Platform, asset: Asset, version: str, client: str, with_ca: bool) -> str:
    layout = LAYOUTS[platform.system]
    run, remove = {
        "linux": ("sudo sh install.sh", "sudo sh osquery-uninstall.sh"),
        "macos": ("sudo sh install.sh", "sudo sh osquery-uninstall.sh"),
        "windows": ("powershell -ExecutionPolicy Bypass -File .\\install.ps1   (elevated PowerShell)",
                    "powershell -ExecutionPolicy Bypass -File .\\osquery-uninstall.ps1   (elevated PowerShell)"),
    }[platform.system]
    lines = [
        f"osquery {version} for {safe_label(client)} - {platform.label}",
        "",
        f"Install:    {run}",
        f"Uninstall:  {remove}",
        "",
        f"{asset.name} is the official osquery package, unmodified",
        f"(https://github.com/osquery/osquery/releases/tag/{version}), SHA-256:",
        f"  {asset.sha256}",
        "The script checks it before installing anything.",
        "",
        "The device then enrolls with the v0cday platform and sends its inventory",
        "(system, disk encryption, software, browser extensions) once an hour.",
        "",
        f"Settings: {layout.flags}",
        f"Enrollment secret: {layout.secret} (readable by administrators only)",
    ]
    lines += [
        "",
        f"{layout.updater} is installed too and run every 5 minutes with administrator",
        "rights. It updates osquery, and nothing else, when the client's",
        "administrators choose automatic updates on the platform: it installs only",
        "official packages, checked first, and never an older version.",
        "How to turn it off is written at the top of the install script.",
        "",
        f"{layout.uninstaller} removes osquery, its settings, its data and that",
        "program, and tells the platform. A copy stays on the machine with it.",
        "",
    ]
    if with_ca:
        lines.append(f"Platform certificate authority: {layout.ca}")
    if platform.system == "macos":
        lines += ["", "Some data (Safari extensions, other users' files) needs Full Disk Access",
                  "for /opt/osquery/lib/osquery.app: grant it with an MDM privacy profile."]
    lines += ["", "Keep this archive private: its secret enrolls devices for this client.", ""]
    newline = "\r\n" if platform.system == "windows" else "\n"
    return newline.join(lines)


@dataclass(frozen=True)
class ClientFile:
    name: str
    text: str
    mode: int


def client_files(*, platform: Platform, version: str, asset: Asset, client: str, address: AgentAddress, secret: str,
                 ca_pem: str | None) -> list[ClientFile]:
    """What comes with the official package, the enrollment secret included."""
    layout = LAYOUTS[platform.system]
    return [
        ClientFile("osquery.flags", agent_flags(platform, address, ca_pem is not None), 0o644),
        ClientFile("enroll_secret", secret, 0o600),
        ClientFile(layout.script, install_script(platform, asset, version, client), 0o755),
        ClientFile(layout.updater, update_program(platform, address, client), 0o755),
        ClientFile(layout.uninstaller, uninstall_script(platform.system, address, client), 0o755),
        *([ClientFile("v0cday-ca.pem", ca_pem, 0o644)] if ca_pem is not None else []),
    ]


def write_bundle(out: BinaryIO, *, platform_id: str, version: str, asset: Asset, package: Path, client: str,
                 address: AgentAddress, secret: str, ca_pem: str | None) -> None:
    """Write the archive to ``out``."""
    platform = PLATFORM_BY_ID[platform_id]
    folder = bundle_name(client, platform, version).rsplit(".zip", 1)[0].rsplit(".tar.gz", 1)[0]
    texts = [(f.name, f.text, f.mode) for f in client_files(platform=platform, version=version, asset=asset, client=client,
                                                            address=address, secret=secret, ca_pem=ca_pem)]
    texts.append(("README.txt", readme(platform, asset, version, client, ca_pem is not None), 0o644))
    sums = [f"{asset.sha256}  {asset.name}"] + [
        f"{hashlib.sha256(text.encode()).hexdigest()}  {name}" for name, text, _ in texts
    ]
    texts.append(("SHA256SUMS", "\n".join(sums) + "\n", 0o644))

    if platform.system == "windows":
        with zipfile.ZipFile(out, "w") as archive:
            archive.write(package, f"{folder}/{asset.name}", compress_type=zipfile.ZIP_STORED)
            for name, text, _ in texts:
                archive.writestr(f"{folder}/{name}", text, compress_type=zipfile.ZIP_DEFLATED)
        return
    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1) as archive:
        archive.add(package, arcname=f"{folder}/{asset.name}", filter=_owned_by_root(0o644))
        for name, text, mode in texts:
            data = text.encode()
            info = tarfile.TarInfo(f"{folder}/{name}")
            info.size, info.mode, info.mtime = len(data), mode, int(time.time())
            archive.addfile(info, io.BytesIO(data))


def _owned_by_root(mode: int):
    def adjust(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        info.mode = mode
        return info
    return adjust
