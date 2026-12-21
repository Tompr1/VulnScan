"""
Single-file installers and uninstallers, opened with a double-click: nothing
to unpack, nothing to type.

    Windows  .exe   made by NSIS; also listed in Windows' installed apps,
                    where osquery is uninstalled like any other program
    macOS    .pkg   the official package and the client's settings, installed
                    together by macOS' own Installer
    Linux    .deb / .rpm   opened by the software centre; removing the package
                    uninstalls everything

Each one carries what the archive does (app.osquery.bundle) and runs the same
scripts. They are not signed (no code-signing certificate): Windows and macOS
warn before opening them. The osquery programs inside keep their publisher's
signature.

.exe needs makensis and .rpm needs rpmbuild (packages nsis and rpm, in the
backend's image). Without them these formats are not offered.
"""
from __future__ import annotations

import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from app.osquery import bundle
from app.osquery.packages import Asset, Platform
from app.osquery.setup import linux, macos, windows
from app.osquery.setup.tools import SetupUnavailable

EXTENSIONS = {"windows": "exe", "macos": "pkg"}
MEDIA_TYPES = {
    "exe": "application/vnd.microsoft.portable-executable", "pkg": "application/octet-stream",
    "deb": "application/vnd.debian.binary-package", "rpm": "application/x-rpm",
}
_TOOLS = {"exe": "makensis", "rpm": "rpmbuild"}

__all__ = ["MEDIA_TYPES", "UNINSTALLERS", "SetupUnavailable", "Uninstaller", "available", "extension_of", "setup_name",
           "write_setup", "write_uninstaller"]


@dataclass(frozen=True)
class Uninstaller:
    """One file that removes osquery from any machine of a system."""

    id: str
    label: str
    system: str
    extension: str


UNINSTALLERS = (
    Uninstaller("windows", "Windows", "windows", "exe"),
    Uninstaller("macos", "macOS", "macos", "pkg"),
    Uninstaller("linux-deb", "Linux .deb (Debian, Ubuntu)", "linux", "deb"),
    Uninstaller("linux-rpm", "Linux .rpm (Red Hat, Rocky, AlmaLinux)", "linux", "rpm"),
)


def extension_of(platform: Platform) -> str:
    return EXTENSIONS.get(platform.system, platform.kind)


def available(extension: str) -> bool:
    """Whether this platform can make such a file."""
    return extension not in _TOOLS or shutil.which(_TOOLS[extension]) is not None


def setup_name(client: str, platform: Platform, version: str) -> str:
    return f"v0cday-osquery-{bundle.slug(client)}-{platform.id}-{version}.{extension_of(platform)}"


def write_setup(out: Path, work: Path, *, platform: Platform, version: str, asset: Asset, package: Path, client: str,
                files: Sequence[bundle.ClientFile]) -> None:
    """The installer for this platform, written to ``out``. ``work``: an empty
    folder only this process reads (it holds the enrollment secret)."""
    label = bundle.safe_label(client)
    if platform.system == "windows":
        windows.write_setup(out, work, version=version, asset=asset, package=package, client=label, files=files)
    elif platform.system == "macos":
        macos.write_setup(out, version=version, package=package, client=label, files=files)
    else:
        linux.write_setup(out, work, platform=platform, version=version, asset=asset, package=package, client=label, files=files)


def write_uninstaller(out: Path, work: Path, *, uninstaller: Uninstaller, client: str, script: str) -> None:
    label = bundle.safe_label(client)
    if uninstaller.system == "windows":
        windows.write_uninstaller(out, work, client=label, script=script)
    elif uninstaller.system == "macos":
        macos.write_uninstaller(out, client=label, script=script)
    else:
        linux.write_uninstaller(out, work, kind=uninstaller.extension, client=label, script=script)
