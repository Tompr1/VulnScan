"""
macOS: one .pkg for the Installer.

It holds osquery's official package, its parts unchanged, then a second one
without files, whose script puts the client's settings in place and starts
osquery. A package cannot run the installer from its own script (macOS makes
the second wait for the first, for ever): that is why both are side by side.

Apple's signature of the official package covers that file as a whole and
cannot follow; the platform checks its SHA-256 before opening it, and the
application inside stays signed by its publisher.
"""
from __future__ import annotations

from collections.abc import Sequence
from html import escape
from pathlib import Path

from app.osquery.bundle import ClientFile
from app.osquery.setup import xar

_OSQUERY = "io.osquery.agent"
_SETTINGS = "io.v0cday.osquery-settings"
_UNINSTALL = "io.v0cday.osquery-uninstall"

# Nothing shown to the user by a script: its output goes to /var/log/install.log.
_AFTER_OSQUERY = """#!/bin/sh
cd "$(dirname "$0")" || exit 1
/bin/sh ./install.sh --osquery-installed
"""
_REMOVE = """#!/bin/sh
cd "$(dirname "$0")" || exit 1
/bin/sh ./osquery-uninstall.sh
"""


def write_setup(out: Path, *, version: str, package: Path, client: str, files: Sequence[ClientFile]) -> None:
    osquery = xar.read(package)
    scripts = {"postinstall": (_AFTER_OSQUERY.encode(), 0o755)}
    scripts |= {f.name: (f.text.encode(), f.mode) for f in files}
    _write(
        out, title=f"osquery {version} for {client}", version=version,
        packages={_OSQUERY: ("osquery.pkg", osquery), _SETTINGS: ("settings.pkg", _script_package(_SETTINGS, version, scripts))},
        welcome=f"This installs osquery {version} and connects this Mac to the v0cday platform for {client}. It then sends its "
                "system details, disk encryption state, software and browser extensions once an hour.",
        conclusion="osquery is installed. This Mac appears on the platform within a few minutes.",
    )


def write_uninstaller(out: Path, *, client: str, script: str) -> None:
    scripts = {"postinstall": (_REMOVE.encode(), 0o755), "osquery-uninstall.sh": (script.encode(), 0o755)}
    _write(
        out, title=f"Remove osquery ({client})", version="1.0",
        packages={_UNINSTALL: ("uninstall.pkg", _script_package(_UNINSTALL, "1.0", scripts))},
        welcome=f"This removes osquery and everything the v0cday platform put on this Mac for {client}: its settings, its data "
                "and its update program. The Installer says \"install\", but nothing gets installed.",
        conclusion="osquery was removed from this Mac.",
    )


def _script_package(identifier: str, version: str, scripts: dict[str, tuple[bytes, int]]) -> dict[str, bytes]:
    """A package without files, only a script run as root."""
    info = (f'<?xml version="1.0" encoding="utf-8"?>\n<pkg-info format-version="2" identifier="{identifier}" version="{version}" '
            'install-location="/" auth="root">\n    <scripts>\n        <postinstall file="./postinstall" timeout="1800"/>\n'
            "    </scripts>\n</pkg-info>\n")
    return {"PackageInfo": info.encode(), "Scripts": xar.scripts_archive(scripts)}


def _write(out: Path, *, title: str, version: str, packages: dict[str, tuple[str, dict[str, bytes]]], welcome: str,
           conclusion: str) -> None:
    """A product: its packages, installed in this order, and what the Installer says."""
    choices = "\n".join(f'        <pkg-ref id="{identifier}"/>' for identifier in packages)
    # hostArchitectures: otherwise a Mac with Apple silicon asks for Rosetta.
    refs = "\n".join(f'    <pkg-ref id="{identifier}" version="{version}" auth="root">#{name}</pkg-ref>'
                     for identifier, (name, _) in packages.items())
    distribution = f"""<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="1">
    <title>{escape(title)}</title>
    <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
    <welcome file="welcome.html" mime-type="text/html"/>
    <conclusion file="conclusion.html" mime-type="text/html"/>
    <choices-outline>
        <line choice="all"/>
    </choices-outline>
    <choice id="all" title="{escape(title)}" visible="false">
{choices}
    </choice>
{refs}
</installer-gui-script>
"""
    files = {"Distribution": distribution.encode(), "Resources/welcome.html": _page(title, welcome),
             "Resources/conclusion.html": _page(title, conclusion)}
    for name, parts in packages.values():
        files |= {f"{name}/{part}": content for part, content in parts.items()}
    xar.write(out, files)


def _page(title: str, text: str) -> bytes:
    return (f'<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"></head>'
            f'<body style="font: 13px -apple-system, sans-serif"><h3>{escape(title)}</h3><p>{escape(text)}</p></body></html>').encode()
