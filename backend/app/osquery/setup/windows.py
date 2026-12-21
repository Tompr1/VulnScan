"""
Windows: one .exe made by NSIS (setup-windows.nsi, uninstall-windows.nsi).

It asks for administrator rights, shows its progress, and takes /S to run
without a window (mass deployment). Its files are unpacked in Program Files,
where only administrators write, never in the user's temporary folder.
"""
from __future__ import annotations

import shutil
from collections.abc import Sequence
from pathlib import Path

from app.osquery.bundle import ClientFile, filled
from app.osquery.packages import Asset
from app.osquery.setup.tools import run


def write_setup(out: Path, work: Path, *, version: str, asset: Asset, package: Path, client: str, files: Sequence[ClientFile]) -> None:
    payload = work / "payload"
    payload.mkdir()
    shutil.copyfile(package, payload / asset.name)
    for file in files:
        (payload / file.name).write_bytes(file.text.encode())
    _compile(out, work, "setup-windows.nsi", CLIENT=client, VERSION=version)


def write_uninstaller(out: Path, work: Path, *, client: str, script: str) -> None:
    payload = work / "payload"
    payload.mkdir()
    (payload / "osquery-uninstall.ps1").write_bytes(script.encode())
    _compile(out, work, "uninstall-windows.nsi", CLIENT=client)


def _compile(out: Path, work: Path, template: str, **values: str) -> None:
    """``client`` is safe_label's: letters, digits, spaces and . _ - only."""
    (work / "script.nsi").write_text(filled(template, "nsis", **values), encoding="utf-8")
    run("makensis", "-V2", "-INPUTCHARSET", "UTF8", "script.nsi", cwd=work)
    shutil.move(work / "result.exe", out)
