"""
Linux: a .deb or .rpm the software centre opens.

osquery's official package is a file of ours, and the client's settings too.
Once ours is installed, its script starts install.sh in the background: dpkg
and rpm only run one installation at a time (installers/launch-linux.sh).
Removing it uninstalls everything the same way. The uninstaller is a package
as well, which removes itself at the end.
"""
from __future__ import annotations

import io
import shutil
import tarfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from app.osquery.bundle import ClientFile, filled
from app.osquery.packages import Asset, Platform
from app.osquery.setup.tools import run

_ARCHITECTURES = {"linux-deb-x64": "amd64", "linux-deb-arm64": "arm64", "linux-rpm-x64": "x86_64", "linux-rpm-arm64": "aarch64"}
_ANY = {"deb": "all", "rpm": "noarch"}
_INSTALLER, _UNINSTALLER = "/opt/v0cday/osquery-installer", "/opt/v0cday/osquery-uninstaller"
_INSTALLED_SCRIPT = "/opt/v0cday/osquery-updater/osquery-uninstall.sh"
_LOG = "/var/log/v0cday-osquery-{}.log"

# What it holds is no longer needed once osquery runs: neither the secret nor the package stay.
_SETUP = """#!/bin/sh
cd {folder} || exit 1
/bin/sh ./install.sh || exit 1
rm -f "./{package}" ./enroll_secret
"""


@dataclass(frozen=True)
class _Package:
    name: str
    version: str
    architecture: str
    summary: str
    description: str
    folder: str
    post: str  # once installed
    preun: str  # before it is removed for good


def write_setup(out: Path, work: Path, *, platform: Platform, version: str, asset: Asset, package: Path, client: str,
                files: Sequence[ClientFile]) -> None:
    described = _Package(
        "v0cday-osquery", version, _ARCHITECTURES[platform.id], f"osquery for {client} (v0cday)",
        f"Installs osquery {version} and connects this machine to the v0cday platform for {client}. "
        "Removing this package uninstalls osquery.",
        _INSTALLER,
        post=f'/bin/sh {_INSTALLER}/launch.sh {_INSTALLER}/setup.sh {_LOG.format("install")} || true',
        preun=f'if [ -f {_INSTALLED_SCRIPT} ]; then /bin/sh {_INSTALLER}/launch.sh {_INSTALLED_SCRIPT} {_LOG.format("uninstall")} || true; fi',
    )
    payload = _payload(work, [*files, ClientFile("setup.sh", _SETUP.format(folder=_INSTALLER, package=asset.name), 0o755)])
    shutil.copyfile(package, payload / asset.name)
    (payload / asset.name).chmod(0o644)
    _build(out, work, payload, platform.kind, described)


def write_uninstaller(out: Path, work: Path, *, kind: str, client: str, script: str) -> None:
    described = _Package(
        "v0cday-osquery-uninstall", "1.0", _ANY[kind], f"Removes osquery ({client}, v0cday)",
        f"Removes osquery and everything the v0cday platform put on this machine for {client}, then removes itself.",
        _UNINSTALLER,
        post=f'/bin/sh {_UNINSTALLER}/launch.sh {_UNINSTALLER}/osquery-uninstall.sh {_LOG.format("uninstall")} || true',
        preun=":",
    )
    _build(out, work, _payload(work, [ClientFile("osquery-uninstall.sh", script, 0o755)]), kind, described)


def _payload(work: Path, files: Sequence[ClientFile]) -> Path:
    payload = work / "payload"
    payload.mkdir()
    for file in [*files, ClientFile("launch.sh", filled("launch-linux.sh", "linux"), 0o755)]:
        (payload / file.name).write_text(file.text)
        (payload / file.name).chmod(file.mode)
    return payload


def _build(out: Path, work: Path, payload: Path, kind: str, package: _Package) -> None:
    # A later installer always replaces an earlier one: its secret may have changed.
    release = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    if kind == "deb":
        _write_deb(out, payload, package, release)
    else:
        _write_rpm(out, work, payload, package, release)


# ── .deb: an ar archive of two tar files ─────────────────────────────────────

def _write_deb(out: Path, payload: Path, package: _Package, release: str) -> None:
    size = sum(f.stat().st_size for f in payload.iterdir()) // 1024 + 1
    control = {
        "control": (f"Package: {package.name}\nVersion: {package.version}+{release}\nArchitecture: {package.architecture}\n"
                    f"Maintainer: v0cday\nSection: admin\nPriority: optional\nInstalled-Size: {size}\n"
                    f"Homepage: https://osquery.io\nDescription: {package.summary}\n {package.description}\n", 0o644),
        "postinst": (f'#!/bin/sh\nif [ "$1" = configure ]; then\n{package.post}\nfi\nexit 0\n', 0o755),
        "prerm": (f'#!/bin/sh\nif [ "$1" = remove ]; then\n{package.preun}\nfi\nexit 0\n', 0o755),
    }
    control_tar = io.BytesIO()
    with tarfile.open(fileobj=control_tar, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for name, (text, mode) in control.items():
            tar.addfile(_entry(f"./{name}", mode, len(text.encode())), io.BytesIO(text.encode()))
    data = payload.parent / "data.tar.gz"
    with tarfile.open(data, mode="w:gz", compresslevel=1, format=tarfile.GNU_FORMAT) as tar:
        parts = package.folder.strip("/").split("/")
        for depth in range(1, len(parts) + 1):
            folder = _entry("./" + "/".join(parts[:depth]), 0o700 if depth == len(parts) else 0o755, 0)
            folder.type = tarfile.DIRTYPE
            tar.addfile(folder)
        for file in sorted(payload.iterdir()):
            status = file.stat()
            with file.open("rb") as content:
                tar.addfile(_entry(f".{package.folder}/{file.name}", status.st_mode & 0o777, status.st_size), content)
    with out.open("wb") as archive, data.open("rb") as data_file:
        archive.write(b"!<arch>\n")
        for name, content, length in (("debian-binary", io.BytesIO(b"2.0\n"), 4),
                                      ("control.tar.gz", io.BytesIO(control_tar.getvalue()), len(control_tar.getvalue())),
                                      ("data.tar.gz", data_file, data.stat().st_size)):
            archive.write(f"{name:<16}{int(time.time()):<12}{0:<6}{0:<6}{'100644':<8}{length:<10}`\n".encode())
            shutil.copyfileobj(content, archive)
            if length % 2:
                archive.write(b"\n")


def _entry(name: str, mode: int, size: int) -> tarfile.TarInfo:
    entry = tarfile.TarInfo(name)
    entry.mode, entry.size, entry.mtime = mode, size, int(time.time())
    entry.uname = entry.gname = "root"
    return entry


# ── .rpm ─────────────────────────────────────────────────────────────────────

def _write_rpm(out: Path, work: Path, payload: Path, package: _Package, release: str) -> None:
    (work / "package.spec").write_text(filled(
        "package.spec", "linux", NAME=package.name, VERSION=package.version, RELEASE=release, SUMMARY=package.summary,
        DESCRIPTION=package.description, FOLDER=package.folder, PAYLOAD=str(payload), POST=package.post, PREUN=package.preun,
    ))
    run("rpmbuild", "-bb", "--nodeps", "--target", f"{package.architecture}-linux", "--define", f"_topdir {work}/rpm",
        "--define", f"_rpmdir {work}/built", "--define", "_rpmfilename result.rpm", "--define", f"_dbpath {work}/db", "package.spec",
        cwd=work)
    shutil.move(work / "built" / "result.rpm", out)
