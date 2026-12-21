"""
Building a client's installer on demand: the checked official package, the
client's address and current secret, the platform's CA when it has its own.
Built into a temporary file each time (the secret may have changed), served,
then deleted. Either the archive (app.osquery.bundle) or the single-file
installer (app.osquery.setup); the uninstaller too, which holds no secret.
"""
from __future__ import annotations

import logging
import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.osquery import bundle, setup
from app.osquery.packages import PLATFORM_BY_ID, PackageStore, UnknownPackage, asset

logger = logging.getLogger("v0cday.osquery.distribution")

_PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
_PEM_END = "-----END CERTIFICATE-----"


class NoPublicAddress(RuntimeError):
    """The platform does not know the address devices reach it at (PUBLIC_URL)."""


@dataclass(frozen=True)
class Installer:
    path: Path
    filename: str
    media_type: str


def server_ca(path: str | Path) -> str | None:
    """The CA certificate(s) in ``path`` if it holds PEM certificates and
    nothing else, None otherwise (no file: a public certificate)."""
    try:
        text = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not text.startswith(_PEM_BEGIN) or not text.endswith(_PEM_END) or "PRIVATE KEY" in text or len(text) > 64_000:
        return None
    return text + "\n"


ARCHIVE, SETUP, SCRIPT = "archive", "setup", "script"


def build_installer(*, store: PackageStore, platform_id: str, version: str, client: str, address: bundle.AgentAddress | None,
                    secret: str, ca_file: str | Path, work_dir: str | Path, form: str = ARCHIVE) -> Installer:
    """The installer for this client and platform, in a temporary file the
    caller deletes once sent. ``form``: the archive, or the single file."""
    if platform_id not in PLATFORM_BY_ID:
        raise UnknownPackage(f"Unknown platform {platform_id}")
    if address is None:
        raise NoPublicAddress("Set PUBLIC_URL: devices need the platform's address")
    platform = PLATFORM_BY_ID[platform_id]
    pinned = asset(version, platform_id)
    if form == SETUP and not setup.available(setup.extension_of(platform)):
        raise setup.SetupUnavailable(f"This platform cannot make the {platform.label} single-file installer: use the archive")
    package = store.path(version, platform_id)  # downloaded and checked if need be
    if form == SETUP:
        files = bundle.client_files(platform=platform, version=version, asset=pinned, client=client, address=address,
                                    secret=secret, ca_pem=server_ca(ca_file))
        return _made(work_dir, setup.setup_name(client, platform, version), lambda out, work: setup.write_setup(
            out, work, platform=platform, version=version, asset=pinned, package=package, client=client, files=files))
    Path(work_dir).mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=work_dir, prefix=".installer-")
    try:
        with os.fdopen(handle, "wb") as out:
            bundle.write_bundle(out, platform_id=platform_id, version=version, asset=pinned, package=package,
                                client=client, address=address, secret=secret, ca_pem=server_ca(ca_file))
    except Exception:
        os.unlink(temporary)
        raise
    name = bundle.bundle_name(client, platform, version)
    media_type = "application/zip" if name.endswith(".zip") else "application/gzip"
    return Installer(Path(temporary), name, media_type)


def build_uninstaller(*, uninstaller_id: str, client: str, address: bundle.AgentAddress | None, work_dir: str | Path,
                      form: str = SETUP) -> Installer:
    """What removes osquery from this client's machines: the single file, or
    the script it runs."""
    kind = next((u for u in setup.UNINSTALLERS if u.id == uninstaller_id), None)
    if kind is None:
        raise UnknownPackage(f"No uninstaller for {uninstaller_id}")
    if address is None:
        raise NoPublicAddress("Set PUBLIC_URL: the uninstaller tells the platform")
    script = bundle.uninstall_script(kind.system, address, client)
    name = f"v0cday-osquery-uninstall-{bundle.slug(client)}-{kind.id}"
    if form == SCRIPT:
        extension = "ps1" if kind.system == "windows" else "sh"
        return _made(work_dir, f"{name}.{extension}", lambda out, _work: out.write_bytes(script.encode()))
    if not setup.available(kind.extension):
        raise setup.SetupUnavailable(f"This platform cannot make the {kind.label} uninstaller: use the script")
    return _made(work_dir, f"{name}.{kind.extension}", lambda out, work: setup.write_uninstaller(
        out, work, uninstaller=kind, client=client, script=script))


def _made(work_dir: str | Path, name: str, write: Callable[[Path, Path], object]) -> Installer:
    """``write(file, empty folder)``; the folder, which may hold the secret,
    is only readable by this process and deleted at once."""
    Path(work_dir).mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=work_dir, prefix=".installer-")
    os.close(handle)
    work = Path(tempfile.mkdtemp(dir=work_dir, prefix=".making-")).resolve()
    try:
        write(Path(temporary), work)
    except Exception:
        os.unlink(temporary)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return Installer(Path(temporary), name, setup.MEDIA_TYPES.get(name.rsplit(".", 1)[-1], "application/octet-stream"))
