"""
Building a client's installer on demand: the checked official package, the
client's address and current secret, the platform's CA when it has its own.
Built into a temporary file each time (the secret may have changed), served,
then deleted.
"""
from __future__ import annotations

import logging
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from app.osquery import bundle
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


def build_installer(*, store: PackageStore, platform_id: str, version: str, client: str,
                    address: bundle.AgentAddress | None, secret: str, ca_file: str | Path, work_dir: str | Path) -> Installer:
    """The archive for this client and platform, in a temporary file the
    caller deletes once sent."""
    if platform_id not in PLATFORM_BY_ID:
        raise UnknownPackage(f"Unknown platform {platform_id}")
    if address is None:
        raise NoPublicAddress("Set PUBLIC_URL: devices need the platform's address")
    platform = PLATFORM_BY_ID[platform_id]
    pinned = asset(version, platform_id)
    package = store.path(version, platform_id)  # downloaded and checked if need be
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
