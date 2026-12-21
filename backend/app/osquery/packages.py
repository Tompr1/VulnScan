"""
The official osquery packages the platform hands out, unmodified.

Each version a client may choose is pinned here with the SHA-256 of every
package, as GitHub publishes it for the osquery release
(https://github.com/osquery/osquery/releases). The platform downloads a
package the first time it is asked for, checks it against this digest, and
keeps it; every use checks it again. Adding a version is a change of this
file: nothing downloaded is trusted for what it says about itself.

OSQUERY_PACKAGE_BASE_URL may name a mirror (a platform without access to
GitHub): the digests still decide.
"""
from __future__ import annotations

import hashlib
import logging
import os
import tempfile
import threading
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

logger = logging.getLogger("v0cday.osquery.packages")

GITHUB_RELEASES = "https://github.com/osquery/osquery/releases/download"


@dataclass(frozen=True)
class Platform:
    id: str
    label: str
    system: str  # windows | macos | linux
    kind: str  # msi | zip | pkg | deb | rpm


PLATFORMS: tuple[Platform, ...] = (
    Platform("windows-x64", "Windows (x64)", "windows", "msi"),
    Platform("windows-arm64", "Windows (ARM64)", "windows", "zip"),
    Platform("macos", "macOS (Apple silicon and Intel)", "macos", "pkg"),
    Platform("linux-deb-x64", "Linux .deb (x86_64)", "linux", "deb"),
    Platform("linux-deb-arm64", "Linux .deb (ARM64)", "linux", "deb"),
    Platform("linux-rpm-x64", "Linux .rpm (x86_64)", "linux", "rpm"),
    Platform("linux-rpm-arm64", "Linux .rpm (ARM64)", "linux", "rpm"),
)
PLATFORM_BY_ID = {p.id: p for p in PLATFORMS}


@dataclass(frozen=True)
class Asset:
    name: str
    sha256: str
    size: int


def _release(version: str, digests: dict[str, tuple[str, int]]) -> dict[str, Asset]:
    names = {
        "windows-x64": f"osquery-{version}.msi",
        "windows-arm64": f"osquery-{version}.windows_arm64.zip",
        "macos": f"osquery-{version}.pkg",
        "linux-deb-x64": f"osquery_{version}-1.linux_amd64.deb",
        "linux-deb-arm64": f"osquery_{version}-1.linux_arm64.deb",
        "linux-rpm-x64": f"osquery-{version}-1.linux.x86_64.rpm",
        "linux-rpm-arm64": f"osquery-{version}-1.linux.aarch64.rpm",
    }
    return {platform: Asset(names[platform], *digests[platform]) for platform in names}


# Newest first. Checked against GitHub's published digests on 2026-12-20.
# 5.24.0 is left out: superseded by 5.24.1 within three weeks.
RELEASES: dict[str, dict[str, Asset]] = {
    "5.24.1": _release("5.24.1", {
        "windows-x64": ("36cc35dea559270c48040d894adde22785150bd2fcfe8f2489b86ead4688b004", 20844544),
        "windows-arm64": ("a14a5d605298eb1eee90c9df59da341114d8b1b2014b3cfe557fa66940a83c6f", 14412882),
        "macos": ("950cc119f68c4d292f3e9407171205633e7174e13fc14ab593f48c75d907bd4f", 16877491),
        "linux-deb-x64": ("c6a37aec1156712cce0fafeb01a3697a2b73a1863a2b39fc3473b07600aea68d", 29865994),
        "linux-deb-arm64": ("6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64", 27773414),
        "linux-rpm-x64": ("e0ba6a45327a5abdfa42b4ae9f37637af5c4006d588061940668358f80d59244", 29736325),
        "linux-rpm-arm64": ("e6cb11f99fde4329edfaf0000aa57997fe52365251848f9f47780e4446b8eea9", 27723013),
    }),
    "5.23.1": _release("5.23.1", {
        "windows-x64": ("bb3adc9f32f257147855404d24bceebcd8baf6e65f4d4ca43e186f4a85fa6ed3", 19984384),
        "windows-arm64": ("0913d05cc3fc92dd9253c945caacde10a776408f267cc1cc853a05de24dba900", 13634280),
        "macos": ("9f40cea0358759ab2ee871c577055657e3cc2c7cbe5c1247f764245941178aa6", 25917400),
        "linux-deb-x64": ("1431a9a6394657eba3cdd3476a462a6fe9721fc3664a70f23efcf7e37816787a", 33037000),
        "linux-deb-arm64": ("062df9b6432ca1b374e80b24b54f027e224f1300d8bf6338182ec40f41b7975d", 30999764),
        "linux-rpm-x64": ("500e3ba0eb0f2087002acbb82481320f7c131e217f5b525df1c5b4490c43bf4f", 32889073),
        "linux-rpm-arm64": ("499d3009647c42013c42043ac08bad6cc2aa0fe2f8da53b45a3fa601563b9df0", 30945997),
    }),
    "5.22.1": _release("5.22.1", {
        "windows-x64": ("91238c6f7543979e59d88886d61e8e7a222f6595f89b24bfac385d31433f7a02", 19918848),
        "windows-arm64": ("5909552058b3d2986782c3dd618e7d6138c5ed11cfaac8e7f4d4280312b049e5", 13569371),
        "macos": ("63118ae94aa4292c7b302a69a121e197d120eafcfcb186fd3ebeccb1b0c06129", 25894370),
        "linux-deb-x64": ("55f8d4687f5dc31b93c14e6cd7f4122a033ca21bf1b93d9b8be3598785e12518", 33024490),
        "linux-deb-arm64": ("e743fab9dea2dd07859667d68811ac74a3b277a52315b8b5b4a36ada9f113a49", 30982546),
        "linux-rpm-x64": ("153d7462faf9111fd89a1c06248232e2df537850d01309e1048509b110259a7b", 32878362),
        "linux-rpm-arm64": ("6412f63d29f25d6190a82f5e5312d8dd1749134078b76221f64df4368e695009", 30935027),
    }),
}
VERSIONS = tuple(RELEASES)
DEFAULT_VERSION = VERSIONS[0]


def chosen_version(version: str | None) -> str:
    """A client's version, or the newest when it chose none or one no longer
    offered."""
    return version if version in VERSIONS else DEFAULT_VERSION


class UnknownPackage(LookupError):
    pass


class PackageUnavailable(RuntimeError):
    """The package could not be downloaded, or is not the one pinned."""


def asset(version: str, platform: str) -> Asset:
    try:
        return RELEASES[version][platform]
    except KeyError:
        raise UnknownPackage(f"No osquery {version} package for {platform}") from None


Fetch = Callable[[str], BinaryIO]


def _urlopen(url: str) -> BinaryIO:
    request = urllib.request.Request(url, headers={"User-Agent": "v0cday"})
    return urllib.request.urlopen(request, timeout=60)  # noqa: S310 (https, fixed host or the configured mirror)


class PackageStore:
    """The official packages, downloaded once into ``directory`` and checked
    against their pinned digest before every use."""

    _CHUNK = 1024 * 1024

    def __init__(self, directory: str | Path, base_url: str = GITHUB_RELEASES, fetch: Fetch = _urlopen) -> None:
        self._directory = Path(directory)
        self._base_url = base_url.rstrip("/")
        self._fetch = fetch
        self._locks: dict[str, threading.Lock] = {}
        self._locks_lock = threading.Lock()

    def path(self, version: str, platform: str) -> Path:
        """The checked package, downloaded first if need be."""
        pinned = asset(version, platform)
        target = self._directory / version / pinned.name
        with self._lock(f"{version}/{pinned.name}"):
            if target.is_file():
                if _digest(target) == pinned.sha256:
                    return target
                logger.warning("Cached osquery package %s does not match its digest: downloading it again", pinned.name)
                target.unlink()
            self._download(pinned, version, target)
        return target

    def cached(self, version: str, platform: str) -> bool:
        pinned = asset(version, platform)
        return (self._directory / version / pinned.name).is_file()

    def _download(self, pinned: Asset, version: str, target: Path) -> None:
        url = f"{self._base_url}/{version}/{pinned.name}"
        target.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=".download-")
        digest, size = hashlib.sha256(), 0
        try:
            with os.fdopen(handle, "wb") as out:
                try:
                    with self._fetch(url) as response:
                        while chunk := response.read(self._CHUNK):
                            size += len(chunk)
                            if size > pinned.size:
                                raise PackageUnavailable(f"{pinned.name} is larger than the official package")
                            digest.update(chunk)
                            out.write(chunk)
                except PackageUnavailable:
                    raise
                except Exception as exc:  # network, HTTP error, timeout
                    raise PackageUnavailable(f"Could not download {pinned.name}: {exc}") from exc
            if digest.hexdigest() != pinned.sha256:
                raise PackageUnavailable(f"{pinned.name} does not match the official SHA-256: refused")
            os.replace(temporary, target)
            logger.info("Downloaded osquery package %s (%d bytes, SHA-256 checked)", pinned.name, size)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _lock(self, key: str) -> threading.Lock:
        with self._locks_lock:
            return self._locks.setdefault(key, threading.Lock())


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()
