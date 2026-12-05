"""
h8mail (https://github.com/khast3x/h8mail, 2.5.6) as a leak source, for the
paid providers it knows how to search by domain: Snusbase, Dehashed,
Leak-Lookup (private key) and BreachDirectory. HIBP is not asked through
h8mail: it searches HIBP address by address, without breach dates nor
infostealer logs (app.identity.leaks.hibp does).

How it is run, and why:
- from its own directory (H8MAIL_PATH, /opt/h8mail in the image, see the
  Dockerfile), outside the application's packages: its wheel also installs
  a top-level "tests" package;
- in a subprocess, one per domain, in a temporary directory deleted
  afterwards: h8mail prints what it finds (passwords included) and calls
  exit(); its output is read, never logged;
- through its library entry point, not its CLI main(), which asks GitHub
  for the latest version on every run without a timeout;
- keys in a 0600 configuration file, never on the command line (visible to
  every process of the machine), with -sk so that it does not query
  scylla.so and hunter.io by default;
- local breach compilations (-lb, -gz, -bc) are never used.

What it returns, and its limits: h8mail's JSON groups results by provider
entry, but in domain mode it writes an address only the first time it sees
it and a source only once, and Leak-Lookup mixes every address of a leaked
database in one group. So an exposure here is per (provider, address),
whether a password or hash came with it when that can be told (None
otherwise), with no date. Provider errors are printed, not raised: they are
recognised from the output and reported as unavailable — except
Leak-Lookup's, which h8mail does not print at all. Passwords are never
kept: only their presence.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.identity.leaks.domain import LeakExposure, LeakReport
from app.identity.leaks.source import LeakSourceError

logger = logging.getLogger(__name__)

SOURCE_NAME = "h8mail"
TIMEOUT_SECONDS = 300
# Where h8mail is installed (pip install --target), away from the app's packages.
H8MAIL_PATH = os.environ.get("H8MAIL_PATH", "/opt/h8mail")
# Configuration keys of the providers it may use (h8mail_config.ini names).
PROVIDER_KEYS = ("snusbase_token", "dehashed_email", "dehashed_key", "leak-lookup_priv",
                 "breachdirectory_user", "breachdirectory_pass")
# h8mail's result prefixes: provider, and the keys of an address and of a secret.
_PROVIDERS = {"SNUS": "snusbase", "DHASHD": "dehashed", "LKLP": "leak-lookup", "BREACHDR": "breachdirectory"}
_ADDRESS_KEYS = {"RELATED", "EMAIL"}
_SECRET_KEYS = {"PASSWORD", "PASS", "HASH", "HASH_SALT"}
_TITLES = {"snusbase": "Snusbase", "dehashed": "DeHashed", "leak-lookup": "Leak-Lookup", "breachdirectory": "BreachDirectory"}
# Lines h8mail prints when a provider fails.
_ERRORS = {
    "snusbase": ("[snusbase]>", "Snusbase error"),
    "dehashed": ("Dehashed error", "Missing Dehashed email"),
    "leak-lookup": ("Leak-lookup error", "Leaklookup does not support"),
    "breachdirectory": ("Breachdirectory error", "Breachdirectory does not support"),
}
# Runs h8mail without its banner nor its GitHub version check.
_ENTRY = "import sys; from h8mail.utils.run import h8mail, parse_args; h8mail(parse_args(sys.argv[1:]))"


@dataclass(frozen=True)
class H8mailRun:
    returncode: int
    stdout: str
    results: dict[str, Any] | None  # the JSON file, None when not written


Runner = Callable[[str, Mapping[str, str]], H8mailRun]


def h8mail_installed(install_path: str | None = None) -> bool:
    return Path(install_path or H8MAIL_PATH, "h8mail").is_dir()


def run_h8mail(domain: str, keys: Mapping[str, str], install_path: str | None = None) -> H8mailRun:
    """One domain search, in a throwaway directory."""
    install_path = install_path or H8MAIL_PATH
    if not h8mail_installed(install_path):
        raise LeakSourceError(f"h8mail is not installed in {install_path} (see the backend Dockerfile)")
    with tempfile.TemporaryDirectory(prefix="h8mail-") as workdir:
        config, output = Path(workdir) / "h8mail_config.ini", Path(workdir) / "results.json"
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write("[h8mail]\n" + "".join(f"{name} = {value}\n" for name, value in keys.items()))
        command = [sys.executable, "-c", _ENTRY, "-t", domain, "-q", "domain", "-sk", "-c", str(config), "-j", str(output)]
        try:
            done = subprocess.run(command, cwd=workdir, capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
                                  env={"PATH": os.environ.get("PATH", ""), "HOME": workdir, "PYTHONPATH": install_path})
        except subprocess.TimeoutExpired as exc:
            raise LeakSourceError(f"h8mail did not finish within {TIMEOUT_SECONDS} s on {domain}") from exc
        results = json.loads(output.read_text()) if output.exists() else None
        return H8mailRun(done.returncode, done.stdout, results)


class H8mailLeakSource:
    name = SOURCE_NAME

    def __init__(self, keys: Mapping[str, str], run: Runner = run_h8mail) -> None:
        self._keys = {name: value for name, value in keys.items() if name in PROVIDER_KEYS and value}
        if not self._keys:
            raise ValueError("h8mail needs the key of at least one provider")
        self._run = run

    @property
    def providers(self) -> tuple[str, ...]:
        enabled = []
        if "snusbase_token" in self._keys:
            enabled.append("snusbase")
        if {"dehashed_email", "dehashed_key"} <= self._keys.keys():
            enabled.append("dehashed")
        if "leak-lookup_priv" in self._keys:
            enabled.append("leak-lookup")
        if {"breachdirectory_user", "breachdirectory_pass"} <= self._keys.keys():
            enabled.append("breachdirectory")
        return tuple(enabled)

    def search_domains(self, domains: Sequence[str]) -> LeakReport:
        exposures: list[LeakExposure] = []
        unavailable: list[str] = []
        for domain in domains:
            try:
                run = self._run(domain, self._keys)
            except (OSError, ValueError, LeakSourceError) as exc:  # h8mail missing, timeout, bad JSON
                unavailable.append(f"{domain}: h8mail failed ({exc})")
                continue
            if run.results is None:
                unavailable.append(f"{domain}: h8mail wrote no result (exit code {run.returncode})")
                continue
            exposures += parse_results(run.results, domain)
            unavailable += [f"{domain}: {_TITLES[p]} returned an error (through h8mail)"
                            for p in failed_providers(run.stdout) if p in self.providers]
        return LeakReport.of(SOURCE_NAME, exposures, unavailable)


def failed_providers(stdout: str) -> list[str]:
    return [provider for provider, markers in _ERRORS.items() if any(marker in stdout for marker in markers)]


def parse_results(results: Mapping[str, Any], domain: str) -> list[LeakExposure]:
    """Exposures of the domain's addresses in h8mail's JSON, one per
    (provider, address). The secrets are looked at, never kept."""
    suffix = "@" + domain.lower()
    sources: dict[tuple[str, str], set[str]] = defaultdict(set)
    secrets: dict[tuple[str, str], list[bool | None]] = defaultdict(list)
    for target in results.get("targets") or ():
        for group in target.get("data") or ():
            entries = [_entry(item) for item in group if isinstance(item, str)]
            by_provider: dict[str, list[tuple[str, str]]] = defaultdict(list)
            for prefix, key, value in filter(None, entries):
                by_provider[_PROVIDERS[prefix]].append((key, value))
            for provider, items in by_provider.items():
                emails = {v.strip().lower() for k, v in items if k in _ADDRESS_KEYS and v.strip().lower().endswith(suffix)}
                has_secret = any(k in _SECRET_KEYS and v.strip() for k, v in items)
                # Several addresses in one group: whose secret it is cannot be told.
                secret = has_secret if len(emails) == 1 or not has_secret else None
                names = {v.strip() for k, v in items if k == "SOURCE" and v.strip() and v.strip() != "N/A"}
                for email in emails:
                    sources[provider, email] |= names
                    secrets[provider, email].append(secret)
    exposures = []
    for (provider, email), seen in secrets.items():
        exposed = True if True in seen else None if None in seen else False
        origins = sorted(sources[provider, email])
        title = _TITLES[provider] + (f" ({', '.join(origins[:5])})" if origins else "")
        try:
            exposures.append(LeakExposure(email, provider, provider, title, password_exposed=exposed))
        except ValueError:
            logger.warning("Skipping an invalid address returned by %s", provider)
    return exposures


def _entry(item: str) -> tuple[str, str, str] | None:
    """("SNUS", "PASSWORD", value) from "SNUS_PASSWORD:value"."""
    label, _, value = item.partition(":")
    prefix, _, key = label.partition("_")
    return (prefix, key, value) if prefix in _PROVIDERS and key else None
