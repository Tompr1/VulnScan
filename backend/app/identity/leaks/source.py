"""
The port every leak provider implements (XposedOrNot, h8mail…).

search_domains() looks for every address of the given mail domains. A
domain the provider cannot search (not verified, subscription, error) goes
in the report's ``unavailable``; LeakSourceError means the provider cannot
be used at all (key refused, service down).
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from app.identity.leaks.domain import LeakReport


class LeakSourceError(Exception):
    """The provider cannot be used at all: nothing was checked."""


class LeakSource(Protocol):
    name: str

    def search_domains(self, domains: Sequence[str]) -> LeakReport: ...
