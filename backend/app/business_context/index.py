"""
Everything a client knows about its business context, loaded once, and the
subject a finding hits.

A scan finding hits its job's target: the matching target of the job's asset
when there is one, else the asset itself, then the asset's folders up to the
root. With no asset, every asset holding that target is a candidate and the
most critical one counts. A device or account finding hits that device or
account.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from app.business_context.domain import (
    ContextEntry,
    EffectiveContext,
    Subject,
    SubjectKind,
    resolve,
)


def normalize_target(target: str) -> str:
    return target.strip().lower()


@dataclass(frozen=True)
class AssetNode:
    id: int
    parent_id: int | None = None
    sla_overrides: Mapping[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class TargetNode:
    id: int
    asset_id: int
    target: str


@dataclass(frozen=True)
class FindingSubject:
    """What a finding is about, as stored on it and its job."""

    target: str = ""
    asset_id: int | None = None
    device_id: int | None = None
    account_id: int | None = None


class ContextIndex:
    def __init__(
        self,
        entries: Iterable[ContextEntry] = (),
        assets: Iterable[AssetNode] = (),
        targets: Iterable[TargetNode] = (),
        client_sla_days: Mapping[str, int] | None = None,
    ) -> None:
        self._client_sla_days = dict(client_sla_days or {})
        self._entries: dict[Subject, list[ContextEntry]] = defaultdict(list)
        for entry in entries:
            self._entries[entry.subject].append(entry)
        self._assets = {asset.id: asset for asset in assets}
        self._target_by_asset: dict[tuple[int, str], TargetNode] = {}
        self._targets_by_value: dict[str, list[TargetNode]] = defaultdict(list)
        self._targets_by_id: dict[int, TargetNode] = {}
        for node in sorted(targets, key=lambda t: t.id):
            self._targets_by_id[node.id] = node
            key = normalize_target(node.target)
            self._target_by_asset.setdefault((node.asset_id, key), node)
            self._targets_by_value[key].append(node)

    def chain_of(self, subject: Subject) -> list[Subject]:
        """``subject`` then everything it inherits from, nearest first."""
        if subject.kind is SubjectKind.TARGET:
            node = self._targets_by_id.get(subject.id)
            return [subject, *self._asset_chain(node.asset_id)] if node else [subject]
        if subject.kind is SubjectKind.ASSET:
            return self._asset_chain(subject.id) or [subject]
        return [subject]

    def context_of(self, subject: Subject) -> EffectiveContext:
        return self._resolve(self.chain_of(subject))

    def context_for(self, finding: FindingSubject) -> EffectiveContext:
        candidates = self._chains_for(finding) or [[]]
        contexts = [self._resolve(chain) for chain in candidates]
        return max(contexts, key=lambda c: (c.criticality, c.is_known))

    def entries_of(self, subject: Subject) -> list[ContextEntry]:
        return list(self._entries.get(subject, ()))

    def _chains_for(self, finding: FindingSubject) -> list[list[Subject]]:
        if finding.device_id is not None:
            return [[Subject(SubjectKind.DEVICE, finding.device_id)]]
        if finding.account_id is not None:
            return [[Subject(SubjectKind.ACCOUNT, finding.account_id)]]
        key = normalize_target(finding.target)
        if finding.asset_id is not None:
            node = self._target_by_asset.get((finding.asset_id, key))
            head = [Subject(SubjectKind.TARGET, node.id)] if node else []
            return [head + self._asset_chain(finding.asset_id)]
        return [
            [Subject(SubjectKind.TARGET, node.id), *self._asset_chain(node.asset_id)]
            for node in self._targets_by_value.get(key, ())
        ]

    def _resolve(self, chain: Sequence[Subject]) -> EffectiveContext:
        return resolve(chain, self._entries, self._sla_overrides(chain), self._client_sla_days)

    def _asset_chain(self, asset_id: int) -> list[Subject]:
        chain: list[Subject] = []
        seen: set[int] = set()
        current: int | None = asset_id
        while current is not None and current not in seen:
            seen.add(current)
            chain.append(Subject(SubjectKind.ASSET, current))
            node = self._assets.get(current)
            current = node.parent_id if node else None
        return chain

    def _sla_overrides(self, chain: Sequence[Subject]) -> dict[str, int]:
        """Deadlines per priority, the nearest asset that sets one winning."""
        merged: dict[str, int] = {}
        for subject in chain:
            if subject.kind is SubjectKind.ASSET and subject.id in self._assets:
                for key, days in self._assets[subject.id].sla_overrides.items():
                    merged.setdefault(key, days)
        return merged
