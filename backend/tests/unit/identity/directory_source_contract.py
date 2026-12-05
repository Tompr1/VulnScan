"""
Contract every DirectorySource must satisfy (Liskov): the same assertions
run against each connector — Entra ID now, Google Workspace or Active
Directory later — so they are interchangeable for the sync and the audit.
"""
from app.identity.domain import DirectoryAccount, DirectorySnapshot
from app.identity.source import DirectoryCheck


def assert_satisfies_directory_source_contract(source) -> DirectorySnapshot:
    assert isinstance(source.name, str) and source.name

    checks = source.check_access()
    snapshot = source.collect()

    assert checks and all(isinstance(check, DirectoryCheck) for check in checks)
    assert any(check.required for check in checks), "the account list itself is required"
    assert isinstance(snapshot, DirectorySnapshot)
    assert snapshot.source == source.name
    assert snapshot.collected_at.tzinfo is not None
    assert snapshot.skipped >= 0
    ids = [account.external_id for account in snapshot.accounts]
    assert len(ids) == len(set(ids)), "an account appears once per snapshot"
    assert all(isinstance(account, DirectoryAccount) for account in snapshot.accounts)
    return snapshot
