"""
Scan executors — one strategy per scan type.

Network scans (internal / external) run the plugin engine against a target
and need a profile. API and IaC scans are driven by an uploaded document
stored in the job's metadata, inventory scans by a fleet manager connection
(Intune…), and network device scans by what the client's probe read on the
device; none of them needs a profile.

An executor runs an assignment (``app.scan_jobs.assignment``) and needs no
database of its own, except the inventory and network device ones, which
work on what the platform holds and so only run on the platform.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any, Protocol

from app.scan_jobs.assignment import INVENTORY_CONNECTION_KEY, NETWORK_DEVICE_KEY, ScanAssignment
from app.scanner.engine import ProgressCallback, ScanEngine
from app.scanner.plugins.base import Finding
from app.scanner.resources import ScanResources
from app.scanner.target import ScanType

logger = logging.getLogger(__name__)

class ScanExecutor(Protocol):
    # Whether the workspace's automatic AI analysis may run on the findings.
    ai_analysis: bool

    async def execute(
        self, assignment: ScanAssignment, resources: ScanResources, progress: ProgressCallback
    ) -> list[Finding]: ...


class StandaloneScanner(Protocol):
    async def run_standalone(self, config: dict[str, Any], progress_callback: ProgressCallback | None = None) -> list[Finding]: ...


class EngineScanExecutor:
    ai_analysis = True

    def __init__(self, engine_factory: Callable[[], ScanEngine]) -> None:
        self._engine_factory = engine_factory

    async def execute(
        self, assignment: ScanAssignment, resources: ScanResources, progress: ProgressCallback
    ) -> list[Finding]:
        return await self._engine_factory().scan(
            assignment.target,
            assignment.profile,
            assignment.workspace_id,
            ScanType.parse(assignment.scan_type),
            progress_callback=progress,
            job_id=assignment.job_id,
            resources=resources,
        )


class StandaloneScanExecutor:
    ai_analysis = True

    def __init__(self, config_key: str, scanner_factory: Callable[[], StandaloneScanner]) -> None:
        self._config_key = config_key
        self._scanner_factory = scanner_factory

    async def execute(
        self, assignment: ScanAssignment, resources: ScanResources, progress: ProgressCallback
    ) -> list[Finding]:
        return await self._scanner_factory().run_standalone(
            assignment.scanner_config(self._config_key), progress_callback=progress
        )


class InventoryCollector(Protocol):
    def collect(self, connection_id: int, workspace_id: int) -> Any: ...


class InventoryAuditor(Protocol):
    def run(self, connection_id: int, workspace_id: int, job_id: int) -> list[Finding]: ...


class DirectoryCollector(Protocol):
    def is_enabled(self, connection_id: int, workspace_id: int) -> bool: ...

    def collect(self, connection_id: int, workspace_id: int) -> Any: ...


class ProtectionMonitor(Protocol):
    def check(self, connection_id: int, workspace_id: int) -> Any: ...


class LeakMonitor(Protocol):
    def is_enabled(self, connection_id: int, workspace_id: int) -> bool: ...

    def check(self, connection_id: int, workspace_id: int) -> Any: ...


class InventoryScanExecutor:
    """Collects a fleet manager inventory (devices, apps, versions), stores
    it, then audits it (support, versions, known CVEs): the findings are the
    issues of each device. When the connection opted in, the accounts of
    the same tenant's directory are collected and audited too (MFA, admins,
    inactivity…), with the leaked credentials Entra ID Protection detected
    (tenants with Entra ID P2) and, when opted in, its mail domains checked
    for data leaks, before the account audit. A collection or check failing
    is recorded on the connection and what was stored before is audited;
    no directory step fails the job."""

    # Inventory findings name users and devices, and validating outdated
    # software needs no AI: never send them to an AI provider automatically.
    ai_analysis = False
    COLLECT_ID = "inventory.collect"
    AUDIT_ID = "inventory.audit"
    DIRECTORY_ID = "identity.collect"
    LEAKS_ID = "identity.leaks"
    PROTECTION_ID = "identity.protection"
    ACCOUNT_AUDIT_ID = "identity.audit"

    def __init__(
        self,
        collector_factory: Callable[[], InventoryCollector],
        audit_factory: Callable[[], InventoryAuditor],
        directory_factory: Callable[[], DirectoryCollector] | None = None,
        account_audit_factory: Callable[[], InventoryAuditor] | None = None,
        leak_monitor_factory: Callable[[], LeakMonitor] | None = None,
        protection_factory: Callable[[], ProtectionMonitor] | None = None,
    ) -> None:
        self._collector_factory = collector_factory
        self._audit_factory = audit_factory
        self._directory_factory = directory_factory
        self._account_audit_factory = account_audit_factory
        self._leak_monitor_factory = leak_monitor_factory
        self._protection_factory = protection_factory

    async def execute(
        self, assignment: ScanAssignment, resources: ScanResources, progress: ProgressCallback
    ) -> list[Finding]:
        connection_id = assignment.meta.get(INVENTORY_CONNECTION_KEY)
        if not isinstance(connection_id, int):
            raise ValueError(f"inventory job #{assignment.job_id} does not name an inventory connection")
        workspace_id = assignment.workspace_id
        # Graph and endoflife.date clients are synchronous: keep them off the event loop.
        directory = self._directory_factory() if self._directory_factory else None
        with_directory = directory is not None and await asyncio.to_thread(directory.is_enabled, connection_id, workspace_id)
        with_account_audit = with_directory and self._account_audit_factory is not None
        leaks = self._leak_monitor_factory() if with_directory and self._leak_monitor_factory else None
        with_leaks = leaks is not None and await asyncio.to_thread(leaks.is_enabled, connection_id, workspace_id)
        with_protection = with_directory and self._protection_factory is not None
        steps = _Steps(progress, 2 + with_directory + with_protection + with_leaks + with_account_audit)

        await steps.run(self.COLLECT_ID, "Device inventory", self._collector_factory().collect, connection_id, workspace_id)
        if with_directory:
            await steps.run_optional(self.DIRECTORY_ID, "Directory accounts", directory.collect, connection_id, workspace_id)
        if with_protection:
            await steps.run_optional(self.PROTECTION_ID, "Entra ID Protection", self._protection_factory().check,
                                     connection_id, workspace_id)
        if with_leaks:
            await steps.run_optional(self.LEAKS_ID, "Data leaks", leaks.check, connection_id, workspace_id)
        findings = await steps.run(self.AUDIT_ID, "OS and software audit", self._audit_factory().run,
                                   connection_id, workspace_id, assignment.job_id)
        if with_account_audit:
            accounts = await steps.run_optional(self.ACCOUNT_AUDIT_ID, "Account audit", self._account_audit_factory().run,
                                                connection_id, workspace_id, assignment.job_id)
            findings += accounts or []
        return findings


class _Steps:
    """Runs the steps of a job one after the other, reporting their progress."""

    def __init__(self, progress: ProgressCallback, total: int) -> None:
        self._progress = progress
        self._total = total
        self._index = 0

    async def run(self, step_id: str, label: str, work: Callable[..., Any], *args: Any) -> Any:
        await self._progress(self._index, self._total, step_id, label, "running")
        result = await asyncio.to_thread(work, *args)
        await self._progress(self._index, self._total, step_id, label, "done")
        self._index += 1
        return result

    async def run_optional(self, step_id: str, label: str, work: Callable[..., Any], *args: Any) -> Any:
        """A step whose failure is logged and shown, the job going on; None then."""
        try:
            return await self.run(step_id, label, work, *args)
        except Exception as exc:
            logger.warning("Inventory step %s failed: %s", step_id, exc, exc_info=True)
            await self._progress(self._index, self._total, step_id, label, "error")
            self._index += 1
            return None


class DeviceAuditor(Protocol):
    def run(self, workspace_id: int, device_id: int) -> list[Finding]: ...


class NetworkDeviceScanExecutor:
    """Checks the version last read on a network device: known CVEs, end of
    support. Connects to nothing: the reading is the probe's
    (app.network_devices.checks), which leads to this scan."""

    # Its findings name the device and its serial number, and need no AI.
    ai_analysis = False
    AUDIT_ID = "network_device.audit"

    def __init__(self, audit_factory: Callable[[], DeviceAuditor]) -> None:
        self._audit_factory = audit_factory

    async def execute(
        self, assignment: ScanAssignment, resources: ScanResources, progress: ProgressCallback
    ) -> list[Finding]:
        device_id = assignment.meta.get(NETWORK_DEVICE_KEY)
        if not isinstance(device_id, int):
            raise ValueError("This target is no longer set up as a network device: its version cannot be checked")
        return await _Steps(progress, 1).run(self.AUDIT_ID, "Version checks", self._audit_factory().run,
                                             assignment.workspace_id, device_id)


def new_api_scanner() -> StandaloneScanner:
    from app.scanner.plugins import api_scanner

    return api_scanner.Check(api_scanner.META)


def new_iac_scanner() -> StandaloneScanner:
    from app.scanner.plugins import iac_scanner

    return iac_scanner.Check()


def default_executors(
    engine_factory: Callable[[], ScanEngine],
    inventory_collector_factory: Callable[[], InventoryCollector],
    inventory_audit_factory: Callable[[], InventoryAuditor],
    directory_collector_factory: Callable[[], DirectoryCollector] | None = None,
    account_audit_factory: Callable[[], InventoryAuditor] | None = None,
    leak_monitor_factory: Callable[[], LeakMonitor] | None = None,
    protection_factory: Callable[[], ProtectionMonitor] | None = None,
    *,
    device_audit_factory: Callable[[], DeviceAuditor],
) -> dict[ScanType, ScanExecutor]:
    network = EngineScanExecutor(engine_factory)
    return {
        ScanType.INTERNAL: network,
        ScanType.EXTERNAL: network,
        ScanType.API: StandaloneScanExecutor("api_scanner_config", new_api_scanner),
        ScanType.IAC: StandaloneScanExecutor("iac_scanner_config", new_iac_scanner),
        ScanType.INVENTORY: InventoryScanExecutor(
            inventory_collector_factory, inventory_audit_factory, directory_collector_factory, account_audit_factory,
            leak_monitor_factory, protection_factory,
        ),
        ScanType.NETWORK_DEVICE: NetworkDeviceScanExecutor(device_audit_factory),
    }
