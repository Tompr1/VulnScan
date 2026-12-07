"""
The client's light CMDB, exported: every host v0cday scans in a folder and
every device it manages, with its business context as v0cday resolves it
(and where each value comes from), its open findings and their highest
priority. For a client without a CMDB it is a first one to hand over; its
columns are the ones the CMDB import recognizes, so it can be edited in a
spreadsheet and imported back.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.business_context.cmdb import parse_addresses, slug, target_host
from app.business_context.domain import EffectiveContext, Subject, SubjectKind
from app.business_context.index import FindingSubject, normalize_target
from app.business_context.inference import is_single_host
from app.business_context.repository import BusinessContextRepository
from app.business_context.workload import NO_PRIORITY, PRIORITY_KEYS, OpenFinding
from app.db import models

COLUMNS = (
    "Name", "IP address", "Serial number", "Type", "Folder", "Label", "Operating system", "Criticality",
    "Environment", "Exposure", "Business service", "Owner", "Criticality from", "Open findings", "Highest priority",
)
HOST_SCAN_TYPES = ("internal", "external")
_KIND_TEXT = {SubjectKind.ASSET: "folder", SubjectKind.TARGET: "target", SubjectKind.DEVICE: "device",
              SubjectKind.ACCOUNT: "account", SubjectKind.ZONE: "network zone"}
FORMATS = {
    "csv": ("text/csv; charset=utf-8", "csv"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
}


@dataclass(frozen=True)
class _Host:
    kind: str
    name: str
    address: str
    serial: str
    folder: str
    label: str
    system: str
    context: EffectiveContext
    findings: list[OpenFinding]


def rows(db: Session, workspace_id: int, findings: list[OpenFinding]) -> list[list[str]]:
    """One row per scanned host and managed device, in COLUMNS order."""
    repository = BusinessContextRepository(db)
    index = repository.load_index(workspace_id)
    folders = {asset_id: name for asset_id, name in db.execute(
        select(models.Asset.id, models.Asset.name).where(models.Asset.workspace_id == workspace_id))}
    by_target: dict[tuple, list[OpenFinding]] = {}
    by_device: dict[int, list[OpenFinding]] = {}
    for item in findings:
        if item.finding.device_id is not None:
            by_device.setdefault(item.finding.device_id, []).append(item)
        elif item.finding.directory_account_id is None:
            by_target.setdefault((item.asset_id, normalize_target(item.finding.target)), []).append(item)

    hosts: list[_Host] = []
    registered = {}
    for row in db.scalars(select(models.AssetTarget).where(models.AssetTarget.workspace_id == workspace_id)
                          .order_by(models.AssetTarget.asset_id, models.AssetTarget.id)):
        registered.setdefault((row.asset_id, normalize_target(row.target)), row)
    scanned = {
        (asset_id, normalize_target(target)): target
        for asset_id, target in db.execute(
            select(models.ScanJob.asset_id, models.ScanJob.target).where(
                models.ScanJob.workspace_id == workspace_id, models.ScanJob.asset_id.is_not(None),
                models.ScanJob.scan_type.in_(HOST_SCAN_TYPES),
            ).distinct()
        )
    }
    for key in sorted(set(registered) | set(scanned), key=lambda k: (folders.get(k[0], ""), k[1])):
        target = registered[key].target if key in registered else scanned[key]
        if not is_single_host(target):
            continue
        if key in registered:
            context = index.context_of(Subject(SubjectKind.TARGET, registered[key].id))
        else:
            context = index.context_for(FindingSubject(target=target, asset_id=key[0]))
        host = target_host(target)
        address = parse_addresses(host)
        hosts.append(_Host(
            kind="Scan target", name=host, address=address[0] if address else "", serial="",
            folder=folders.get(key[0], ""), label=(registered[key].name or "") if key in registered else "",
            system="", context=context, findings=by_target.get(key, []),
        ))
    for device in db.scalars(select(models.InventoryDevice).where(
        models.InventoryDevice.workspace_id == workspace_id, models.InventoryDevice.removed_at.is_(None),
    ).order_by(models.InventoryDevice.name, models.InventoryDevice.id)):
        hosts.append(_Host(
            kind="Managed device", name=device.name or "", address="", serial=device.serial_number or "",
            folder="", label="", system=" ".join(filter(None, (device.os_name, device.os_version))),
            context=index.context_of(Subject(SubjectKind.DEVICE, device.id)), findings=by_device.get(device.id, []),
        ))
    names = repository.names(workspace_id, {o.subject for h in hosts for o in h.context.origins.values()})
    return [_row(host, names) for host in hosts]


def _row(host: _Host, names: dict[Subject, str]) -> list[str]:
    values = host.context.values
    origin = host.context.origins.get("criticality")
    if values.criticality is None or origin is None:
        source = "not set (3 by default)"
    else:
        where = names.get(origin.subject, f"#{origin.subject.id}")
        source = f"{origin.source.value}, {_KIND_TEXT[origin.subject.kind]} {where}"
    worst = min((PRIORITY_KEYS.index(i.priority) for i in host.findings), default=None)
    return [
        host.name, host.address, host.serial, host.kind, host.folder, host.label, host.system,
        str(values.criticality) if values.criticality is not None else "",
        values.environment.value if values.environment else "",
        values.exposure.value if values.exposure else "",
        values.business_service or "", values.owner or "", source, str(len(host.findings)),
        "" if worst is None or PRIORITY_KEYS[worst] == NO_PRIORITY else PRIORITY_KEYS[worst],
    ]


def render(table: list[list[str]], fmt: str) -> bytes:
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, delimiter=";")
        writer.writerow(COLUMNS)
        writer.writerows([[_cell(v) for v in row] for row in table])
        return buffer.getvalue().encode("utf-8-sig")
    from openpyxl import Workbook
    from openpyxl.styles import Font

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "CMDB"
    sheet.append(list(COLUMNS))
    for cell in sheet[1]:
        cell.font = Font(bold=True)
    for row in table:
        sheet.append([_cell(v) for v in row])
    for column, width in zip("ABCDEFGHIJKLMNO", (28, 16, 18, 15, 18, 18, 20, 11, 12, 10, 22, 22, 34, 13, 15)):
        sheet.column_dimensions[column].width = width
    sheet.freeze_panes = "A2"
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def file_name(client: str, extension: str, now: datetime) -> str:
    return f"v0cday-cmdb-{slug(client, 40) or 'client'}-{now:%Y%m%d}.{extension}"


def _cell(value: str) -> str:
    """No formula injection when the export is opened in a spreadsheet."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value
