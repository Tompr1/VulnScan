"""
The report of a client's network devices: their state, then what to fix, the
same gap told once with every device it concerns. PDF, Excel or CSV.

Made from the findings: no part of a configuration is in it.
"""
from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from xml.sax.saxutils import escape

from app.core.spreadsheet import safe_cell
from app.network_devices.commands import Platform
from app.network_devices.domain import Outcome
from app.network_devices.fleet import SEVERITIES, FleetDevice

FORMATS = {
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv; charset=utf-8",
}
_COLUMNS = ("Device", "Address", "Folder", "System", "Version", "Support", "Known CVEs", "Exploited", "Configuration",
            "Critical", "High", "Medium", "Low", "Last read")
_DETAILS = ("Type", "Model", "Serial number", "Last attempt")
_SUPPORT = {"ended": "Ended", "ending": "Ends soon", None: ""}


@dataclass(frozen=True)
class ToFix:
    severity: str
    title: str
    remediation: str
    devices: tuple[str, ...]


@dataclass(frozen=True)
class FleetReport:
    client: str
    devices: Sequence[FleetDevice]
    now: datetime

    def file_name(self, extension: str) -> str:
        return f"v0cday-network-devices-{self.now:%Y%m%d}.{extension}"

    def row(self, d: FleetDevice) -> list[str | int]:
        read, scanned = d.identity, d.findings is not None
        counts = d.counts()
        score = d.score
        return [
            d.name, d.target.target, d.folder,
            Platform(read.platform).label if read else "Not read yet", read.version if read else "", _SUPPORT[d.support],
            d.cve_count if d.cve_count is not None else ("Not checked" if scanned else ""), "yes" if d.exploited else "",
            f"{score['grade']} ({score['score']}/100)" if score else "",
            *(counts[s] if scanned else "" for s in SEVERITIES), f"{read.read_at:%Y-%m-%d}" if read else "",
        ]

    def details(self, d: FleetDevice) -> list[str]:
        read = d.identity
        return [d.to_dict()["kind_label"], (read.model if read else None) or "", (read.serial_number if read else None) or "",
                _last_attempt(d)]

    def to_fix(self) -> list[ToFix]:
        """The most serious first, then what concerns most devices."""
        grouped: dict[tuple[str, str, str], list[str]] = {}
        for d in self.devices:
            for f in d.findings or ():
                # Without the paragraph on deadlines every finding ends with.
                fix = f.remediation.split("[SLA POLICY]")[0].strip()
                grouped.setdefault((f.severity, f.title, fix), []).append(f"{d.name} ({d.target.target})")
        found = [ToFix(severity, title, fix, tuple(names)) for (severity, title, fix), names in grouped.items()]
        return sorted(found, key=lambda t: (SEVERITIES.index(t.severity), -len(t.devices), t.title))

    def summary(self) -> list[str]:
        def those(devices: list[FleetDevice], what: str) -> list[str]:
            return [f"{what}: {len(devices)} ({', '.join(d.name for d in devices[:10])}"
                    f"{', …' if len(devices) > 10 else ''})."] if devices else []

        return [
            f"{len(self.devices)} network device{'' if len(self.devices) == 1 else 's'}.",
            *those([d for d in self.devices if d.exploited], "With a vulnerability attackers already use"),
            *those([d for d in self.devices if d.support == "ended"], "No longer supported by the vendor"),
            *those([d for d in self.devices if d.score and d.score["grade"] in "DEF"], "Configuration scored D or below"),
            *those([d for d in self.devices if d.identity is None], "Never read, so not checked"),
            *those([d for d in self.devices if d.identity is not None and _last_attempt(d)],
                   "Last reading failed, so shown as of the one before"),
        ]


def _last_attempt(d: FleetDevice) -> str:
    """What went wrong the last time, or nothing."""
    check = d.check
    if check is None or not check.outcome or check.outcome == Outcome.CONNECTED.value:
        return ""
    return check.detail or check.outcome.replace("_", " ").capitalize()


def render(report: FleetReport, fmt: str) -> bytes:
    return {"csv": _csv, "xlsx": _xlsx, "pdf": _pdf}[fmt](report)


def _safe(row: Sequence[str | int]) -> list[str | int]:
    return [safe_cell(v) if isinstance(v, str) else v for v in row]


def _csv(report: FleetReport) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow([*_COLUMNS, *_DETAILS])
    for d in report.devices:
        writer.writerow(_safe([*report.row(d), *report.details(d)]))
    return buffer.getvalue().encode("utf-8-sig")  # Excel reads the accents


def _xlsx(report: FleetReport) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    def fill(sheet, header: Sequence[str], rows: Sequence[Sequence[str | int]], widths: Sequence[int]) -> None:
        sheet.append(list(header))
        for cell in sheet[1]:
            cell.font, cell.fill = Font(bold=True), PatternFill("solid", fgColor="E8ECF2")
        for row in rows:
            sheet.append(_safe(row))
        for column, width in zip(sheet.columns, widths):
            sheet.column_dimensions[column[0].column_letter].width = width
        sheet.freeze_panes = "A2"

    workbook = Workbook()
    devices = workbook.active
    devices.title = "Devices"
    fill(devices, (*_COLUMNS, *_DETAILS), [[*report.row(d), *report.details(d)] for d in report.devices],
         (26, 18, 20, 26, 16, 12, 13, 10, 16, 9, 9, 9, 9, 12, 20, 22, 22, 50))
    fixes = workbook.create_sheet("To fix")
    fill(fixes, ("Severity", "What", "Devices", "Which", "How to fix it"),
         [[t.severity, t.title, len(t.devices), "\n".join(t.devices)[:30000], t.remediation[:30000]] for t in report.to_fix()],
         (10, 60, 9, 40, 90))
    for row in fixes.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def _pdf(report: FleetReport) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm, title="v0cday — Network devices")
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=18, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9.5)
    meta = ParagraphStyle("meta", parent=body, textColor=colors.HexColor("#6e7785"))
    code = ParagraphStyle("code", parent=body, fontName="Courier", fontSize=8, leading=10, leftIndent=8)

    flow = [Paragraph("Network devices", h1),
            Paragraph(escape(f"Client: {report.client} · {report.now:%Y-%m-%d %H:%M} UTC"), meta),
            Paragraph("Summary", h2), *(Paragraph(escape(line), body) for line in report.summary())]
    if report.devices:
        flow.append(Paragraph("Devices", h2))
        table = Table([[Paragraph(f"<b>{c}</b>", small) for c in _COLUMNS],
                       *([Paragraph(escape(str(v)), small) for v in report.row(d)] for d in report.devices)],
                      colWidths=[w * mm for w in (33, 26, 25, 26, 20, 16, 17, 17, 23, 13, 11, 14, 10, 16)], repeatRows=1)
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0d6de")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecf2")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ]))
        flow.append(table)
        flow.append(Spacer(1, 4))
        flow.append(Paragraph("The configuration score is about the settings only, not the known CVEs. CVEs are matched from the "
                              "version alone: some may concern a feature a device does not use.", meta))
    to_fix = report.to_fix()
    if to_fix:
        flow.append(Paragraph("What to fix", h2))
    for n, t in enumerate(to_fix, 1):
        item = [Paragraph(f"<b>{n}. [{t.severity}] {escape(t.title)}</b>", body), Paragraph(escape(", ".join(t.devices)), meta)]
        fix = escape(t.remediation[:4000]).replace("\n", "<br/>").replace("  ", "&nbsp;&nbsp;")
        if fix:
            item.append(Paragraph(fix, code))
        flow += [KeepTogether(item), Spacer(1, 6)]
    doc.build(flow)
    return buffer.getvalue()
