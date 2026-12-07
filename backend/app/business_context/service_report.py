"""
The report of one business service, for the people who own it: what is
open on it, by business priority, which deadlines are passed, and how to
fix each finding. CSV, Markdown, Excel or PDF.
"""
from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from xml.sax.saxutils import escape

from app.business_context.cmdb import slug
from app.business_context.workload import PRIORITY_KEYS, OpenFinding

FORMATS = {
    "csv": ("text/csv; charset=utf-8", "csv"),
    "md": ("text/markdown; charset=utf-8", "md"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    "pdf": ("application/pdf", "pdf"),
}
NO_SERVICE = "Without a business service"
_PRIORITY_TEXT = {"P1": "P1", "P2": "P2", "P3": "P3", "P4": "P4", "none": "No priority"}
_COLUMNS = ("Priority", "Deadline", "Severity", "Finding", "Asset", "Owner", "KEV", "First seen")


@dataclass(frozen=True)
class ServiceReport:
    client: str
    service: str | None
    items: Sequence[OpenFinding]
    now: datetime

    @property
    def title(self) -> str:
        return self.service or NO_SERVICE

    @property
    def owners(self) -> list[str]:
        return sorted({i.owner for i in self.items if i.owner})

    @property
    def criticality(self) -> int | None:
        return max((i.context.criticality for i in self.items), default=None)

    def counts(self) -> dict[str, tuple[int, int]]:
        found = {key: [0, 0] for key in PRIORITY_KEYS}
        for item in self.items:
            found[item.priority][0] += 1
            found[item.priority][1] += item.overdue(self.now)
        return {key: (n, late) for key, (n, late) in found.items()}

    def deadline(self, item: OpenFinding) -> str:
        due, left = item.due_at, item.days_left(self.now)
        if due is None:
            return "—"
        if left < 0:
            return f"{due:%Y-%m-%d} ({_days(-left)} late)"
        if left == 0:
            return f"{due:%Y-%m-%d} (today)"
        return f"{due:%Y-%m-%d} ({_days(left)} left)"

    def row(self, item: OpenFinding) -> list[str]:
        f = item.finding
        return [_PRIORITY_TEXT[item.priority], self.deadline(item), f.severity, f.title, item.subject,
                item.owner or "", "yes" if f.is_kev else "", f"{item.first_seen:%Y-%m-%d}"]

    def file_name(self, extension: str) -> str:
        return f"v0cday-service-{slug(self.title) or 'service'}-{self.now:%Y%m%d}.{extension}"


def _days(n: int) -> str:
    return f"{n} day" if n == 1 else f"{n} days"


def render(report: ServiceReport, fmt: str) -> bytes:
    return {"csv": _csv, "md": _markdown, "xlsx": _xlsx, "pdf": _pdf}[fmt](report)


def _csv(report: ServiceReport) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow([*_COLUMNS, "Remediation"])
    for item in report.items:
        writer.writerow([*map(_cell, report.row(item)), _cell(item.finding.remediation or "")])
    return buffer.getvalue().encode("utf-8-sig")  # Excel reads the accents


def _cell(value: str) -> str:
    """No formula injection when the CSV is opened in a spreadsheet."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _summary_lines(report: ServiceReport) -> list[str]:
    counts = report.counts()
    open_total = sum(n for n, _ in counts.values())
    late_total = sum(late for _, late in counts.values())
    by_priority = ", ".join(f"{_PRIORITY_TEXT[key]}: {n}" + (f" ({late} late)" if late else "")
                            for key, (n, late) in counts.items() if n)
    return [
        f"{open_total} open finding{'s' if open_total != 1 else ''}"
        + (f", {late_total} past their deadline" if late_total else ", none past its deadline") + ".",
        by_priority + "." if by_priority else "Nothing open.",
    ]


def _markdown(report: ServiceReport) -> bytes:
    lines = [f"# {report.title}", "", f"Client: {report.client} · {report.now:%Y-%m-%d %H:%M} UTC"]
    if report.owners:
        lines.append(f"Owner: {', '.join(report.owners)}")
    if report.criticality is not None:
        lines.append(f"Criticality: {report.criticality}/5")
    lines += ["", "## Summary", "", *_summary_lines(report), ""]
    if report.items:
        lines += ["## To handle first", "", "| " + " | ".join(_COLUMNS) + " |",
                  "|" + "---|" * len(_COLUMNS)]
        lines += ["| " + " | ".join(_md(v) for v in report.row(item)) + " |" for item in report.items]
        lines += ["", "## How to fix them", ""]
        for n, item in enumerate(report.items, 1):
            if item.priority == "none":
                continue  # informational: nothing to fix
            f = item.finding
            lines += [f"### {n}. [{_PRIORITY_TEXT[item.priority]}] {_md(f.title)}", "",
                      f"{_md(item.subject)} · {f.severity} · deadline {report.deadline(item)}", ""]
            if f.remediation:
                lines += [f.remediation.strip(), ""]
    return "\n".join(lines).encode("utf-8")


def _md(value: str) -> str:
    return (value or "").replace("|", "\\|").replace("\n", " ")


def _xlsx(report: ServiceReport) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Findings"
    sheet.append([report.title])
    sheet["A1"].font = Font(bold=True, size=14)
    sheet.append([f"Client: {report.client}", f"Generated {report.now:%Y-%m-%d %H:%M} UTC"])
    sheet.append([f"Owner: {', '.join(report.owners) or '—'}"])
    for line in _summary_lines(report):
        sheet.append([line])
    sheet.append([])
    header = [*_COLUMNS, "Remediation"]
    sheet.append(header)
    header_row = sheet.max_row
    for cell in sheet[header_row]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="E8ECF2")
    late = PatternFill("solid", fgColor="FDE2E1")
    for item in report.items:
        sheet.append([*map(_cell, report.row(item)), _cell((item.finding.remediation or "")[:30000])])
        if item.overdue(report.now):
            sheet.cell(sheet.max_row, 2).fill = late
    for column, width in zip("ABCDEFGHI", (10, 26, 10, 60, 30, 22, 6, 12, 80)):
        sheet.column_dimensions[column].width = width
    sheet.freeze_panes = sheet.cell(header_row + 1, 1)
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def _pdf(report: ServiceReport) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm, title=f"v0cday — {report.title}")
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=18, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)
    meta = ParagraphStyle("meta", parent=body, textColor=colors.HexColor("#6e7785"))

    flow = [Paragraph(escape(report.title), h1),
            Paragraph(escape(f"Client: {report.client} · {report.now:%Y-%m-%d %H:%M} UTC"), meta)]
    if report.owners:
        flow.append(Paragraph(escape(f"Owner: {', '.join(report.owners)}"), meta))
    if report.criticality is not None:
        flow.append(Paragraph(f"Criticality: {report.criticality}/5", meta))
    flow += [Paragraph("Summary", h2), *(Paragraph(escape(line), body) for line in _summary_lines(report))]
    if report.items:
        flow.append(Paragraph("To handle first", h2))
        data = [[Paragraph(f"<b>{c}</b>", small) for c in _COLUMNS[:6]]]
        late_rows = []
        for n, item in enumerate(report.items, 1):
            data.append([Paragraph(escape(v), small) for v in report.row(item)[:6]])
            if item.overdue(report.now):
                late_rows.append(n)
        table = Table(data, colWidths=[18 * mm, 42 * mm, 18 * mm, 100 * mm, 52 * mm, 37 * mm], repeatRows=1)
        style = [("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0d6de")),
                 ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecf2")),
                 ("VALIGN", (0, 0), (-1, -1), "TOP")]
        style += [("BACKGROUND", (1, r), (1, r), colors.HexColor("#fde2e1")) for r in late_rows]
        table.setStyle(TableStyle(style))
        flow.append(table)
        flow.append(Paragraph("How to fix them", h2))
        for n, item in enumerate(report.items, 1):
            if item.priority == "none":
                continue  # informational: nothing to fix
            f = item.finding
            flow.append(Paragraph(f"<b>{n}. [{_PRIORITY_TEXT[item.priority]}] {escape(f.title)}</b>", body))
            flow.append(Paragraph(escape(f"{item.subject} · {f.severity} · deadline {report.deadline(item)}"), meta))
            if f.remediation:
                flow.append(Paragraph(escape(f.remediation.strip()[:4000]).replace("\n", "<br/>"), body))
            flow.append(Spacer(1, 6))
    doc.build(flow)
    return buffer.getvalue()
