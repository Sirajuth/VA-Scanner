"""CSV and XLSX finding exports.

One row per exported finding. All cell values are treated as untrusted: any
string beginning with ``=``, ``+``, ``-``, ``@`` (or a tab/CR) is neutralized to
prevent spreadsheet formula injection. CSV is UTF-8 with proper quoting; XLSX
uses openpyxl with frozen headers, filters, readable widths and no formulas.
"""

from __future__ import annotations

import csv
import io
from typing import Any, Dict, List

from app.models.report import ReportFormat
from app.services.reporting.snapshot import ReportSnapshot, SnapshotFinding

# Characters that Excel/Calc may interpret as a formula prefix.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_PREFIX = "'"  # Escape by prefixing an apostrophe.


def neutralize_cell(value: Any) -> Any:
    """Return a spreadsheet-safe value, neutralizing formula injection."""

    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return _PREFIX + text
    return text


def _finding_rows(snapshot: ReportSnapshot) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for f in snapshot.findings:
        enrichment = f.enrichment or {}
        rows.append(
            {
                "Title": f.title,
                "Severity": f.severity,
                "CVSS Score": f.cvss_score,
                "CVE ID": f.cve_id,
                "CWE ID": f.cwe_id,
                "Affected Asset": f.affected_asset,
                "Service": f.affected_service,
                "Port": f.port,
                "Protocol": f.protocol,
                "URL": f.url,
                "Parameter": f.parameter,
                "Detection Source": f.detection_source,
                "Verification Status": f.verification_status,
                "EPSS Probability": enrichment.get("epss_probability"),
                "KEV": "yes" if enrichment.get("kev_status") else ("no" if enrichment else ""),
                "Assessment Status": enrichment.get("assessment_status"),
                "First Detected": f.first_detected,
                "Last Detected": f.last_detected,
                "Remediation": f.remediation,
                "Description": f.description,
                "Evidence": f.evidence,
            }
        )
    return rows


CSV_COLUMNS = [
    "Title", "Severity", "CVSS Score", "CVE ID", "CWE ID", "Affected Asset",
    "Service", "Port", "Protocol", "URL", "Parameter", "Detection Source",
    "Verification Status", "EPSS Probability", "KEV", "Assessment Status",
    "First Detected", "Last Detected", "Remediation", "Description", "Evidence",
]


def render_csv(snapshot: ReportSnapshot) -> bytes:
    """Render findings to CSV (UTF-8, RFC-quoted, BOM for Excel compatibility)."""

    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer, fieldnames=CSV_COLUMNS, quoting=csv.QUOTE_ALL, lineterminator="\n"
    )
    writer.writeheader()
    for row in _finding_rows(snapshot):
        writer.writerow({k: neutralize_cell(row.get(k)) for k in CSV_COLUMNS})
    return b"\xef\xbb\xbf" + buffer.getvalue().encode("utf-8")


def _exec_summary_rows(snapshot: ReportSnapshot) -> List[List[Any]]:
    stats = snapshot.statistics
    sev = stats["severity_counts"]
    rows: List[List[Any]] = [
        ["Metric", "Value"],
        ["Generated At", snapshot.generated_at],
        ["Report Type", snapshot.report_type],
        ["Campaign", (snapshot.campaign or {}).get("name", "N/A")],
        ["Campaign Status", (snapshot.campaign or {}).get("status", "N/A")],
        ["Total Targets", len(snapshot.targets)],
        ["Targets Scanned Successfully", (snapshot.campaign or {}).get("target_completed", 0)],
        ["Targets Failed", (snapshot.campaign or {}).get("target_failed", 0)],
        ["Targets Incomplete", (snapshot.campaign or {}).get("target_incomplete", 0)],
        ["Total Findings", stats["total_findings"]],
        ["Actionable Findings", stats["actionable_findings"]],
        ["Critical", sev.get("critical", 0)],
        ["High", sev.get("high", 0)],
        ["Medium", sev.get("medium", 0)],
        ["Low", sev.get("low", 0)],
        ["Informational", sev.get("informational", 0)],
        ["Findings Truncated", "yes" if stats["truncated"] else "no"],
    ]
    return rows


def render_xlsx(snapshot: ReportSnapshot) -> bytes:
    """Render findings + summary to XLSX (openpyxl, no formulas)."""

    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()

    # --- Executive summary sheet ---
    summary_ws = wb.active
    summary_ws.title = "Executive Summary"
    header_fill = PatternFill("solid", fgColor="1F2937")
    for row in _exec_summary_rows(snapshot):
        summary_ws.append([neutralize_cell(c) for c in row])
    for cell in summary_ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
    summary_ws.column_dimensions["A"].width = 28
    summary_ws.column_dimensions["B"].width = 40
    summary_ws.freeze_panes = "A2"

    # --- Severity summary sheet ---
    sev_ws = wb.create_sheet("Severity Summary")
    sev_ws.append(["Severity", "Count"])
    sev_order = ["critical", "high", "medium", "low", "informational"]
    sev = snapshot.statistics["severity_counts"]
    for s in sev_order:
        sev_ws.append([s.capitalize(), sev.get(s, 0)])
    sev_ws.append(["Total", snapshot.statistics["total_findings"]])
    for cell in sev_ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
    sev_ws.column_dimensions["A"].width = 16
    sev_ws.column_dimensions["B"].width = 10
    sev_ws.freeze_panes = "A2"

    # --- Findings sheet ---
    find_ws = wb.create_sheet("Findings")
    find_ws.append(CSV_COLUMNS)
    for cell in find_ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
    for row in _finding_rows(snapshot):
        find_ws.append([neutralize_cell(row.get(c)) for c in CSV_COLUMNS])
    # Readable column widths (bounded).
    widths = {
        "Title": 40, "Affected Asset": 28, "Service": 18, "URL": 40,
        "Remediation": 50, "Description": 50, "Evidence": 50,
        "Detection Source": 18, "Verification Status": 18, "CVE ID": 16,
        "First Detected": 22, "Last Detected": 22,
    }
    for idx, col in enumerate(CSV_COLUMNS, start=1):
        find_ws.column_dimensions[get_column_letter(idx)].width = widths.get(col, 14)
    find_ws.freeze_panes = "A2"
    find_ws.auto_filter.ref = find_ws.dimensions
    # Wrap long text cells.
    for row in find_ws.iter_rows(min_row=2):
        for cell in row:
            if isinstance(cell.value, str) and len(cell.value) > 40:
                cell.alignment = Alignment(wrap_text=True, vertical="top")

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


CONTENT_TYPES = {
    ReportFormat.CSV: "text/csv; charset=utf-8",
    ReportFormat.XLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ReportFormat.PDF: "application/pdf",
    ReportFormat.DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}