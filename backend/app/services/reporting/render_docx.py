"""Editable DOCX report renderer (python-docx).

Renders the validated snapshot into a Word document with heading styles, tables,
a severity distribution visualization, findings, remediation and references.
All scanner-controlled text is inserted as plain text runs (never interpreted as
HTML/XML), and document metadata is set explicitly.
"""

from __future__ import annotations

import io
from typing import Any, Dict, List

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

from app.services.reporting.snapshot import (
    SEVERITY_ORDER,
    ReportSnapshot,
    SnapshotFinding,
)

SEVERITY_HEX = {
    "critical": "7F1D1D",
    "high": "C2410C",
    "medium": "B45309",
    "low": "1D4ED8",
    "informational": "4B5563",
}

_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
}


def _sev_color(sev: str) -> RGBColor:
    return RGBColor.from_string(SEVERITY_HEX.get(sev, "4B5563"))


def _set_cell_shading(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def _add_page_number_footer(doc: Document) -> None:
    """Add a centered 'Page X' footer using a PAGE field (no literal number)."""

    section = doc.sections[0]
    footer = section.footer
    paragraph = footer.paragraphs[0] if footer.paragraphs else footer.add_paragraph()
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run("Page ")
    run.font.size = Pt(8)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    page_run = paragraph.add_run()
    page_run.font.size = Pt(8)
    page_run._r.append(fld_begin)
    page_run._r.append(instr)
    page_run._r.append(fld_end)


def _add_table(doc: Document, header: List[str], rows: List[List[Any]]) -> None:
    table = doc.add_table(rows=1, cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    hdr = table.rows[0].cells
    for i, text in enumerate(header):
        hdr[i].text = ""
        run = hdr[i].paragraphs[0].add_run(str(text))
        run.bold = True
        run.font.size = Pt(9)
        _set_cell_shading(hdr[i], "F3F4F6")
    for row in rows:
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run("" if value is None else str(value))
            run.font.size = Pt(9)


def _add_kv_table(doc: Document, rows: List[List[Any]]) -> None:
    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    for key, value in rows:
        cells = table.add_row().cells
        cells[0].text = ""
        r0 = cells[0].paragraphs[0].add_run(str(key))
        r0.bold = True
        r0.font.size = Pt(9)
        _set_cell_shading(cells[0], "F9FAFB")
        cells[1].text = ""
        r1 = cells[1].paragraphs[0].add_run("" if value is None else str(value))
        r1.font.size = Pt(9)


def _severity_chart(doc: Document, sev: Dict[str, int], total: int) -> None:
    max_count = max([sev.get(s, 0) for s in SEVERITY_ORDER] + [1])
    table = doc.add_table(rows=1, cols=4)
    table.style = "Table Grid"
    headers = ["Severity", "Count", "Distribution", "Share"]
    for i, h in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(h)
        run.bold = True
        run.font.size = Pt(9)
        _set_cell_shading(cell, "F3F4F6")
    for s in SEVERITY_ORDER:
        count = sev.get(s, 0)
        share = f"{(count / total * 100):.1f}%" if total else "0.0%"
        cells = table.add_row().cells
        cells[0].text = _LABELS[s]
        cells[0].paragraphs[0].runs[0].font.color.rgb = _sev_color(s)
        cells[0].paragraphs[0].runs[0].bold = True
        cells[1].text = str(count)
        cells[3].text = share
        # Proportional shaded bar cell.
        bar_cell = cells[2]
        if count > 0:
            # Approximate a bar by shading the full cell with the severity color.
            # Width scaling is approximated by repeated fill blocks for readability.
            _set_cell_shading(bar_cell, SEVERITY_HEX[s])
            blocks = max(1, round(10 * (count / max_count)))
            bar_cell.text = "█" * blocks
            bar_cell.paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string("FFFFFF")
            bar_cell.paragraphs[0].runs[0].font.size = Pt(8)
        else:
            bar_cell.text = ""


def _add_finding(doc: Document, f: SnapshotFinding, index: int) -> None:
    heading = doc.add_heading(level=3)
    run = heading.add_run(f"{index}. {f.title}")
    run.font.color.rgb = _sev_color(f.severity)

    meta = doc.add_paragraph()
    r = meta.add_run(
        f"Severity: {_LABELS.get(f.severity, f.severity)} | "
        f"Source: {f.detection_source} | Verification: {f.verification_status}"
    )
    r.bold = True
    r.font.size = Pt(9)
    r.font.color.rgb = _sev_color(f.severity)

    cvss = f.cvss_score if f.cvss_score is not None else "Not available"
    rows = [
        ["CVSS score", str(cvss)],
        ["CVE", f.cve_id or "Not available"],
        ["CWE", f.cwe_id or "Not available"],
        ["Affected asset", f.affected_asset or "Not available"],
        ["Service", f.affected_service or "Not available"],
        ["Port / protocol", (str(f.port) if f.port is not None else "Not available") + (f" / {f.protocol}" if f.protocol else "")],
        ["URL", f.url or "Not provided"],
    ]
    if f.parameter:
        rows.append(["Parameter", f.parameter])
    if f.first_detected:
        rows.append(["First detected", f.first_detected])
    if f.last_detected:
        rows.append(["Last detected", f.last_detected])
    _add_kv_table(doc, rows)

    if f.enrichment:
        e = f.enrichment
        parts = []
        if e.get("cvss_severity"):
            parts.append(f"NVD severity: {e['cvss_severity']}")
        if e.get("epss_probability") is not None:
            parts.append(f"EPSS: {e['epss_probability']:.4f}")
        if e.get("kev_status"):
            parts.append("Known exploited (CISA KEV)")
        if e.get("assessment_status"):
            parts.append(f"Version assessment: {e['assessment_status']}")
        if parts:
            p = doc.add_paragraph("Vulnerability intelligence: " + " | ".join(parts))
            p.runs[0].font.size = Pt(8)

    for label, value in (
        ("Description", f.description),
        ("Evidence", f.evidence),
        ("Reproduction", f.reproduction),
        ("Remediation", f.remediation),
    ):
        if value:
            doc.add_heading(label, level=4)
            para = doc.add_paragraph(value)  # plain text run — no HTML interpretation
            para.style = doc.styles["Normal"]

    if f.references:
        doc.add_heading("References", level=4)
        for ref in f.references[:20]:
            line = f"• {ref.get('source') or 'reference'}"
            if ref.get("reference_id"):
                line += f" — {ref['reference_id']}"
            if ref.get("url"):
                line += f" — {ref['url']}"
            rp = doc.add_paragraph(line)
            rp.runs[0].font.size = Pt(8)


def render_docx(snapshot: ReportSnapshot, *, title: str) -> bytes:
    """Render the snapshot into a DOCX document."""

    doc = Document()
    core = doc.core_properties
    core.title = title
    core.author = "VA Scanner"
    core.subject = "Vulnerability Assessment Report"
    core.comments = "Generated by VA Scanner Reporting"
    _add_page_number_footer(doc)

    campaign = snapshot.campaign or {}
    stats = snapshot.statistics
    sev = stats["severity_counts"]

    # Cover.
    doc.add_heading(title, level=0)
    sub = doc.add_paragraph("Vulnerability Assessment Report")
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph()
    _add_kv_table(doc, [
        ["Report type", snapshot.report_type.replace("_", " ").title()],
        ["Campaign", campaign.get("name", "N/A")],
        ["Generated at", snapshot.generated_at],
        ["Total findings", stats["total_findings"]],
        ["Actionable findings", stats["actionable_findings"]],
    ])
    doc.add_page_break()

    # Executive summary.
    doc.add_heading("Executive Summary", level=1)
    doc.add_paragraph(
        f"This report summarizes a vulnerability assessment of campaign "
        f"{campaign.get('name', 'N/A')} (status: {campaign.get('status', 'N/A')}), "
        f"based on a snapshot taken at {snapshot.generated_at}."
    )
    _add_kv_table(doc, [
        ["Total targets in scope", len(snapshot.targets)],
        ["Targets scanned successfully", campaign.get("target_completed", 0)],
        ["Targets failed", campaign.get("target_failed", 0)],
        ["Targets incomplete / not scanned", campaign.get("target_incomplete", 0)],
        ["Targets skipped / cancelled", campaign.get("target_skipped", 0)],
        ["Total findings", stats["total_findings"]],
        ["Actionable findings (excl. false positive / accepted risk)", stats["actionable_findings"]],
    ])
    doc.add_heading("Severity Distribution", level=2)
    _severity_chart(doc, sev, stats["total_findings"])
    doc.add_paragraph(
        "Severity legend — Critical, High, Medium, Low, Info. Severity is the "
        "authoritative value recorded on each finding."
    )
    if stats["by_detection_source"]:
        doc.add_heading("Findings by Detection Source", level=2)
        _add_table(doc, ["Detection source", "Findings"],
                   [[k, v] for k, v in stats["by_detection_source"].items()])
    if stats["by_asset"]:
        doc.add_heading("Top Affected Assets", level=2)
        _add_table(doc, ["Affected asset", "Findings"],
                   [[k, v] for k, v in list(stats["by_asset"].items())[:15]])

    # Scope.
    doc.add_page_break()
    doc.add_heading("Assessment Scope & Campaign Information", level=1)
    _add_kv_table(doc, [
        ["Campaign", campaign.get("name", "N/A")],
        ["Assessment type", campaign.get("assessment_type", "N/A")],
        ["Campaign status", campaign.get("status", "N/A")],
        ["Campaign created", campaign.get("created_at") or "Not available"],
        ["Campaign started", campaign.get("started_at") or "Not available"],
        ["Campaign completed", campaign.get("completed_at") or "Not available"],
        ["Description", campaign.get("description") or "Not provided"],
        ["Snapshot generated at", snapshot.generated_at],
        ["Report filters applied", ", ".join(f"{k}={v}" for k, v in snapshot.filters.items() if v) or "None"],
    ])
    doc.add_paragraph(
        "Scan completion is reported per target. A target with no completed scan "
        "is NOT represented as a clean result."
    )

    # Methodology.
    doc.add_heading("Methodology & Severity Classification", level=1)
    doc.add_paragraph(
        "Findings are produced by integrated scanners (Nmap, Nuclei, OWASP ZAP) "
        "and normalized into a common schema. Severity is the authoritative value "
        "recorded on each finding; AI (when enabled) never overrides it. "
        "Statistics use the filtered snapshot as their denominator."
    )

    # Target inventory.
    doc.add_page_break()
    doc.add_heading("Asset and Target Inventory", level=1)
    if snapshot.targets:
        _add_table(doc, ["Target", "Address / URL", "Status", "Findings"],
                   [[t.title, t.target, t.status, t.finding_count] for t in snapshot.targets])
    else:
        doc.add_paragraph("No targets are recorded for this report scope.")

    # Findings.
    doc.add_page_break()
    doc.add_heading("Vulnerability Findings", level=1)
    if snapshot.findings:
        for idx, f in enumerate(snapshot.findings, start=1):
            _add_finding(doc, f, idx)
    else:
        doc.add_paragraph("No findings match the selected filters for this report.")

    # Remediation.
    doc.add_page_break()
    doc.add_heading("Remediation Recommendations", level=1)
    remediation_items = [f for f in snapshot.findings if f.remediation or (f.enrichment or {}).get("remediation_summary")]
    if remediation_items:
        for f in remediation_items:
            doc.add_heading(f"{f.title} ({_LABELS.get(f.severity, f.severity)})", level=3)
            guidance = f.remediation or (f.enrichment or {}).get("remediation_summary")
            doc.add_paragraph(guidance)
    else:
        doc.add_paragraph(
            "No deterministic remediation guidance is available for these findings."
        )

    # References.
    doc.add_heading("Vulnerability Intelligence References", level=1)
    refs = [(f.title, r) for f in snapshot.findings for r in f.references]
    if refs:
        _add_table(doc, ["Finding", "Source", "Reference", "URL"],
                   [[t, r.get("source"), r.get("reference_id"), r.get("url")] for t, r in refs[:200]])
    else:
        doc.add_paragraph("No external references are recorded for these findings.")

    # Limitations.
    doc.add_page_break()
    doc.add_heading("Assessment Limitations", level=1)
    limitations = [
        f"{campaign.get('target_failed', 0)} target(s) failed to scan; their findings are incomplete.",
        f"{campaign.get('target_incomplete', 0)} target(s) have incomplete scan coverage.",
        "The absence of a finding does not prove a target is secure.",
        "Automated scanning cannot identify all vulnerabilities; manual review is recommended.",
    ]
    if snapshot.truncated:
        limitations.append(
            f"The snapshot was truncated to {snapshot.max_findings} findings."
        )
    for lim in limitations:
        doc.add_paragraph(lim, style="List Bullet")

    buffer = io.BytesIO()
    doc.save(buffer)
    return buffer.getvalue()