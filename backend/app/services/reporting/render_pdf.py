"""Professional PDF report renderer (ReportLab).

Renders the validated snapshot into a paginated PDF with a cover page, table of
contents, executive summary, severity distribution chart, target inventory,
finding details, remediation and references. All scanner-controlled text is
escaped (ReportLab escapes Paragraph XML by default) and URLs are rendered as
non-clickable, wrapped text to avoid unsafe link actions.
"""

from __future__ import annotations

import io
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.flowables import KeepTogether

from app.services.reporting.snapshot import (
    SEVERITY_ORDER,
    ReportSnapshot,
    SnapshotFinding,
)

SEVERITY_COLORS = {
    "critical": colors.HexColor("#7F1D1D"),
    "high": colors.HexColor("#C2410C"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#1D4ED8"),
    "informational": colors.HexColor("#4B5563"),
}

_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
}


def _esc(value: Any) -> str:
    """Escape untrusted text for ReportLab Paragraph XML."""

    if value is None:
        return ""
    text = str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("CoverTitle", parent=styles["Title"], fontSize=26, leading=32))
    styles.add(ParagraphStyle("CoverSub", parent=styles["Normal"], fontSize=13, alignment=TA_CENTER, textColor=colors.HexColor("#4B5563")))
    styles.add(ParagraphStyle("Section", parent=styles["Heading1"], fontSize=16, spaceBefore=14, spaceAfter=8, textColor=colors.HexColor("#111827")))
    styles.add(ParagraphStyle("SubSection", parent=styles["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=6, textColor=colors.HexColor("#1F2937")))
    styles.add(ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=13))
    styles.add(ParagraphStyle("Small", parent=styles["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#4B5563")))
    styles.add(ParagraphStyle("TOCEntry", parent=styles["Normal"], fontSize=10.5, leading=16))
    return styles


def _severity_bar_table(styles, sev: Dict[str, int], total: int):
    """Render a severity distribution as a labelled horizontal bar table."""

    max_count = max([sev.get(s, 0) for s in SEVERITY_ORDER] + [1])
    data = [["Severity", "Count", "Distribution", "Share"]]
    for s in SEVERITY_ORDER:
        count = sev.get(s, 0)
        share = f"{(count / total * 100):.1f}%" if total else "0.0%"
        # Proportional bar: a nested 1x1 table whose width scales with count.
        if count > 0:
            bar_width = max(2 * mm, 70 * mm * (count / max_count))
            bar = Table([[""]], colWidths=[bar_width], rowHeights=[5 * mm])
            bar.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), SEVERITY_COLORS[s]),
            ]))
        else:
            bar = Paragraph("", styles["Small"])
        data.append([_LABELS[s], str(count), bar, share])
    table = Table(data, colWidths=[28 * mm, 18 * mm, 70 * mm, 22 * mm])
    style_cmds = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F3F4F6")),
        ("GRID", (0, 0), (1, -1), 0.25, colors.HexColor("#D1D5DB")),
        ("GRID", (3, 0), (3, -1), 0.25, colors.HexColor("#D1D5DB")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    # Color the severity label cells.
    for i, s in enumerate(SEVERITY_ORDER, start=1):
        style_cmds.append(("TEXTCOLOR", (0, i), (0, i), SEVERITY_COLORS[s]))
        style_cmds.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    table.setStyle(TableStyle(style_cmds))
    return table


def _kv_table(rows: List[List[str]], styles) -> Table:
    data = [[Paragraph(f"<b>{_esc(a)}</b>", styles["Body"]), Paragraph(_esc(b), styles["Body"])] for a, b in rows]
    t = Table(data, colWidths=[48 * mm, 112 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D1D5DB")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F9FAFB")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _simple_table(header: List[str], rows: List[List[str]], col_widths: List[float], styles) -> Table:
    data = [[Paragraph(f"<b>{_esc(h)}</b>", styles["Body"]) for h in header]]
    for r in rows:
        data.append([Paragraph(_esc(c), styles["Body"]) for c in r])
    t = Table(data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F3F4F6")),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D1D5DB")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def _severity_legend(styles) -> Any:
    rows = [[_LABELS[s], f"Count shown uses the authoritative severity stored per finding."] for s in SEVERITY_ORDER]
    return Paragraph(
        "Severity legend — Critical, High, Medium, Low, Info. Severity is the "
        "authoritative value recorded on each finding; it is never replaced by "
        "AI-generated scores.",
        styles["Small"],
    )


def _finding_section(f: SnapshotFinding, styles, index: int) -> List[Any]:
    color = SEVERITY_COLORS.get(f.severity, colors.HexColor("#4B5563"))
    sev_style = ParagraphStyle(
        f"sev{index}", parent=styles["SubSection"], textColor=color
    )
    out: List[Any] = []
    title = Paragraph(f"{index}. {_esc(f.title)}", styles["SubSection"])
    meta = Paragraph(
        f"Severity: <b>{_esc(_LABELS.get(f.severity, f.severity))}</b> &nbsp;|&nbsp; "
        f"Source: {_esc(f.detection_source)} &nbsp;|&nbsp; "
        f"Verification: {_esc(f.verification_status)}",
        sev_style,
    )
    out.append(KeepTogether([title, meta]))

    cvss = f.cvss_score if f.cvss_score is not None else "Not available"
    cve = f.cve_id or "Not available"
    cwe = f.cwe_id or "Not available"
    asset = f.affected_asset or "Not available"
    service = f.affected_service or "Not available"
    port = str(f.port) if f.port is not None else "Not available"
    url = f.url or "Not provided"
    rows = [
        ["CVSS score", str(cvss)],
        ["CVE", cve],
        ["CWE", cwe],
        ["Affected asset", asset],
        ["Service", service],
        ["Port / protocol", f"{port}" + (f" / {f.protocol}" if f.protocol else "")],
        ["URL", url],
    ]
    if f.parameter:
        rows.append(["Parameter", f.parameter])
    if f.first_detected or f.last_detected:
        rows.append(["First detected", f.first_detected or "Not available"])
        rows.append(["Last detected", f.last_detected or "Not available"])
    out.append(_kv_table(rows, styles))

    if f.enrichment:
        e = f.enrichment
        eparts = []
        if e.get("cvss_severity"):
            eparts.append(f"NVD severity: {_esc(e['cvss_severity'])}")
        if e.get("epss_probability") is not None:
            eparts.append(f"EPSS: {e['epss_probability']:.4f}")
        if e.get("kev_status"):
            eparts.append("<b>Known exploited (CISA KEV)</b>")
        if e.get("assessment_status"):
            eparts.append(f"Version assessment: {_esc(e['assessment_status'])}")
        if eparts:
            out.append(Spacer(1, 2 * mm))
            out.append(Paragraph("Vulnerability intelligence: " + " &nbsp;|&nbsp; ".join(eparts), styles["Small"]))

    if f.description:
        out.append(Spacer(1, 2 * mm))
        out.append(Paragraph("<b>Description</b>", styles["Body"]))
        out.append(Paragraph(_esc(f.description).replace("\n", "<br/>"), styles["Body"]))
    if f.evidence:
        out.append(Spacer(1, 2 * mm))
        out.append(Paragraph("<b>Evidence</b>", styles["Body"]))
        out.append(Paragraph(_esc(f.evidence).replace("\n", "<br/>"), styles["Body"]))
    if f.reproduction:
        out.append(Spacer(1, 2 * mm))
        out.append(Paragraph("<b>Reproduction</b>", styles["Body"]))
        out.append(Paragraph(_esc(f.reproduction).replace("\n", "<br/>"), styles["Body"]))
    if f.remediation:
        out.append(Spacer(1, 2 * mm))
        out.append(Paragraph("<b>Remediation</b>", styles["Body"]))
        out.append(Paragraph(_esc(f.remediation).replace("\n", "<br/>"), styles["Body"]))
    if f.references:
        out.append(Spacer(1, 2 * mm))
        out.append(Paragraph("<b>References</b>", styles["Body"]))
        for ref in f.references[:20]:
            label = ref.get("source") or "reference"
            rid = ref.get("reference_id") or ""
            url_v = ref.get("url") or ""
            line = f"• {_esc(label)}"
            if rid:
                line += f" — {_esc(rid)}"
            if url_v:
                line += f" — {_esc(url_v)}"
            out.append(Paragraph(line, styles["Small"]))
    out.append(Spacer(1, 5 * mm))
    return out


def render_pdf(snapshot: ReportSnapshot, *, title: str) -> bytes:
    """Render the snapshot into a complete PDF document."""

    styles = _build_styles()
    buffer = io.BytesIO()

    doc = BaseDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title=title,
        author="VA Scanner",
        subject="Vulnerability Assessment Report",
        creator="VA Scanner Reporting",
    )

    def _header_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#6B7280"))
        header = _esc(title)[:90]
        canvas.drawString(18 * mm, A4[1] - 12 * mm, header)
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 12 * mm, "Confidential")
        canvas.setStrokeColor(colors.HexColor("#D1D5DB"))
        canvas.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
        canvas.drawString(18 * mm, 10 * mm, "VA Scanner — Vulnerability Assessment Platform")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="page", frames=[frame], onPage=_header_footer)])

    story: List[Any] = []
    campaign = snapshot.campaign or {}
    stats = snapshot.statistics
    sev = stats["severity_counts"]

    # --- Cover page ---
    story.append(Spacer(1, 45 * mm))
    story.append(Paragraph(_esc(title), styles["CoverTitle"]))
    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph("Vulnerability Assessment Report", styles["CoverSub"]))
    story.append(Spacer(1, 20 * mm))
    cover_rows = [
        ["Report type", snapshot.report_type.replace("_", " ").title()],
        ["Campaign", campaign.get("name", "N/A")],
        ["Generated at", snapshot.generated_at],
        ["Total findings", str(stats["total_findings"])],
        ["Actionable findings", str(stats["actionable_findings"])],
    ]
    story.append(_kv_table(cover_rows, styles))
    story.append(PageBreak())

    # --- Table of contents (manual, honest page list of sections) ---
    story.append(Paragraph("Table of Contents", styles["Section"]))
    toc_entries = [
        "Executive Summary",
        "Assessment Scope & Campaign Information",
        "Methodology & Severity Classification",
        "Asset and Target Inventory",
        "Vulnerability Findings",
        "Remediation Recommendations",
        "Vulnerability Intelligence References",
        "Assessment Limitations",
    ]
    for i, entry in enumerate(toc_entries, start=1):
        story.append(Paragraph(f"{i}. {_esc(entry)}", styles["TOCEntry"]))
    story.append(PageBreak())

    # --- Executive summary ---
    story.append(Paragraph("Executive Summary", styles["Section"]))
    story.append(Paragraph(
        f"This report summarizes a vulnerability assessment of campaign "
        f"<b>{_esc(campaign.get('name', 'N/A'))}</b> (status: "
        f"{_esc(campaign.get('status', 'N/A'))}). It is based on a snapshot taken "
        f"at {_esc(snapshot.generated_at)}.",
        styles["Body"],
    ))
    story.append(Spacer(1, 3 * mm))
    exec_rows = [
        ["Total targets in scope", str(len(snapshot.targets))],
        ["Targets scanned successfully", str(campaign.get("target_completed", 0))],
        ["Targets failed", str(campaign.get("target_failed", 0))],
        ["Targets incomplete / not scanned", str(campaign.get("target_incomplete", 0))],
        ["Targets skipped / cancelled", str(campaign.get("target_skipped", 0))],
        ["Total findings", str(stats["total_findings"])],
        ["Actionable findings (excl. false positive / accepted risk)", str(stats["actionable_findings"])],
    ]
    story.append(_kv_table(exec_rows, styles))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("Severity Distribution", styles["SubSection"]))
    story.append(_severity_bar_table(styles, sev, stats["total_findings"]))
    story.append(Spacer(1, 2 * mm))
    story.append(_severity_legend(styles))
    story.append(Spacer(1, 4 * mm))

    if stats["by_detection_source"]:
        story.append(Paragraph("Findings by Detection Source", styles["SubSection"]))
        src_rows = [[_esc(k), str(v)] for k, v in stats["by_detection_source"].items()]
        story.append(_simple_table(["Detection source", "Findings"], src_rows, [80 * mm, 30 * mm], styles))
        story.append(Spacer(1, 3 * mm))

    if stats["by_asset"]:
        story.append(Paragraph("Top Affected Assets", styles["SubSection"]))
        asset_rows = [[_esc(k), str(v)] for k, v in list(stats["by_asset"].items())[:15]]
        story.append(_simple_table(["Affected asset", "Findings"], asset_rows, [100 * mm, 30 * mm], styles))
        story.append(Spacer(1, 3 * mm))

    # --- Scope / campaign ---
    story.append(PageBreak())
    story.append(Paragraph("Assessment Scope & Campaign Information", styles["Section"]))
    scope_rows = [
        ["Campaign", campaign.get("name", "N/A")],
        ["Assessment type", campaign.get("assessment_type", "N/A")],
        ["Campaign status", campaign.get("status", "N/A")],
        ["Campaign created", campaign.get("created_at") or "Not available"],
        ["Campaign started", campaign.get("started_at") or "Not available"],
        ["Campaign completed", campaign.get("completed_at") or "Not available"],
        ["Description", campaign.get("description") or "Not provided"],
        ["Snapshot generated at", snapshot.generated_at],
        ["Report filters applied", ", ".join(f"{k}={v}" for k, v in snapshot.filters.items() if v) or "None"],
    ]
    story.append(_kv_table(scope_rows, styles))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(
        "Scan completion is reported per target. A target with no completed scan "
        "is NOT represented as a clean result; failed or incomplete coverage is "
        "explicitly listed below and reflected in the limitations section.",
        styles["Body"],
    ))

    # --- Methodology ---
    story.append(Paragraph("Methodology & Severity Classification", styles["Section"]))
    story.append(Paragraph(
        "Findings are produced by integrated scanners (Nmap, Nuclei, OWASP ZAP) "
        "and normalized into a common schema. Severity is the authoritative value "
        "recorded on each finding, derived from scanner output and enrichment "
        "intelligence; AI (when enabled) never overrides it. Findings carry a "
        "verification status (unverified, confirmed, false positive, accepted "
        "risk). Statistics in this report use the filtered snapshot shown in the "
        "scope section as their denominator.",
        styles["Body"],
    ))
    story.append(Spacer(1, 2 * mm))
    story.append(_severity_legend(styles))

    # --- Target inventory ---
    story.append(PageBreak())
    story.append(Paragraph("Asset and Target Inventory", styles["Section"]))
    if snapshot.targets:
        trows = []
        for t in snapshot.targets:
            trows.append([
                _esc(t.title),
                _esc(t.target),
                _esc(t.status),
                str(t.finding_count),
            ])
        story.append(_simple_table(
            ["Target", "Address / URL", "Status", "Findings"],
            trows, [46 * mm, 50 * mm, 30 * mm, 22 * mm], styles,
        ))
    else:
        story.append(Paragraph("No targets are recorded for this report scope.", styles["Body"]))

    # --- Findings ---
    story.append(PageBreak())
    story.append(Paragraph("Vulnerability Findings", styles["Section"]))
    story.append(Paragraph(
        f"The following {len(snapshot.findings)} finding(s) match the selected "
        f"filters. Each is rendered from its stored record.",
        styles["Body"],
    ))
    if snapshot.findings:
        for idx, f in enumerate(snapshot.findings, start=1):
            story.extend(_finding_section(f, styles, idx))
    else:
        story.append(Paragraph(
            "No findings match the selected filters for this report.",
            styles["Body"],
        ))

    # --- Remediation ---
    story.append(PageBreak())
    story.append(Paragraph("Remediation Recommendations", styles["Section"]))
    remediation_items = [f for f in snapshot.findings if f.remediation or (f.enrichment or {}).get("remediation_summary")]
    if remediation_items:
        for f in remediation_items:
            guidance = f.remediation or (f.enrichment or {}).get("remediation_summary")
            story.append(Paragraph(f"<b>{_esc(f.title)}</b> ({_esc(_LABELS.get(f.severity, f.severity))})", styles["SubSection"]))
            story.append(Paragraph(_esc(guidance).replace("\n", "<br/>"), styles["Body"]))
    else:
        story.append(Paragraph(
            "No deterministic remediation guidance is available for the findings "
            "in this report. Remediation content is sourced from the knowledge "
            "base, CVE/CWE intelligence and scanner metadata.",
            styles["Body"],
        ))

    # --- Intelligence references ---
    story.append(Paragraph("Vulnerability Intelligence References", styles["Section"]))
    refs = []
    for f in snapshot.findings:
        for r in f.references:
            refs.append((f.title, r))
    if refs:
        rrows = [[_esc(t), _esc(r.get("source") or ""), _esc(r.get("reference_id") or ""), _esc(r.get("url") or "")] for t, r in refs[:200]]
        story.append(_simple_table(
            ["Finding", "Source", "Reference", "URL"],
            rrows, [40 * mm, 22 * mm, 30 * mm, 56 * mm], styles,
        ))
    else:
        story.append(Paragraph("No external references are recorded for these findings.", styles["Body"]))

    # --- Limitations ---
    story.append(PageBreak())
    story.append(Paragraph("Assessment Limitations", styles["Section"]))
    limitations = [
        f"{campaign.get('target_failed', 0)} target(s) failed to scan and their "
        "findings are incomplete.",
        f"{campaign.get('target_incomplete', 0)} target(s) have incomplete scan "
        "coverage (not started, queued, or running at snapshot time).",
        "The absence of a finding for a target does not prove that the target is "
        "secure; it may reflect incomplete scan coverage or detection limits.",
        "Automated scanning cannot identify all vulnerabilities; manual review and "
        "verification are recommended.",
    ]
    if snapshot.truncated:
        limitations.append(
            f"The snapshot was truncated to the maximum of {snapshot.max_findings} "
            "findings; counts reflect only the included findings."
        )
    for lim in limitations:
        story.append(Paragraph(f"• {_esc(lim)}", styles["Body"]))

    doc.build(story)
    return buffer.getvalue()