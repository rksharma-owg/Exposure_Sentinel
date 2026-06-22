"""Result export to multiple formats.

Supported formats:
- ``json``   — full structured JSON
- ``csv``    — flat CSV (one row per exposure record)
- ``html``   — styled standalone HTML report
- ``pdf``    — printable PDF report (via reportlab)
- ``xlsx``   — multi-sheet Excel workbook (Summary + Records + Recommendations)
- ``markdown``— Markdown report (for Jira/Confluence/GitHub tickets)
- ``sarif``  — SARIF 2.1.0 (for SIEM/SARIF consumers)

All exports are redacted: the redaction layer is applied before any output
is written, so no plaintext password or hash ever reaches a file.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.security.redaction import redact_record


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def export_scan(
    scan: dict[str, Any],
    records: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    *,
    fmt: str,
    output_path: Path,
    org_name: str = "",
    masked_key: str = "",
) -> Path:
    """Export a scan + its records + incidents to ``output_path``.

    All records are passed through ``redact_record`` once more as a
    defence-in-depth measure.
    """
    fmt = fmt.lower()
    records = [redact_record(r) for r in records]
    writers = {
        "json": _to_json,
        "csv": _to_csv,
        "html": _to_html,
        "pdf": _to_pdf,
        "xlsx": _to_xlsx,
        "markdown": _to_markdown,
        "md": _to_markdown,
        "sarif": _to_sarif,
    }
    writer = writers.get(fmt)
    if not writer:
        raise ValueError(f"Unsupported export format: {fmt!r}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    writer(scan, records, incidents, output_path, org_name=org_name, masked_key=masked_key)
    return output_path


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def _to_json(scan, records, incidents, path, *, org_name="", masked_key=""):
    payload = {
        "schema": "exposure-sentinel.scan-export.v1",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "organization": org_name,
        "dehashed_key_masked": masked_key,
        "scan": scan,
        "records_count": len(records),
        "records": records,
        "incidents": incidents,
    }
    Path(path).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

CSV_COLUMNS = [
    "email", "username", "domain", "source_name", "data_well_id",
    "has_password", "has_password_hash", "password_masked",
    "severity", "severity_score", "is_new",
    "account_active", "mfa_enabled", "is_privileged",
    "breach_date", "discovered_at",
]


def _to_csv(scan, records, incidents, path, *, org_name="", masked_key=""):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow([f"# Exposure Sentinel — Scan {scan.get('id', '')}"])
        w.writerow([f"# Exported {datetime.now(timezone.utc).isoformat()}"])
        w.writerow([f"# Organization: {org_name}"])
        w.writerow([f"# DeHashed key (masked): {masked_key}"])
        w.writerow([])
        w.writerow(CSV_COLUMNS)
        for r in records:
            w.writerow([r.get(c, "") for c in CSV_COLUMNS])
        w.writerow([])
        w.writerow(["# Incidents"])
        for inc in incidents:
            w.writerow([
                inc.get("id"), inc.get("title"), inc.get("severity"),
                inc.get("status"), inc.get("created_at"),
            ])


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<title>Exposure Sentinel Report — Scan {scan_id}</title>
<style>
  body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 0; color: #0f172a; background: #f8fafc; }}
  .header {{ background: linear-gradient(135deg, #1e3a8a, #1e40af); color: white; padding: 32px 48px; }}
  .header h1 {{ margin: 0; font-size: 28px; font-weight: 600; }}
  .header .meta {{ margin-top: 8px; color: #cbd5e1; font-size: 13px; }}
  .container {{ max-width: 1200px; margin: 32px auto; padding: 0 24px; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: white; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }}
  .card .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: #64748b; }}
  .card .value {{ font-size: 24px; font-weight: 600; margin-top: 4px; }}
  h2 {{ font-size: 18px; font-weight: 600; margin: 32px 0 12px; color: #1e293b; }}
  table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }}
  th {{ background: #f1f5f9; text-align: left; padding: 10px 14px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; color: #475569; }}
  td {{ padding: 10px 14px; border-top: 1px solid #e2e8f0; font-size: 13px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; }}
  .sev-low {{ background: #dcfce7; color: #166534; }}
  .sev-info {{ background: #e0e7ff; color: #3730a3; }}
  .incident {{ background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 16px; margin-bottom: 12px; }}
  .incident .title {{ font-weight: 600; color: #991b1b; }}
  .incident ul {{ margin: 8px 0 0 18px; padding: 0; }}
  .footer {{ text-align: center; padding: 32px; color: #64748b; font-size: 12px; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 3px; font-family: ui-monospace, monospace; font-size: 12px; }}
  .new-pill {{ background: #dcfce7; color: #166534; padding: 1px 6px; border-radius: 3px; font-size: 10px; font-weight: 600; margin-left: 6px; }}
</style>
</head>
<body>
<div class=\"header\">
  <h1>Exposure Sentinel Report</h1>
  <div class=\"meta\">Organization: <strong>{org_name}</strong> · Scan: <code>{scan_id}</code> · Exported: {exported_at}</div>
</div>
<div class=\"container\">
  <div class=\"cards\">
    <div class=\"card\"><div class=\"label\">Status</div><div class=\"value\">{status}</div></div>
    <div class=\"card\"><div class=\"label\">Total records</div><div class=\"value\">{records_found}</div></div>
    <div class=\"card\"><div class=\"label\">New records</div><div class=\"value\">{new_records}</div></div>
    <div class=\"card\"><div class=\"label\">DeHashed key</div><div class=\"value\" style=\"font-size:14px;font-family:ui-monospace,monospace\">{masked_key}</div></div>
  </div>

  <h2>Incidents ({incident_count})</h2>
  {incidents_html}

  <h2>Exposure records ({records_count})</h2>
  <table>
    <thead><tr>
      <th>Email</th><th>Source</th><th>PW</th><th>Hash</th>
      <th>Severity</th><th>Score</th><th>New</th><th>Privileged</th><th>MFA</th>
    </tr></thead>
    <tbody>
      {records_rows}
    </tbody>
  </table>

  <div class=\"footer\">
    Exposure Sentinel · Authorized exposure monitoring · {exported_at}
  </div>
</div>
</body>
</html>
"""


def _to_html(scan, records, incidents, path, *, org_name="", masked_key=""):
    sev_class = {"critical": "sev-critical", "high": "sev-high", "medium": "sev-medium",
                 "low": "sev-low", "info": "sev-info"}
    rows_html = []
    for r in records:
        sev = (r.get("severity") or "info").lower()
        rows_html.append(
            "<tr>"
            f"<td><code>{_esc(r.get('email',''))}</code></td>"
            f"<td>{_esc(r.get('source_name',''))}</td>"
            f"<td>{'✓' if r.get('has_password') else ''}</td>"
            f"<td><code>{_esc(r.get('password_masked','') or '—')}</code></td>"
            f"<td><span class='badge {sev_class.get(sev,'sev-info')}'>{sev.upper()}</span></td>"
            f"<td>{r.get('severity_score',0)}</td>"
            f"<td>{'<span class=\"new-pill\">NEW</span>' if r.get('is_new') else ''}</td>"
            f"<td>{'✓' if r.get('is_privileged') else '—'}</td>"
            f"<td>{'✓' if r.get('mfa_enabled') else ('✗' if r.get('mfa_enabled') is False else '—')}</td>"
            "</tr>"
        )
    inc_html = []
    for inc in incidents:
        recs = inc.get("recommendations") or []
        if isinstance(recs, str):
            try:
                recs = json.loads(recs)
            except Exception:  # noqa: BLE001
                recs = [recs]
        rec_html = "".join(f"<li>{_esc(r)}</li>" for r in recs)
        inc_html.append(
            f"<div class='incident'><div class='title'>{_esc(inc.get('title',''))}</div>"
            f"<div style='color:#475569;font-size:13px;margin-top:4px'>{_esc(inc.get('summary',''))}</div>"
            f"<ul>{rec_html}</ul></div>"
        )
    html = HTML_TEMPLATE.format(
        scan_id=_esc(scan.get("id", "")),
        org_name=_esc(org_name),
        exported_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        status=_esc(scan.get("status", "")),
        records_found=scan.get("records_found", 0),
        new_records=scan.get("new_records", 0),
        masked_key=_esc(masked_key or "—"),
        incident_count=len(incidents),
        incidents_html="\n".join(inc_html) or "<p style='color:#64748b'>No incidents.</p>",
        records_count=len(records),
        records_rows="\n".join(rows_html) or "<tr><td colspan='9' style='text-align:center;color:#64748b;padding:24px'>No exposure records.</td></tr>",
    )
    Path(path).write_text(html, encoding="utf-8")


def _esc(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# ---------------------------------------------------------------------------
# PDF (reportlab)
# ---------------------------------------------------------------------------

def _to_pdf(scan, records, incidents, path, *, org_name="", masked_key=""):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
    )

    doc = SimpleDocTemplate(
        str(path), pagesize=landscape(A4),
        topMargin=15 * mm, bottomMargin=15 * mm,
        leftMargin=15 * mm, rightMargin=15 * mm,
        title=f"Exposure Sentinel — Scan {scan.get('id','')}",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], textColor=colors.HexColor("#1e3a8a"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=colors.HexColor("#1e293b"), fontSize=13)
    body = styles["BodyText"]

    story = []
    story.append(Paragraph("Exposure Sentinel — Scan Report", h1))
    story.append(Spacer(1, 6))
    meta = (
        f"Organization: <b>{_esc(org_name)}</b> &nbsp;·&nbsp; "
        f"Scan ID: <font face='Courier'>{_esc(scan.get('id',''))}</font> &nbsp;·&nbsp; "
        f"Status: <b>{_esc(scan.get('status',''))}</b> &nbsp;·&nbsp; "
        f"Exported: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
    )
    story.append(Paragraph(meta, body))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        f"DeHashed key (masked): <font face='Courier'>{_esc(masked_key or '—')}</font> &nbsp;·&nbsp; "
        f"Total records: <b>{scan.get('records_found',0)}</b> &nbsp;·&nbsp; "
        f"New: <b>{scan.get('new_records',0)}</b>",
        body,
    ))
    story.append(Spacer(1, 12))

    if incidents:
        story.append(Paragraph("Incidents", h2))
        for inc in incidents:
            story.append(Paragraph(
                f"<b>{_esc(inc.get('title',''))}</b> "
                f"<font color='#991b1b'>({_esc(inc.get('severity',''))})</font>",
                body,
            ))
            story.append(Paragraph(_esc(inc.get("summary", "")), body))
            recs = inc.get("recommendations") or []
            if isinstance(recs, str):
                try:
                    recs = json.loads(recs)
                except Exception:  # noqa: BLE001
                    recs = [recs]
            for r in recs:
                story.append(Paragraph(f"• {_esc(r)}", body))
            story.append(Spacer(1, 6))
        story.append(PageBreak())

    story.append(Paragraph("Exposure records", h2))
    header = ["Email", "Source", "PW", "Hash", "Severity", "Score", "New", "Priv", "MFA"]
    data = [header]
    sev_color = {
        "critical": colors.HexColor("#991b1b"),
        "high": colors.HexColor("#9a3412"),
        "medium": colors.HexColor("#92400e"),
        "low": colors.HexColor("#166534"),
        "info": colors.HexColor("#3730a3"),
    }
    for r in records:
        sev = (r.get("severity") or "info").lower()
        data.append([
            Paragraph(f"<font face='Courier'>{_esc(r.get('email',''))}</font>", body),
            _esc(r.get("source_name", "")),
            "✓" if r.get("has_password") else "",
            Paragraph(f"<font face='Courier' size='8'>{_esc(r.get('password_masked','') or '—')}</font>", body),
            Paragraph(f"<font color='{sev_color.get(sev, colors.black).hexval()}'><b>{sev.upper()}</b></font>", body),
            str(r.get("severity_score", 0)),
            "NEW" if r.get("is_new") else "",
            "✓" if r.get("is_privileged") else "",
            "✓" if r.get("mfa_enabled") else ("✗" if r.get("mfa_enabled") is False else ""),
        ])
    tbl = Table(data, repeatRows=1, colWidths=[55*mm, 45*mm, 10*mm, 45*mm, 22*mm, 15*mm, 15*mm, 15*mm, 15*mm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
    ]))
    story.append(tbl)
    doc.build(story)


# ---------------------------------------------------------------------------
# XLSX (openpyxl)
# ---------------------------------------------------------------------------

def _to_xlsx(scan, records, incidents, path, *, org_name="", masked_key=""):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    wb = Workbook()

    # Sheet 1: Summary
    s1 = wb.active
    s1.title = "Summary"
    s1["A1"] = "Exposure Sentinel — Scan Report"
    s1["A1"].font = Font(bold=True, size=14, color="1E3A8A")
    s1["A3"] = "Organization"; s1["B3"] = org_name
    s1["A4"] = "Scan ID"; s1["B4"] = scan.get("id", "")
    s1["A5"] = "Status"; s1["B5"] = scan.get("status", "")
    s1["A6"] = "Started"; s1["B6"] = str(scan.get("started_at", ""))
    s1["A7"] = "Finished"; s1["B7"] = str(scan.get("finished_at", ""))
    s1["A8"] = "Records found"; s1["B8"] = scan.get("records_found", 0)
    s1["A9"] = "New records"; s1["B9"] = scan.get("new_records", 0)
    s1["A10"] = "DeHashed key (masked)"; s1["B10"] = masked_key or "—"
    s1["A11"] = "Exported at"; s1["B11"] = datetime.now(timezone.utc).isoformat()
    for r in range(3, 12):
        s1[f"A{r}"].font = Font(bold=True)
    s1.column_dimensions["A"].width = 25
    s1.column_dimensions["B"].width = 45

    # Sheet 2: Records
    s2 = wb.create_sheet("Records")
    headers = CSV_COLUMNS
    s2.append(headers)
    for cell in s2[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1E3A8A")
        cell.alignment = Alignment(horizontal="left")
    sev_fill = {
        "critical": PatternFill("solid", fgColor="FEE2E2"),
        "high": PatternFill("solid", fgColor="FFEDD5"),
        "medium": PatternFill("solid", fgColor="FEF3C7"),
        "low": PatternFill("solid", fgColor="DCFCE7"),
        "info": PatternFill("solid", fgColor="E0E7FF"),
    }
    for r in records:
        s2.append([r.get(c, "") for c in CSV_COLUMNS])
    for row_idx, r in enumerate(records, start=2):
        sev = (r.get("severity") or "info").lower()
        if sev in sev_fill:
            for col in range(1, len(headers) + 1):
                s2.cell(row=row_idx, column=col).fill = sev_fill[sev]
    for col_idx, _ in enumerate(headers, start=1):
        s2.column_dimensions[get_column_letter(col_idx)].width = 18

    # Sheet 3: Incidents
    s3 = wb.create_sheet("Incidents")
    s3.append(["ID", "Title", "Severity", "Summary", "Recommendations", "Created"])
    for cell in s3[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="991B1B")
    for inc in incidents:
        recs = inc.get("recommendations") or []
        if isinstance(recs, list):
            recs = "\n".join(f"• {r}" for r in recs)
        s3.append([
            inc.get("id", ""), inc.get("title", ""), inc.get("severity", ""),
            inc.get("summary", ""), recs, str(inc.get("created_at", "")),
        ])
    s3.column_dimensions["A"].width = 38
    s3.column_dimensions["B"].width = 40
    s3.column_dimensions["C"].width = 12
    s3.column_dimensions["D"].width = 60
    s3.column_dimensions["E"].width = 60
    s3.column_dimensions["F"].width = 25

    wb.save(str(path))


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def _to_markdown(scan, records, incidents, path, *, org_name="", masked_key=""):
    lines = [
        f"# Exposure Sentinel — Scan Report",
        "",
        f"| Field | Value |",
        f"|---|---|",
        f"| Organization | {org_name} |",
        f"| Scan ID | `{scan.get('id','')}` |",
        f"| Status | {scan.get('status','')} |",
        f"| Started | {scan.get('started_at','')} |",
        f"| Finished | {scan.get('finished_at','')} |",
        f"| Records found | {scan.get('records_found',0)} |",
        f"| New records | {scan.get('new_records',0)} |",
        f"| DeHashed key (masked) | `{masked_key or '—'}` |",
        f"| Exported | {datetime.now(timezone.utc).isoformat()} |",
        "",
        "## Incidents",
        "",
    ]
    if incidents:
        for inc in incidents:
            lines.append(f"### {inc.get('title','')}  ·  _{inc.get('severity','')}_")
            lines.append("")
            lines.append(inc.get("summary", ""))
            lines.append("")
            recs = inc.get("recommendations") or []
            if isinstance(recs, str):
                try:
                    recs = json.loads(recs)
                except Exception:  # noqa: BLE001
                    recs = [recs]
            for r in recs:
                lines.append(f"- {r}")
            lines.append("")
    else:
        lines.append("_No incidents._")
        lines.append("")

    lines.append("## Exposure records")
    lines.append("")
    lines.append("| Email | Source | PW | Hash | Severity | Score | New | Priv | MFA |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for r in records:
        lines.append(
            f"| `{r.get('email','')}` | {r.get('source_name','')} | "
            f"{'✓' if r.get('has_password') else ''} | "
            f"`{r.get('password_masked','') or '—'}` | "
            f"**{(r.get('severity') or 'info').upper()}** | "
            f"{r.get('severity_score',0)} | "
            f"{'🆕' if r.get('is_new') else ''} | "
            f"{'✓' if r.get('is_privileged') else '—'} | "
            f"{'✓' if r.get('mfa_enabled') else ('✗' if r.get('mfa_enabled') is False else '—')} |"
        )
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# SARIF 2.1.0 — for SIEM/SARIF consumers
# ---------------------------------------------------------------------------

def _to_sarif(scan, records, incidents, path, *, org_name="", masked_key=""):
    sev_level = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "none"}
    results = []
    for r in records:
        sev = (r.get("severity") or "info").lower()
        results.append({
            "ruleId": "exposure-record",
            "level": sev_level.get(sev, "none"),
            "message": {
                "text": (
                    f"Exposure record for {r.get('email','')} in {r.get('source_name','')}. "
                    f"Severity: {sev}. "
                    f"Has password: {r.get('has_password', False)}. "
                    f"Has password hash: {r.get('has_password_hash', False)}."
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f"exposure/{r.get('email','')}"},
                }
            }],
            "properties": {
                "severity": sev,
                "severity_score": r.get("severity_score", 0),
                "is_new": r.get("is_new", False),
                "is_privileged": r.get("is_privileged"),
                "mfa_enabled": r.get("mfa_enabled"),
                "source_name": r.get("source_name"),
            },
        })
    sarif = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Exposure Sentinel",
                    "version": "1.0.0",
                    "informationUri": "https://github.com/rksharma-owg/Exposure_Sentinel",
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).isoformat(),
            }],
            "results": results,
        }],
    }
    Path(path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
