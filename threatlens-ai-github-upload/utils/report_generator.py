import json
from datetime import datetime
from pathlib import Path

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
except ImportError:
    colors = None
    letter = None
    getSampleStyleSheet = None
    Paragraph = None
    SimpleDocTemplate = None
    Spacer = None
    Table = None
    TableStyle = None

from config import REPORTS_DIR


def generate_json_report(scan_id, payload):
    REPORTS_DIR.mkdir(exist_ok=True)
    path = REPORTS_DIR / f"threatlens_scan_{scan_id}.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return str(path)


def generate_pdf_report(scan_id, payload):
    REPORTS_DIR.mkdir(exist_ok=True)
    path = REPORTS_DIR / f"threatlens_scan_{scan_id}.pdf"

    if SimpleDocTemplate is None:
        fallback = REPORTS_DIR / f"threatlens_scan_{scan_id}_pdf_unavailable.txt"
        fallback.write_text(
            "PDF generation requires reportlab. Install requirements.txt and scan again.\n"
            + json.dumps(payload, indent=2),
            encoding="utf-8",
        )
        return str(fallback)

    doc = SimpleDocTemplate(str(path), pagesize=letter, title="ThreatLens AI Scan Report")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("ThreatLens AI - URL Threat Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Generated: {datetime.utcnow().isoformat(timespec='seconds')}Z", styles["Normal"]),
        Spacer(1, 12),
    ]

    summary = [
        ["URL", payload["url"]],
        ["Prediction", payload["result"]],
        ["Risk Score", f"{payload['risk_score']}%"],
        ["Confidence", f"{payload['confidence']}%"],
        ["Timestamp", payload["timestamp"]],
    ]
    summary_table = Table(summary, colWidths=[110, 390])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ]
        )
    )
    story.extend([summary_table, Spacer(1, 16), Paragraph("Detection Reasons", styles["Heading2"])])

    for reason in payload.get("reasons", []):
        story.append(Paragraph(f"- {reason}", styles["Normal"]))

    osint_rows = [[key.replace("_", " ").title(), str(value)] for key, value in payload.get("osint", {}).items()]
    if osint_rows:
        story.extend([Spacer(1, 16), Paragraph("OSINT Details", styles["Heading2"])])
        osint_table = Table(osint_rows, colWidths=[160, 340])
        osint_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(osint_table)

    doc.build(story)
    return str(Path(path))
