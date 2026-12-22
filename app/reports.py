"""Compliance CSV and ReportLab PDF export generators for AegisFIM."""

import csv
from datetime import datetime, timezone
import io
import re
from typing import Any, Dict, List, Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.audit import list_audit_events, verify_audit_chain
from app.config import get_runtime_policy
from app.database import list_monitored_objects
from app.intelligence import batch_score_objects, build_incident_explainers

COMPLIANCE_DISCLAIMER = (
    "Control tags support security monitoring and audit readiness only; "
    "they do not constitute formal regulatory certification or attestation."
)

_COMPLIANCE_CONTROLS: Dict[str, Dict[str, str]] = {
    "BASELINE_REGISTERED": {
        "iso27001": "A.8.24 / A.8.9",
        "soc2": "CC6.1 / CC7.1",
        "pci_dss": "Req 11.5.2",
        "hipaa": "164.312(c)(1)",
    },
    "INTEGRITY_TAMPERED": {
        "iso27001": "A.5.24 / A.8.15",
        "soc2": "CC7.2 / CC7.3",
        "pci_dss": "Req 11.5.2",
        "hipaa": "164.308(a)(6)",
    },
    "METADATA_DRIFT_DETECTED": {
        "iso27001": "A.8.9 / A.5.15",
        "soc2": "CC6.2 / CC7.2",
        "pci_dss": "Req 7.2 / 11.5",
        "hipaa": "164.312(a)(1)",
    },
    "OBJECT_MISSING": {
        "iso27001": "A.8.13 / A.5.24",
        "soc2": "CC7.2 / A1.2",
        "pci_dss": "Req 11.5.2",
        "hipaa": "164.308(a)(7)",
    },
    "MALWARE_QUARANTINED": {
        "iso27001": "A.8.7",
        "soc2": "CC6.8",
        "pci_dss": "Req 5.2 / 5.3",
        "hipaa": "164.308(a)(5)(ii)(B)",
    },
    "MALWARE_DETECTED": {
        "iso27001": "A.8.7",
        "soc2": "CC6.8 / CC7.2",
        "pci_dss": "Req 5.2 / 5.3",
        "hipaa": "164.308(a)(5)(ii)(B)",
    },
    "BASELINE_BLOCKED_INFECTED": {
        "iso27001": "A.8.7",
        "soc2": "CC6.8",
        "pci_dss": "Req 5.2 / 5.3",
        "hipaa": "164.308(a)(5)(ii)(B)",
    },
    "BASELINE_BLOCKED_SUSPICIOUS": {
        "iso27001": "A.8.7",
        "soc2": "CC6.8",
        "pci_dss": "Req 5.2 / 5.3",
        "hipaa": "164.308(a)(5)(ii)(B)",
    },
    "SAFE_ROLLBACK_EXECUTED": {
        "iso27001": "A.8.13 / A.5.26",
        "soc2": "CC7.4 / A1.3",
        "pci_dss": "Req 12.10.1",
        "hipaa": "164.308(a)(7)(ii)(B)",
    },
    "AUTH_LOGIN_FAILED": {
        "iso27001": "A.5.17 / A.8.15",
        "soc2": "CC6.1 / CC7.2",
        "pci_dss": "Req 8.3 / 10.2.4",
        "hipaa": "164.312(d)",
    },
    "SETTINGS_UPDATED": {
        "iso27001": "A.8.32 / A.8.9",
        "soc2": "CC8.1",
        "pci_dss": "Req 10.2.7",
        "hipaa": "164.312(b)",
    },
}
_DEFAULT_CONTROLS = {
    "iso27001": "A.8.15",
    "soc2": "CC7.2",
    "pci_dss": "Req 10.2",
    "hipaa": "164.312(b)",
}
_CSV_FORMULA_PREFIX_RE = re.compile(
    r"^[\s\x00-\x1f\u200b-\u200f\u2028\u2029\ufeff]*[=+\-@;|]"
)
_CSV_DANGEROUS_LEAD_CHARS = ("=", "+", "-", "@", ";", "|", "\t", "\r", "\n")
_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def get_compliance_controls(event_type: str) -> Dict[str, str]:
    """Return compliance control tags for an audit event type."""
    return dict(_COMPLIANCE_CONTROLS.get(event_type.strip().upper(), _DEFAULT_CONTROLS))


def neutralize_csv_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection across leading whitespace, control, and trigger chars."""
    text = "" if value is None else str(value)
    sanitized = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if sanitized.startswith(_CSV_DANGEROUS_LEAD_CHARS) or _CSV_FORMULA_PREFIX_RE.match(
        sanitized
    ):
        return "'" + sanitized
    return sanitized


def _safe_pdf_text(value: Any, max_len: int = 240) -> str:
    """Strip XML 1.0 control chars, truncate oversized cells, and escape markup."""
    cleaned = _XML_CTRL_RE.sub("", "" if value is None else str(value))
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1] + "..."
    return escape(cleaned, {'"': "&quot;", "'": "&apos;"})


def _build_report_table(
    rows: List[List[Any]], col_widths: List[int], padding: int = 5
) -> Table:
    """Build a consistently styled ReportLab table with repeating header rows."""
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#000000")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), padding),
            ]
        )
    )
    return table


def generate_compliance_csv(db_path: Optional[str] = None) -> str:
    """Generate a formula-injection-safe CSV compliance & audit report."""
    events = list_audit_events(limit=500, db_path=db_path)
    risk_cache = batch_score_objects(
        [str(ev.get("object_key", "") or "") for ev in events], db_path=db_path
    )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "event_id",
            "timestamp_utc",
            "event_type",
            "actor",
            "object_key",
            "risk_score",
            "severity",
            "iso_27001",
            "soc2",
            "pci_dss",
            "hipaa",
            "before_digest",
            "after_digest",
            "disclaimer",
        ]
    )

    if not events:
        writer.writerow(
            [neutralize_csv_cell(c) for c in ("", "", "NO_EVENTS", "", "", 0, "INFO", "", "", "", "", "", "", COMPLIANCE_DISCLAIMER)]
        )
        return buf.getvalue()

    for ev in events:
        key = str(ev.get("object_key", "") or "")
        risk_info = risk_cache.get(key, {"risk_score": 0, "severity": "INFO"})
        controls = get_compliance_controls(str(ev.get("event_type", "")))

        row = [
            ev.get("event_id", ""),
            ev.get("timestamp_utc", ""),
            ev.get("event_type", ""),
            ev.get("actor", ""),
            key,
            risk_info["risk_score"],
            risk_info["severity"],
            f"ISO 27001 {controls['iso27001']}",
            f"SOC 2 {controls['soc2']}",
            f"PCI DSS {controls['pci_dss']}",
            f"HIPAA {controls['hipaa']}",
            ev.get("before_digest", ""),
            ev.get("after_digest", ""),
            COMPLIANCE_DISCLAIMER,
        ]
        writer.writerow([neutralize_csv_cell(cell) for cell in row])

    return buf.getvalue()


def generate_compliance_pdf(db_path: Optional[str] = None) -> bytes:
    """Generate a PDF executive summary, risk overview, and compliance audit report."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
        title="AegisFIM Compliance & Risk Report",
    )
    styles = getSampleStyleSheet()
    story: List[Any] = []

    policy = get_runtime_policy(db_path=db_path)
    chain = verify_audit_chain(db_path=db_path)
    monitored = list_monitored_objects(db_path=db_path)
    explainers = build_incident_explainers(db_path=db_path)
    events = list_audit_events(limit=25, db_path=db_path)

    story.append(
        Paragraph("<b>AegisFIM — Compliance &amp; Risk Intelligence Report</b>", styles["Title"])
    )
    story.append(
        Paragraph(
            _safe_pdf_text(
                f"Generated: {datetime.now(timezone.utc).isoformat()} | "
                f"Backend: {policy['storage_backend']} | "
                f"Hash Policy: {str(policy['default_hash_algorithm']).upper()} | "
                f"Audit Chain: {chain['status']} ({chain['total_entries']} entries)",
                max_len=300,
            ),
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 8))
    story.append(
        Paragraph(f"<i>Disclaimer: {_safe_pdf_text(COMPLIANCE_DISCLAIMER, max_len=300)}</i>", styles["Normal"])
    )
    story.append(Spacer(1, 14))

    story.append(Paragraph("<b>Executive Summary &amp; Risk Overview</b>", styles["Heading2"]))
    summary_data = [
        ["Metric", "Value"],
        ["Monitored Objects", str(len(monitored))],
        ["Flagged Incidents", str(explainers["summary"]["total_incidents"])],
        [
            "Critical / High Incidents",
            f"{explainers['summary']['critical']} / {explainers['summary']['high']}",
        ],
        ["Highest Object Risk Score", f"{explainers['summary']['max_risk_score']} / 100"],
        ["HMAC Audit Chain Status", str(chain["status"])],
    ]
    story.append(_build_report_table(summary_data, [220, 310], padding=6))
    story.append(Spacer(1, 14))

    story.append(Paragraph("<b>Flagged Incident Explainers</b>", styles["Heading2"]))
    total_inc = len(explainers["incidents"])
    if total_inc > 15:
        story.append(
            Paragraph(f"<i>Showing top 15 of {total_inc} flagged incidents.</i>", styles["Normal"])
        )
    if explainers["incidents"]:
        inc_rows: List[List[Any]] = [["Object Key", "Score", "Severity", "Summary"]]
        for inc in explainers["incidents"][:15]:
            inc_rows.append(
                [
                    Paragraph(_safe_pdf_text(inc["affected_resource"], max_len=140), styles["Normal"]),
                    str(inc["risk_score"]),
                    str(inc["severity"]),
                    Paragraph(_safe_pdf_text(inc["summary"], max_len=240), styles["Normal"]),
                ]
            )
        story.append(_build_report_table(inc_rows, [150, 45, 70, 265], padding=5))
    else:
        story.append(Paragraph("No active flagged incidents.", styles["Normal"]))
    story.append(Spacer(1, 14))

    story.append(Paragraph("<b>Recent Audit Timeline &amp; Control Mappings</b>", styles["Heading2"]))
    total_chain = int(chain.get("total_entries", len(events)))
    if total_chain > len(events):
        story.append(
            Paragraph(f"<i>Showing latest {len(events)} of {total_chain} audit events.</i>", styles["Normal"])
        )
    if events:
        ev_rows: List[List[Any]] = [
            ["Timestamp (UTC)", "Event Type", "Actor", "ISO 27001 / SOC 2 / PCI / HIPAA"]
        ]
        for ev in events:
            ctrl = get_compliance_controls(str(ev.get("event_type", "")))
            tags = (
                f"ISO {ctrl['iso27001']} | SOC2 {ctrl['soc2']} | "
                f"PCI {ctrl['pci_dss']} | HIPAA {ctrl['hipaa']}"
            )
            ev_rows.append(
                [
                    Paragraph(_safe_pdf_text(str(ev.get("timestamp_utc", ""))[:19], max_len=32), styles["Normal"]),
                    Paragraph(_safe_pdf_text(ev.get("event_type", ""), max_len=64), styles["Normal"]),
                    Paragraph(_safe_pdf_text(ev.get("actor", ""), max_len=100), styles["Normal"]),
                    Paragraph(_safe_pdf_text(tags, max_len=140), styles["Normal"]),
                ]
            )
        story.append(_build_report_table(ev_rows, [105, 130, 105, 190], padding=4))
    else:
        story.append(Paragraph("No audit events recorded.", styles["Normal"]))

    doc.build(story)
    return buf.getvalue()
