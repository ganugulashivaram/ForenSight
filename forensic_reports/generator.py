import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from database import get_connection
from evidence_manager import calculate_sha256


REPORT_DIRECTORY = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "generated_reports")
)

ALLOWED_REPORT_TYPES = {
    "CASE_SUMMARY",
    "EVIDENCE_SUMMARY",
    "FULL_FORENSIC",
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def parse_json(value, default=None):
    if not value:
        return default if default is not None else {}

    try:
        return json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError):
        return default if default is not None else {}


def safe_text(value):
    if value is None or value == "":
        return "Not available"

    return escape(str(value))


def fetch_all(connection, query, parameters=()):
    return [
        dict(row)
        for row in connection.execute(query, parameters).fetchall()
    ]


def get_evidence_records(connection, case_id=None, evidence_id=None):
    if evidence_id is not None:
        return fetch_all(
            connection,
            "SELECT * FROM evidence WHERE id = ?",
            (evidence_id,),
        )

    if case_id is not None:
        return fetch_all(
            connection,
            """
            SELECT e.*
            FROM evidence e
            INNER JOIN case_evidence ce ON ce.evidence_id = e.id
            WHERE ce.case_id = ?
            ORDER BY e.id
            """,
            (case_id,),
        )

    return fetch_all(
        connection,
        "SELECT * FROM evidence ORDER BY id",
    )


def get_case_record(connection, case_id):
    if case_id is None:
        return None

    row = connection.execute(
        "SELECT * FROM cases WHERE id = ?",
        (case_id,),
    ).fetchone()

    return dict(row) if row else None


def get_case_activity(connection, case_id):
    if case_id is None:
        return []

    return fetch_all(
        connection,
        """
        SELECT action, actor, details, created_at
        FROM case_activity
        WHERE case_id = ?
        ORDER BY created_at
        """,
        (case_id,),
    )


def get_evidence_activity(connection, evidence_ids):
    if not evidence_ids:
        return []

    placeholders = ",".join("?" for _ in evidence_ids)

    return fetch_all(
        connection,
        f"""
        SELECT evidence_id, action, actor, details, created_at
        FROM evidence_audit
        WHERE evidence_id IN ({placeholders})
        ORDER BY created_at
        """,
        tuple(evidence_ids),
    )


def get_integrity_records(connection, evidence_ids):
    if not evidence_ids:
        return []

    placeholders = ",".join("?" for _ in evidence_ids)

    return fetch_all(
        connection,
        f"""
        SELECT evidence_id, actor, integrity, original_hash,
               current_hash, message, verified_at
        FROM evidence_verifications
        WHERE evidence_id IN ({placeholders})
        ORDER BY verified_at DESC
        """,
        tuple(evidence_ids),
    )


def get_analysis_records(connection, evidence_ids):
    if not evidence_ids:
        return {
            "memory": [],
            "event_logs": [],
            "network": [],
        }

    placeholders = ",".join("?" for _ in evidence_ids)
    parameters = tuple(evidence_ids)

    memory = fetch_all(
        connection,
        f"""
        SELECT id, evidence_id, plugin, status, output, error,
               return_code, actor, started_at, completed_at
        FROM memory_analyses
        WHERE evidence_id IN ({placeholders})
        ORDER BY id
        """,
        parameters,
    )

    event_logs = fetch_all(
        connection,
        f"""
        SELECT id, evidence_id, status, total_events, skipped_events,
               recognized_events, failed_logon_count,
               successful_logon_count, process_creation_count,
               event_counts, analysis_results, error, actor,
               started_at, completed_at
        FROM event_log_analyses
        WHERE evidence_id IN ({placeholders})
        ORDER BY id
        """,
        parameters,
    )

    network = fetch_all(
        connection,
        f"""
        SELECT id, evidence_id, status, total_packets, ipv4_packets,
               ipv6_packets, tcp_packets, udp_packets, dns_packets,
               source_ips, destination_ips, protocol_counts,
               findings, error, actor, started_at, completed_at
        FROM network_analyses
        WHERE evidence_id IN ({placeholders})
        ORDER BY id
        """,
        parameters,
    )

    for record in event_logs:
        record["event_counts"] = parse_json(
            record.get("event_counts"), {}
        )
        record["analysis_results"] = parse_json(
            record.get("analysis_results"), {}
        )

    for record in network:
        record["source_ips"] = parse_json(
            record.get("source_ips"), []
        )
        record["destination_ips"] = parse_json(
            record.get("destination_ips"), []
        )
        record["protocol_counts"] = parse_json(
            record.get("protocol_counts"), {}
        )
        record["findings"] = parse_json(
            record.get("findings"), []
        )

    return {
        "memory": memory,
        "event_logs": event_logs,
        "network": network,
    }


def get_threat_detections(connection, evidence_ids):
    if not evidence_ids:
        return []

    placeholders = ",".join("?" for _ in evidence_ids)

    return fetch_all(
        connection,
        f"""
        SELECT id, evidence_id, source_type, source_analysis_id,
               rule_id, title, description, severity, confidence,
               status, created_at
        FROM threat_detections
        WHERE evidence_id IN ({placeholders})
        ORDER BY id
        """,
        tuple(evidence_ids),
    )


def check_current_integrity(evidence):
    original_hash = evidence.get("sha256_hash")
    file_path = evidence.get("file_path")

    result = {
        "evidence_id": evidence.get("id"),
        "original_hash": original_hash,
        "current_hash": None,
        "integrity": "MISSING",
        "message": "Evidence file is missing or inaccessible.",
    }

    if not file_path or not os.path.isfile(file_path):
        return result

    try:
        current_hash = calculate_sha256(file_path)
        result["current_hash"] = current_hash

        if original_hash and current_hash == original_hash:
            result["integrity"] = "VERIFIED"
            result["message"] = (
                "Current file hash matches the registered SHA-256 hash."
            )
        else:
            result["integrity"] = "COMPROMISED"
            result["message"] = (
                "Current file hash does not match the registered hash."
            )

    except OSError as error:
        result["message"] = (
            f"Unable to calculate current hash: {error}"
        )

    return result


def collect_report_data(
    report_type,
    case_id=None,
    evidence_id=None,
):
    connection = get_connection()

    try:
        case_record = get_case_record(connection, case_id)

        if case_id is not None and case_record is None:
            raise ValueError("The requested case does not exist.")

        if case_id is not None and evidence_id is not None:
            linked = connection.execute(
                """
                SELECT 1
                FROM case_evidence
                WHERE case_id = ? AND evidence_id = ?
                LIMIT 1
                """,
                (case_id, evidence_id),
            ).fetchone()

            if not linked:
                raise ValueError(
                    "The selected evidence is not linked to the selected case."
                )

        evidence_records = get_evidence_records(
            connection,
            case_id=case_id,
            evidence_id=evidence_id,
        )

        if evidence_id is not None and not evidence_records:
            raise ValueError(
                "The requested evidence record does not exist."
            )

        if report_type == "CASE_SUMMARY" and not evidence_records:
            raise ValueError(
                "The selected case does not have linked evidence."
            )

        evidence_ids = [
            record["id"] for record in evidence_records
        ]

        integrity_results = [
            check_current_integrity(record)
            for record in evidence_records
        ]

        return {
            "case": case_record,
            "evidence": evidence_records,
            "integrity": integrity_results,
            "integrity_history": get_integrity_records(
                connection, evidence_ids
            ),
            "evidence_activity": get_evidence_activity(
                connection, evidence_ids
            ),
            "case_activity": get_case_activity(
                connection, case_id
            ),
            "analyses": get_analysis_records(
                connection, evidence_ids
            ),
            "threat_detections": get_threat_detections(
                connection, evidence_ids
            ),
        }

    finally:
        connection.close()


def make_styles():
    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=21,
            leading=26,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#16345c"),
            spaceAfter=12,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#16345c"),
            spaceBefore=15,
            spaceAfter=8,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallBody",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
            spaceAfter=4,
            wordWrap="CJK",
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallCell",
            parent=styles["BodyText"],
            fontSize=7,
            leading=9,
            wordWrap="CJK",
        )
    )

    return styles


def paragraph(value, style):
    return Paragraph(safe_text(value), style)


def add_section(story, heading, styles):
    story.append(
        Paragraph(escape(heading), styles["SectionHeading"])
    )


def add_table(story, headers, rows, styles):
    cell_style = styles["SmallCell"]

    data = [
        [paragraph(header, cell_style) for header in headers]
    ]

    for row in rows:
        data.append([
            paragraph(value, cell_style)
            for value in row
        ])

    if len(data) == 1:
        data.append(
            [paragraph("No records available.", cell_style)]
            + [
                paragraph("", cell_style)
                for _ in range(len(headers) - 1)
            ]
        )

    table = Table(
        data,
        repeatRows=1,
        colWidths=None,
        hAlign="LEFT",
    )

    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16345c")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                colors.HexColor("#f1f5f9"),
            ]),
        ])
    )

    story.append(table)
    story.append(Spacer(1, 8))


def build_pdf(
    file_path,
    title,
    report_number,
    report_type,
    generated_at,
    data,
    generated_by="SYSTEM",
):
    styles = make_styles()
    story = []

    story.append(
        Paragraph(escape(title), styles["ReportTitle"])
    )
    story.append(
        Paragraph(
            f"<b>Report Number:</b> {escape(report_number)}",
            styles["SmallBody"],
        )
    )
    story.append(
        Paragraph(
            f"<b>Report Type:</b> {escape(report_type)}",
            styles["SmallBody"],
        )
    )
    story.append(
        Paragraph(
            f"<b>Generated At:</b> {escape(generated_at)}",
            styles["SmallBody"],
        )
    )
    story.append(
        Paragraph(
            f"<b>Generated By:</b> {escape(str(generated_by))}",
            styles["SmallBody"],
        )
    )
    story.append(Spacer(1, 12))

    add_section(story, "1. Investigation Summary", styles)

    case_record = data.get("case")

    if case_record:
        add_table(
            story,
            ["Field", "Value"],
            [
                ["Case Number", case_record.get("case_number")],
                ["Title", case_record.get("title")],
                ["Status", case_record.get("status")],
                ["Priority", case_record.get("priority")],
                ["Assigned To", case_record.get("assigned_to")],
                ["Created At", case_record.get("created_at")],
                ["Updated At", case_record.get("updated_at")],
                ["Description", case_record.get("description")],
            ],
            styles,
        )
    else:
        story.append(
            Paragraph(
                "No specific case was selected for this report.",
                styles["SmallBody"],
            )
        )

    add_section(story, "2. Evidence Records", styles)

    evidence_rows = [
        [
            evidence.get("id"),
            evidence.get("filename"),
            evidence.get("file_size"),
            evidence.get("sha256_hash"),
            evidence.get("uploaded_at"),
            evidence.get("status"),
        ]
        for evidence in data["evidence"]
    ]

    add_table(
        story,
        [
            "ID", "Filename", "Size (bytes)",
            "Registered SHA-256", "Uploaded", "Status",
        ],
        evidence_rows,
        styles,
    )

    add_section(story, "3. Current Evidence Integrity", styles)

    integrity_rows = [
        [
            item.get("evidence_id"),
            item.get("integrity"),
            item.get("original_hash"),
            item.get("current_hash"),
            item.get("message"),
        ]
        for item in data["integrity"]
    ]

    add_table(
        story,
        [
            "Evidence ID", "Result", "Registered Hash",
            "Current Hash", "Details",
        ],
        integrity_rows,
        styles,
    )

    add_section(story, "4. Memory Forensics", styles)

    memory_rows = []

    for record in data["analyses"]["memory"]:
        output = record.get("output") or ""

        if len(output) > 1200:
            output = (
                output[:1200]
                + "\n[Output shortened in PDF]"
            )

        memory_rows.append([
            record.get("id"),
            record.get("evidence_id"),
            record.get("plugin"),
            record.get("status"),
            record.get("started_at"),
            output or record.get("error") or "No output",
        ])

    add_table(
        story,
        [
            "Analysis ID", "Evidence", "Plugin",
            "Status", "Started", "Output / Error",
        ],
        memory_rows,
        styles,
    )

    add_section(story, "5. Windows Event Log Analysis", styles)

    event_rows = [
        [
            record.get("id"),
            record.get("evidence_id"),
            record.get("status"),
            record.get("total_events"),
            record.get("recognized_events"),
            record.get("failed_logon_count"),
            record.get("successful_logon_count"),
            record.get("process_creation_count"),
            record.get("error") or "",
        ]
        for record in data["analyses"]["event_logs"]
    ]

    add_table(
        story,
        [
            "Analysis", "Evidence", "Status", "Total Events",
            "Recognized", "Failed Logons", "Successful Logons",
            "Process Events", "Error",
        ],
        event_rows,
        styles,
    )

    add_section(story, "6. Network Forensics", styles)

    network_rows = [
        [
            record.get("id"),
            record.get("evidence_id"),
            record.get("status"),
            record.get("total_packets"),
            record.get("ipv4_packets"),
            record.get("ipv6_packets"),
            record.get("tcp_packets"),
            record.get("udp_packets"),
            record.get("dns_packets"),
            json.dumps(
                record.get("findings", []),
                ensure_ascii=True,
            ),
        ]
        for record in data["analyses"]["network"]
    ]

    add_table(
        story,
        [
            "Analysis", "Evidence", "Status", "Packets",
            "IPv4", "IPv6", "TCP", "UDP", "DNS", "Findings",
        ],
        network_rows,
        styles,
    )

    add_section(story, "7. Threat Detection Results", styles)

    detection_rows = [
        [
            record.get("id"),
            record.get("evidence_id"),
            record.get("rule_id"),
            record.get("title"),
            record.get("severity"),
            record.get("confidence"),
            record.get("status"),
            record.get("created_at"),
        ]
        for record in data["threat_detections"]
    ]

    add_table(
        story,
        [
            "ID", "Evidence", "Rule", "Detection",
            "Severity", "Confidence", "Status", "Created",
        ],
        detection_rows,
        styles,
    )

    add_section(story, "8. Case Activity", styles)

    case_activity_rows = [
        [
            record.get("action"),
            record.get("actor"),
            record.get("details"),
            record.get("created_at"),
        ]
        for record in data["case_activity"]
    ]

    add_table(
        story,
        ["Action", "Actor", "Details", "Timestamp"],
        case_activity_rows,
        styles,
    )

    add_section(story, "9. Evidence Audit Activity", styles)

    evidence_activity_rows = [
        [
            record.get("evidence_id"),
            record.get("action"),
            record.get("actor"),
            record.get("details"),
            record.get("created_at"),
        ]
        for record in data["evidence_activity"]
    ]

    add_table(
        story,
        ["Evidence", "Action", "Actor", "Details", "Timestamp"],
        evidence_activity_rows,
        styles,
    )

    add_section(story, "10. Forensic Limitations and Notes", styles)

    notes = [
        "Threat detections and suspicious artifacts are investigative leads. "
        "They do not independently prove malicious activity or compromise.",
        "Analysis results are limited to the records stored by ForenSight. "
        "The application does not claim to retain raw event-log records "
        "when only aggregate results are stored.",
        "Evidence integrity is assessed by comparing the current SHA-256 "
        "hash with the registered hash at report-generation time.",
        "File read-only protection is application-level and does not establish "
        "operating-system-level immutability.",
        "Report generation records the authenticated application account "
        "that requested the report. Attribution depends on the security "
        "of that account and its authentication session.",
        "This report is a technical summary and should be reviewed by a "
        "qualified investigator before being used for formal conclusions.",
    ]

    for note in notes:
        story.append(
            Paragraph(
                "• " + escape(note),
                styles["SmallBody"],
            )
        )

    document = SimpleDocTemplate(
        file_path,
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=title,
        author="ForenSight",
    )

    document.build(story)


def reserve_report_file():
    os.makedirs(REPORT_DIRECTORY, exist_ok=True)

    for _ in range(20):
        report_suffix = uuid.uuid4().hex[:8].upper()
        report_number = (
            "FSR-"
            f"{datetime.now(timezone.utc).strftime('%Y%m%d')}-"
            f"{report_suffix}"
        )

        filename = f"{report_number}.pdf"
        file_path = os.path.abspath(
            os.path.join(REPORT_DIRECTORY, filename)
        )

        if os.path.commonpath(
            [os.path.realpath(REPORT_DIRECTORY), os.path.realpath(file_path)]
        ) != os.path.realpath(REPORT_DIRECTORY):
            raise ValueError("Invalid report storage path.")

        try:
            descriptor = os.open(
                file_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError:
            continue

        os.close(descriptor)
        return report_number, file_path

    raise RuntimeError(
        "Unable to reserve a unique report filename. Please try again."
    )


def generate_report(
    report_type,
    title,
    case_id=None,
    evidence_id=None,
    generated_by="SYSTEM",
):
    report_type = str(report_type or "").strip().upper()
    title = str(title or "").strip()
    generated_by = str(generated_by or "").strip()

    if report_type not in ALLOWED_REPORT_TYPES:
        raise ValueError("Invalid report type.")

    if not title:
        raise ValueError("Report title is required.")

    if len(title) > 150:
        raise ValueError("Report title cannot exceed 150 characters.")

    if not generated_by:
        raise ValueError("Report generation account is required.")

    if len(generated_by) > 128:
        raise ValueError(
            "Report generation account cannot exceed 128 characters."
        )

    if report_type == "CASE_SUMMARY" and case_id is None:
        raise ValueError("A case ID is required for a case summary.")

    if report_type == "EVIDENCE_SUMMARY" and evidence_id is None:
        raise ValueError(
            "An evidence ID is required for an evidence summary."
        )

    if report_type == "FULL_FORENSIC" and case_id is None:
        raise ValueError(
            "A case ID is required for a full forensic report."
        )

    if case_id is not None and (
        isinstance(case_id, bool)
        or not isinstance(case_id, int)
        or case_id <= 0
    ):
        raise ValueError("Case ID must be a positive integer.")

    if evidence_id is not None and (
        isinstance(evidence_id, bool)
        or not isinstance(evidence_id, int)
        or evidence_id <= 0
    ):
        raise ValueError("Evidence ID must be a positive integer.")

    data = collect_report_data(
        report_type,
        case_id=case_id,
        evidence_id=evidence_id,
    )

    generated_at = current_timestamp()
    report_number, file_path = reserve_report_file()

    database_committed = False
    connection = None

    try:
        build_pdf(
            file_path=file_path,
            title=title,
            report_number=report_number,
            report_type=report_type,
            generated_at=generated_at,
            data=data,
            generated_by=generated_by,
        )

        pdf_hash = hashlib.sha256()

        with open(file_path, "rb") as report_file:
            for chunk in iter(
                lambda: report_file.read(1024 * 1024),
                b"",
            ):
                pdf_hash.update(chunk)

        report_hash = pdf_hash.hexdigest()

        content_snapshot = {
            "report_number": report_number,
            "title": title,
            "report_type": report_type,
            "case_id": case_id,
            "evidence_ids": [
                item["id"] for item in data["evidence"]
            ],
            "generated_at": generated_at,
            "generated_by": generated_by,
            "integrity": data["integrity"],
            "analysis_counts": {
                "memory": len(data["analyses"]["memory"]),
                "event_logs": len(data["analyses"]["event_logs"]),
                "network": len(data["analyses"]["network"]),
                "threat_detections": len(
                    data["threat_detections"]
                ),
            },
        }

        connection = get_connection()

        cursor = connection.execute(
            """
            INSERT INTO forensic_reports (
                report_number,
                title,
                report_type,
                case_id,
                file_path,
                sha256_hash,
                content_snapshot,
                generated_by,
                generated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_number,
                title,
                report_type,
                case_id,
                file_path,
                report_hash,
                json.dumps(content_snapshot),
                generated_by,
                generated_at,
            ),
        )

        connection.commit()
        database_committed = True
        report_id = cursor.lastrowid

        return {
            "success": True,
            "report_id": report_id,
            "report_number": report_number,
            "title": title,
            "report_type": report_type,
            "file_path": file_path,
            "sha256_hash": report_hash,
            "generated_at": generated_at,
            "generated_by": generated_by,
            "content_snapshot": content_snapshot,
        }

    except Exception:
        if connection is not None and not database_committed:
            try:
                connection.rollback()
            except Exception:
                pass

        raise

    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass

        if not database_committed:
            try:
                if os.path.isfile(file_path):
                    os.remove(file_path)
            except OSError:
                pass