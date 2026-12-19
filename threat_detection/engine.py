
import json
import re
from datetime import datetime, timezone

from database import get_connection


FAILED_LOGON_THRESHOLD = 5


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def normalize_actor(actor):
    """Return a valid audit actor, defaulting to SYSTEM."""
    if not isinstance(actor, str) or not actor.strip():
        return "SYSTEM"

    return actor.strip()


def parse_json(value, default):
    if not value:
        return default

    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default


def normalize_severity(value, default="MEDIUM"):
    severity = str(value or default).upper()

    if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        return default

    return severity


def insert_detection(
    connection,
    evidence_id,
    source_type,
    source_analysis_id,
    rule_id,
    title,
    description,
    severity,
    confidence,
    actor="SYSTEM",
):
    actor = normalize_actor(actor)
    created_at = current_timestamp()

    cursor = connection.execute(
        """
        INSERT OR IGNORE INTO threat_detections (
            evidence_id,
            source_type,
            source_analysis_id,
            rule_id,
            title,
            description,
            severity,
            confidence,
            status,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
        """,
        (
            evidence_id,
            source_type,
            source_analysis_id,
            rule_id,
            title,
            description,
            normalize_severity(severity),
            confidence,
            created_at
        )
    )

    if cursor.rowcount == 0:
        return None

    detection_id = cursor.lastrowid

    connection.execute(
        """
        INSERT INTO evidence_audit (
            evidence_id,
            action,
            actor,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            evidence_id,
            "THREAT_DETECTION",
            actor,
            json.dumps({
                "detection_id": detection_id,
                "source_type": source_type,
                "source_analysis_id": source_analysis_id,
                "rule_id": rule_id,
                "severity": severity
            }),
            created_at
        )
    )

    return {
        "detection_id": detection_id,
        "source_type": source_type,
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "confidence": confidence
    }


def detect_network_findings(connection, evidence_filter=None, actor="SYSTEM"):
    query = """
        SELECT id, evidence_id, findings
        FROM network_analyses
        WHERE status = 'COMPLETED'
    """
    parameters = []

    if evidence_filter is not None:
        query += " AND evidence_id = ?"
        parameters.append(evidence_filter)

    rows = connection.execute(query, parameters).fetchall()
    detections = []

    for row in rows:
        findings = parse_json(row["findings"], [])

        if not isinstance(findings, list):
            continue

        grouped = {}

        for finding in findings:
            if not isinstance(finding, dict):
                continue

            finding_type = str(
                finding.get("type", "UNKNOWN")
            ).upper()

            grouped.setdefault(finding_type, []).append(finding)

        for finding_type, items in grouped.items():
            if finding_type == "UNKNOWN":
                continue

            descriptions = []

            for item in items[:10]:
                descriptions.append(
                    str(
                        item.get("description")
                        or "Network analyzer reported a suspicious pattern."
                    )
                )

            details = "; ".join(dict.fromkeys(descriptions))

            if len(items) > 10:
                details += f"; and {len(items) - 10} additional findings."

            detection = insert_detection(
                connection=connection,
                evidence_id=row["evidence_id"],
                source_type="NETWORK",
                source_analysis_id=row["id"],
                rule_id=f"NETWORK_{finding_type}",
                title=f"Network finding: {finding_type.replace('_', ' ').title()}",
                description=(
                    f"The network analysis reported {len(items)} finding(s). "
                    f"{details} Treat this as an investigative lead, "
                    "not confirmation of malicious activity."
                ),
                severity=max(
                    (
                        normalize_severity(
                            item.get("severity"),
                            "MEDIUM"
                        )
                        for item in items
                    ),
                    key=lambda value: (
                        {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
                        .get(value, 2)
                    )
                ),
                confidence="MEDIUM",
                actor=actor,
            )

            if detection:
                detections.append(detection)

    return detections


def detect_failed_logons(connection, evidence_filter=None, actor="SYSTEM"):
    query = """
        SELECT id, evidence_id, failed_logon_count, analysis_results
        FROM event_log_analyses
        WHERE status = 'COMPLETED'
    """
    parameters = []

    if evidence_filter is not None:
        query += " AND evidence_id = ?"
        parameters.append(evidence_filter)

    rows = connection.execute(query, parameters).fetchall()
    detections = []

    for row in rows:
        results = parse_json(row["analysis_results"], {})

        if not isinstance(results, dict):
            continue

        failed_logons = results.get("failed_logons", [])

        if not isinstance(failed_logons, list):
            failed_logons = []

        count = max(
            int(row["failed_logon_count"] or 0),
            len(failed_logons)
        )

        if count < FAILED_LOGON_THRESHOLD:
            continue

        source_ips = set()

        for event in failed_logons:
            if not isinstance(event, dict):
                continue

            event_data = event.get("event_data", {})

            if not isinstance(event_data, dict):
                continue

            ip_address = event_data.get("IpAddress")

            if ip_address and ip_address not in ("-", "127.0.0.1", "::1"):
                source_ips.add(str(ip_address))

        ip_summary = (
            ", ".join(sorted(source_ips))
            if source_ips
            else "No external source IP identified"
        )

        detection = insert_detection(
            connection=connection,
            evidence_id=row["evidence_id"],
            source_type="EVENT_LOG",
            source_analysis_id=row["id"],
            rule_id="WINDOWS_REPEATED_FAILED_LOGONS",
            title="Repeated failed logon activity",
            description=(
                f"The event-log analysis recorded {count} failed logons. "
                f"Observed external source IPs: {ip_summary}. "
                "Review account names, timestamps, logon types and source "
                "addresses to determine whether this activity is suspicious."
            ),
            severity="MEDIUM",
            confidence="MEDIUM",
            actor=actor,
        )

        if detection:
            detections.append(detection)

    return detections


def detect_memory_regions(connection, evidence_filter=None, actor="SYSTEM"):
    query = """
        SELECT id, evidence_id, plugin, output
        FROM memory_analyses
        WHERE status = 'COMPLETED'
          AND plugin LIKE '%malfind%'
    """
    parameters = []

    if evidence_filter is not None:
        query += " AND evidence_id = ?"
        parameters.append(evidence_filter)

    rows = connection.execute(query, parameters).fetchall()
    detections = []

    for row in rows:
        output = row["output"] or ""

        suspicious_regions = []

        for line in output.splitlines():
            if "PAGE_EXECUTE_READWRITE" not in line:
                continue

            match = re.match(
                r"^\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
                r"PAGE_EXECUTE_READWRITE\b",
                line
            )

            if match:
                suspicious_regions.append({
                    "pid": match.group(1),
                    "process": match.group(2),
                    "start": match.group(3),
                    "end": match.group(4)
                })

        if not suspicious_regions:
            continue

        process_summary = {}

        for region in suspicious_regions:
            process_name = region["process"]
            process_summary[process_name] = (
                process_summary.get(process_name, 0) + 1
            )

        process_details = ", ".join(
            f"{name}: {count} region(s)"
            for name, count in sorted(process_summary.items())
        )

        detection = insert_detection(
            connection=connection,
            evidence_id=row["evidence_id"],
            source_type="MEMORY",
            source_analysis_id=row["id"],
            rule_id="MEMORY_EXECUTE_READWRITE_REGION",
            title="Executable and writable memory regions detected",
            description=(
                f"Malfind reported {len(suspicious_regions)} "
                f"PAGE_EXECUTE_READWRITE region(s). "
                f"Processes: {process_details}. "
                "Executable-writable memory can be associated with "
                "code injection, but may also have legitimate explanations. "
                "Further memory investigation is required."
            ),
            severity="MEDIUM",
            confidence="MEDIUM",
            actor=actor,
        )

        if detection:
            detections.append(detection)

    return detections


def run_detection(evidence_id=None, actor="SYSTEM"):
    actor = normalize_actor(actor)

    if evidence_id is not None:
        if isinstance(evidence_id, bool) or not isinstance(evidence_id, int):
            return {
                "success": False,
                "error": "Evidence ID must be a positive integer."
            }

        if evidence_id <= 0:
            return {
                "success": False,
                "error": "Evidence ID must be a positive integer."
            }

    connection = get_connection()

    try:
        if evidence_id is not None:
            evidence = connection.execute(
                "SELECT id FROM evidence WHERE id = ?",
                (evidence_id,)
            ).fetchone()

            if not evidence:
                return {
                    "success": False,
                    "error": "Evidence not found."
                }

        detections = []

        detections.extend(
            detect_network_findings(connection, evidence_id, actor)
        )

        detections.extend(
            detect_failed_logons(connection, evidence_id, actor)
        )

        detections.extend(
            detect_memory_regions(connection, evidence_id, actor)
        )

        connection.commit()

        return {
            "success": True,
            "evidence_id": evidence_id,
            "new_detections": len(detections),
            "detections": detections
        }

    except Exception as error:
        connection.rollback()

        return {
            "success": False,
            "error": str(error)
        }

    finally:
        connection.close()


if __name__ == "__main__":
    result = run_detection()

    print(json.dumps(result, indent=4))
