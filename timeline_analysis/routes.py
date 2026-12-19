
from flask import Blueprint, request, jsonify
from flask_login import current_user

from database import get_connection
from authorization import require_role, can_access_evidence


timeline_bp = Blueprint("timeline", __name__)

ALLOWED_EVENT_TYPES = {
    "EVIDENCE",
    "INTEGRITY",
    "AUDIT",
    "MEMORY_ANALYSIS",
    "EVENT_LOG_ANALYSIS",
    "NETWORK_ANALYSIS",
    "THREAT_DETECTION"
}


@timeline_bp.route("/api/timeline", methods=["GET"])
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def get_timeline():
    evidence_id = request.args.get("evidence_id")
    event_type = request.args.get("event_type")
    start = request.args.get("start")
    end = request.args.get("end")
    limit = request.args.get("limit", "500")

    if evidence_id is not None:
        try:
            evidence_id = int(evidence_id)
            if evidence_id <= 0:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({
                "success": False,
                "error": "evidence_id must be a positive integer."
            }), 400

    if event_type is not None:
        event_type = event_type.upper()
        if event_type not in ALLOWED_EVENT_TYPES:
            return jsonify({
                "success": False,
                "error": "Invalid event_type filter.",
                "allowed_types": sorted(ALLOWED_EVENT_TYPES)
            }), 400

    try:
        limit = int(limit)
        if not 1 <= limit <= 1000:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "error": "limit must be between 1 and 1000."
        }), 400

    if start is not None and end is not None and start > end:
        return jsonify({
            "success": False,
            "error": "start must not be later than end."
        }), 400

    connection = get_connection()

    try:
        # If a specific evidence ID is requested, authorize it first.
        # Return 404 for inaccessible evidence to avoid exposing its existence.
        if evidence_id is not None:
            if not can_access_evidence(connection, evidence_id):
                return jsonify({
                    "success": False,
                    "error": "Evidence not found."
                }), 404

        query = """
            SELECT *
            FROM (
                SELECT
                    'EVIDENCE-' || e.id AS event_id,
                    e.id AS evidence_id,
                    e.filename,
                    'EVIDENCE' AS event_type,
                    'Evidence uploaded' AS title,
                    'Evidence file registered and stored.' AS description,
                    e.uploaded_at AS event_time,
                    'evidence' AS source_table,
                    e.id AS source_record_id,
                    e.status AS status,
                    'SYSTEM' AS actor
                FROM evidence e

                UNION ALL

                SELECT
                    'VERIFY-' || v.id,
                    v.evidence_id,
                    e.filename,
                    'INTEGRITY',
                    'Evidence integrity verification',
                    v.message,
                    v.verified_at,
                    'evidence_verifications',
                    v.id,
                    v.integrity,
                    v.actor
                FROM evidence_verifications v
                JOIN evidence e ON e.id = v.evidence_id

                UNION ALL

                SELECT
                    'AUDIT-' || a.id,
                    a.evidence_id,
                    e.filename,
                    'AUDIT',
                    a.action,
                    COALESCE(a.details, 'Evidence audit action recorded.'),
                    a.created_at,
                    'evidence_audit',
                    a.id,
                    'RECORDED',
                    a.actor
                FROM evidence_audit a
                JOIN evidence e ON e.id = a.evidence_id

                UNION ALL

                SELECT
                    'MEMORY-START-' || m.id,
                    m.evidence_id,
                    e.filename,
                    'MEMORY_ANALYSIS',
                    'Memory analysis started: ' || m.plugin,
                    'Volatility plugin analysis started.',
                    m.started_at,
                    'memory_analyses',
                    m.id,
                    m.status,
                    m.actor
                FROM memory_analyses m
                JOIN evidence e ON e.id = m.evidence_id

                UNION ALL

                SELECT
                    'MEMORY-END-' || m.id,
                    m.evidence_id,
                    e.filename,
                    'MEMORY_ANALYSIS',
                    'Memory analysis completed: ' || m.plugin,
                    COALESCE(m.error, 'Memory analysis execution finished.'),
                    m.completed_at,
                    'memory_analyses',
                    m.id,
                    m.status,
                    m.actor
                FROM memory_analyses m
                JOIN evidence e ON e.id = m.evidence_id
                WHERE m.completed_at IS NOT NULL

                UNION ALL

                SELECT
                    'EVENT-START-' || a.id,
                    a.evidence_id,
                    e.filename,
                    'EVENT_LOG_ANALYSIS',
                    'Windows event log analysis started',
                    'Event log parsing and analysis started.',
                    a.started_at,
                    'event_log_analyses',
                    a.id,
                    a.status,
                    a.actor
                FROM event_log_analyses a
                JOIN evidence e ON e.id = a.evidence_id

                UNION ALL

                SELECT
                    'EVENT-END-' || a.id,
                    a.evidence_id,
                    e.filename,
                    'EVENT_LOG_ANALYSIS',
                    'Windows event log analysis completed',
                    'Events processed: ' || a.total_events ||
                    '; recognized: ' || a.recognized_events ||
                    '; skipped: ' || a.skipped_events,
                    a.completed_at,
                    'event_log_analyses',
                    a.id,
                    a.status,
                    a.actor
                FROM event_log_analyses a
                JOIN evidence e ON e.id = a.evidence_id
                WHERE a.completed_at IS NOT NULL

                UNION ALL

                SELECT
                    'NETWORK-START-' || n.id,
                    n.evidence_id,
                    e.filename,
                    'NETWORK_ANALYSIS',
                    'Network analysis started',
                    'Network packet analysis started.',
                    n.started_at,
                    'network_analyses',
                    n.id,
                    n.status,
                    n.actor
                FROM network_analyses n
                JOIN evidence e ON e.id = n.evidence_id

                UNION ALL

                SELECT
                    'NETWORK-END-' || n.id,
                    n.evidence_id,
                    e.filename,
                    'NETWORK_ANALYSIS',
                    'Network analysis completed',
                    'Packets analyzed: ' || n.total_packets ||
                    '; TCP: ' || n.tcp_packets ||
                    '; UDP: ' || n.udp_packets ||
                    '; DNS: ' || n.dns_packets,
                    n.completed_at,
                    'network_analyses',
                    n.id,
                    n.status,
                    n.actor
                FROM network_analyses n
                JOIN evidence e ON e.id = n.evidence_id
                WHERE n.completed_at IS NOT NULL

                UNION ALL

                SELECT
                    'DETECTION-' || d.id,
                    d.evidence_id,
                    e.filename,
                    'THREAT_DETECTION',
                    d.title,
                    d.description,
                    d.created_at,
                    'threat_detections',
                    d.id,
                    d.status,
                    'SYSTEM'
                FROM threat_detections d
                JOIN evidence e ON e.id = d.evidence_id
            ) AS timeline
            WHERE 1 = 1
        """

        parameters = []

        # ADMIN can view all timeline events.
        # INVESTIGATOR and AUDITOR can only view evidence linked to cases
        # where they are members of every case linked to that evidence.
        # Unlinked evidence remains ADMIN-only.
        if current_user.role != "ADMIN":
            try:
                user_id = int(current_user.id)
            except (TypeError, ValueError):
                return jsonify({
                    "success": False,
                    "error": "User authorization could not be verified."
                }), 403

            query += """
                AND evidence_id IN (
                    SELECT e.id
                    FROM evidence e
                    WHERE EXISTS (
                        SELECT 1
                        FROM case_evidence ce
                        WHERE ce.evidence_id = e.id
                    )
                    AND NOT EXISTS (
                        SELECT 1
                        FROM case_evidence ce
                        WHERE ce.evidence_id = e.id
                        AND NOT EXISTS (
                            SELECT 1
                            FROM case_memberships cm
                            WHERE cm.case_id = ce.case_id
                            AND cm.user_id = ?
                        )
                    )
                )
            """
            parameters.append(user_id)

        if evidence_id is not None:
            query += " AND evidence_id = ?"
            parameters.append(evidence_id)

        if event_type is not None:
            query += " AND event_type = ?"
            parameters.append(event_type)

        if start is not None:
            query += " AND event_time >= ?"
            parameters.append(start)

        if end is not None:
            query += " AND event_time <= ?"
            parameters.append(end)

        query += """
            ORDER BY event_time ASC, event_id ASC
            LIMIT ?
        """
        parameters.append(limit)

        records = connection.execute(
            query,
            parameters
        ).fetchall()

        events = [dict(record) for record in records]

        return jsonify({
            "success": True,
            "count": len(events),
            "filters": {
                "evidence_id": evidence_id,
                "event_type": event_type,
                "start": start,
                "end": end,
                "limit": limit
            },
            "timeline": events
        }), 200

    except Exception:
        return jsonify({
            "success": False,
            "error": "Could not generate the forensic timeline."
        }), 500

    finally:
        connection.close()
