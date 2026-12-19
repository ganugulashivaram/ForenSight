
import json
from datetime import datetime, timezone
from pathlib import Path

from database import get_connection
from evidence_manager import verify_evidence
from event_log_analysis.parser import parse_evtx_file
from event_log_analysis.detection import analyze_events


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def normalize_actor(actor):
    """Return a valid audit actor while preserving backward compatibility."""
    if not isinstance(actor, str) or not actor.strip():
        return "SYSTEM"

    return actor.strip()


def analyze_evidence(evidence_id, max_events=100000, actor="SYSTEM"):
    """
    Verify registered evidence, parse its EVTX records,
    classify important events, and persist analysis results.
    """

    actor = normalize_actor(actor)
    started_at = current_timestamp()

    # Retrieve evidence metadata.
    connection = get_connection()

    try:
        evidence = connection.execute("""
            SELECT id, filename, file_path, sha256_hash
            FROM evidence
            WHERE id = ?
        """, (evidence_id,)).fetchone()

    finally:
        connection.close()

    if evidence is None:
        return {
            "success": False,
            "status": "NOT_FOUND",
            "message": "Evidence record was not found."
        }

    evidence_path = Path(evidence["file_path"]).resolve()

    # Verify evidence integrity and record the authenticated actor.
    verification = verify_evidence(evidence_id, actor=actor)

    if not verification.get("success"):
        return {
            "success": False,
            "status": "VERIFICATION_ERROR",
            "message": verification.get("message")
        }

    if verification.get("integrity") != "VERIFIED":
        status = verification.get("integrity", "ERROR")
        completed_at = current_timestamp()

        return save_analysis(
            evidence_id=evidence_id,
            status=status,
            total_events=0,
            skipped_events=0,
            recognized_events=0,
            failed_logon_count=0,
            successful_logon_count=0,
            process_creation_count=0,
            event_counts={},
            analysis_results={},
            error=verification.get("message"),
            started_at=started_at,
            completed_at=completed_at,
            actor=actor,
        )

    # Parse the original read-only EVTX evidence.
    parsed = parse_evtx_file(
        evidence_path,
        max_events=max_events
    )

    if not parsed.get("success"):
        completed_at = current_timestamp()

        return save_analysis(
            evidence_id=evidence_id,
            status=parsed.get("status", "FAILED"),
            total_events=parsed.get("total_events", 0),
            skipped_events=parsed.get("skipped_events", 0),
            recognized_events=0,
            failed_logon_count=0,
            successful_logon_count=0,
            process_creation_count=0,
            event_counts={},
            analysis_results={},
            error=parsed.get("message", "EVTX parsing failed."),
            started_at=started_at,
            completed_at=completed_at,
            actor=actor,
        )

    # Classify parsed Windows events.
    detection = analyze_events(parsed["events"])

    if not detection.get("success"):
        completed_at = current_timestamp()

        return save_analysis(
            evidence_id=evidence_id,
            status="FAILED",
            total_events=parsed["total_events"],
            skipped_events=parsed.get("skipped_events", 0),
            recognized_events=0,
            failed_logon_count=0,
            successful_logon_count=0,
            process_creation_count=0,
            event_counts={},
            analysis_results={},
            error=detection.get("message", "Event classification failed."),
            started_at=started_at,
            completed_at=completed_at,
            actor=actor,
        )

    # Store compact results without raw XML.
    analysis_results = {
        "failed_logons": detection["failed_logons"],
        "successful_logons": detection["successful_logons"],
        "process_creations": detection["process_creations"],
        "rules": detection["rules"],
        "truncated": parsed.get("truncated", False),
        "max_events": parsed.get("max_events", max_events),
    }

    completed_at = current_timestamp()

    return save_analysis(
        evidence_id=evidence_id,
        status="COMPLETED",
        total_events=parsed["total_events"],
        skipped_events=parsed.get("skipped_events", 0),
        recognized_events=detection["recognized_events"],
        failed_logon_count=detection["failed_logon_count"],
        successful_logon_count=detection["successful_logon_count"],
        process_creation_count=detection["process_creation_count"],
        event_counts=detection["event_counts"],
        analysis_results=analysis_results,
        error=None,
        started_at=started_at,
        completed_at=completed_at,
        actor=actor,
    )


def save_analysis(
    evidence_id,
    status,
    total_events,
    skipped_events,
    recognized_events,
    failed_logon_count,
    successful_logon_count,
    process_creation_count,
    event_counts,
    analysis_results,
    error,
    started_at,
    completed_at,
    actor="SYSTEM",
):
    """Persist an event-log analysis and its audit record."""

    actor = normalize_actor(actor)
    connection = get_connection()

    try:
        cursor = connection.execute("""
            INSERT INTO event_log_analyses (
                evidence_id,
                status,
                total_events,
                skipped_events,
                recognized_events,
                failed_logon_count,
                successful_logon_count,
                process_creation_count,
                event_counts,
                analysis_results,
                error,
                actor,
                started_at,
                completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            evidence_id,
            status,
            total_events,
            skipped_events,
            recognized_events,
            failed_logon_count,
            successful_logon_count,
            process_creation_count,
            json.dumps(event_counts),
            json.dumps(analysis_results),
            error,
            actor,
            started_at,
            completed_at,
        ))

        analysis_id = cursor.lastrowid

        connection.execute("""
            INSERT INTO evidence_audit (
                evidence_id,
                action,
                actor,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            evidence_id,
            "EVENT_LOG_ANALYSIS",
            actor,
            (
                f"Analysis ID: {analysis_id}; "
                f"Status: {status}; "
                f"Total events: {total_events}; "
                f"Recognized events: {recognized_events}"
            ),
            completed_at,
        ))

        connection.commit()

        return {
            "success": status == "COMPLETED",
            "analysis_id": analysis_id,
            "evidence_id": evidence_id,
            "status": status,
            "total_events": total_events,
            "skipped_events": skipped_events,
            "recognized_events": recognized_events,
            "failed_logon_count": failed_logon_count,
            "successful_logon_count": successful_logon_count,
            "process_creation_count": process_creation_count,
            "event_counts": event_counts,
            "analysis_results": analysis_results,
            "error": error,
            "started_at": started_at,
            "completed_at": completed_at,
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
