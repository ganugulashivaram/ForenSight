
import json
from datetime import datetime, timezone
from pathlib import Path

from database import get_connection
from evidence_manager import verify_evidence
from network_forensics.analyzer import analyze_pcap


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def normalize_actor(actor):
    """Return a valid audit actor with SYSTEM as the fallback."""
    if not isinstance(actor, str) or not actor.strip():
        return "SYSTEM"

    return actor.strip()


def save_analysis(
    evidence_id,
    status,
    started_at,
    result=None,
    error=None,
    actor="SYSTEM",
):
    actor = normalize_actor(actor)
    result = result or {}
    completed_at = current_timestamp()

    connection = get_connection()

    try:
        cursor = connection.execute("""
            INSERT INTO network_analyses (
                evidence_id,
                status,
                total_packets,
                ipv4_packets,
                ipv6_packets,
                tcp_packets,
                udp_packets,
                dns_packets,
                source_ips,
                destination_ips,
                protocol_counts,
                findings,
                error,
                actor,
                started_at,
                completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            evidence_id,
            status,
            result.get("total_packets", 0),
            result.get("ipv4_packets", 0),
            result.get("ipv6_packets", 0),
            result.get("tcp_packets", 0),
            result.get("udp_packets", 0),
            result.get("dns_packets", 0),
            json.dumps(result.get("source_ips", {})),
            json.dumps(result.get("destination_ips", {})),
            json.dumps(result.get("protocol_counts", {})),
            json.dumps(result.get("findings", [])),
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
            "NETWORK_ANALYSIS",
            actor,
            json.dumps({
                "analysis_id": analysis_id,
                "status": status,
                "total_packets": result.get("total_packets", 0)
            }),
            completed_at,
        ))

        connection.commit()

        return analysis_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def analyze_evidence(evidence_id, max_packets=200000, actor="SYSTEM"):
    actor = normalize_actor(actor)
    started_at = current_timestamp()

    if type(evidence_id) is not int or evidence_id <= 0:
        return {
            "success": False,
            "status": "INVALID",
            "error": "evidence_id must be a positive integer."
        }

    connection = get_connection()

    try:
        evidence = connection.execute("""
            SELECT id, filename, file_path, sha256_hash
            FROM evidence
            WHERE id = ?
        """, (evidence_id,)).fetchone()

        if evidence is None:
            return {
                "success": False,
                "status": "NOT_FOUND",
                "error": "Evidence record not found."
            }

        evidence = dict(evidence)

    finally:
        connection.close()

    verification = verify_evidence(evidence_id, actor=actor)

    if not verification.get("success"):
        return {
            "success": False,
            "status": "VERIFICATION_FAILED",
            "error": verification.get(
                "error", "Evidence verification failed."
            )
        }

    integrity = verification.get("integrity")

    if integrity != "VERIFIED":
        status = (
            "COMPROMISED"
            if integrity == "COMPROMISED"
            else "MISSING"
        )

        analysis_id = save_analysis(
            evidence_id,
            status,
            started_at,
            error="Evidence integrity verification did not pass.",
            actor=actor,
        )

        return {
            "success": False,
            "analysis_id": analysis_id,
            "evidence_id": evidence_id,
            "status": status,
            "error": "Evidence integrity verification did not pass."
        }

    file_path = Path(evidence["file_path"])

    result = analyze_pcap(
        file_path=file_path,
        max_packets=max_packets
    )

    if not result.get("success"):
        analysis_id = save_analysis(
            evidence_id,
            "FAILED",
            started_at,
            error=result.get("error"),
            actor=actor,
        )

        return {
            "success": False,
            "analysis_id": analysis_id,
            "evidence_id": evidence_id,
            "filename": evidence["filename"],
            "status": "FAILED",
            "error": result.get("error")
        }

    analysis_id = save_analysis(
        evidence_id,
        "COMPLETED",
        started_at,
        result=result,
        actor=actor,
    )

    return {
        "success": True,
        "analysis_id": analysis_id,
        "evidence_id": evidence_id,
        "filename": evidence["filename"],
        "status": "COMPLETED",
        "total_packets": result["total_packets"],
        "ipv4_packets": result["ipv4_packets"],
        "ipv6_packets": result["ipv6_packets"],
        "tcp_packets": result["tcp_packets"],
        "udp_packets": result["udp_packets"],
        "dns_packets": result["dns_packets"],
        "source_ips": result["source_ips"],
        "destination_ips": result["destination_ips"],
        "protocol_counts": result["protocol_counts"],
        "destination_ports": result["destination_ports"],
        "connections": result["connections"],
        "dns_queries": result["dns_queries"],
        "findings": result["findings"],
        "truncated": result["truncated"]
    }
