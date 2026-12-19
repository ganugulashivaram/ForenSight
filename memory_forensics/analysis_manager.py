
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from database import get_connection
from memory_forensics.analyzer import run_plugin


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def analyze_evidence(evidence_id, plugin, timeout=600, actor="SYSTEM"):
    """
    Analyze registered evidence using an approved Volatility plugin.

    Evidence integrity is checked immediately before execution.
    Analysis results and audit events are stored in SQLite.

    The actor parameter records the authenticated username when supplied.
    SYSTEM remains the default for backward compatibility.
    """

    if not isinstance(actor, str) or not actor.strip():
        actor = "SYSTEM"

    actor = actor.strip()
    started_at = current_timestamp()

    connection = get_connection()

    try:
        evidence = connection.execute(
            """
            SELECT id, filename, file_path, sha256_hash
            FROM evidence
            WHERE id = ?
            """,
            (evidence_id,),
        ).fetchone()

        if evidence is None:
            return {
                "success": False,
                "status": "NOT_FOUND",
                "message": "Evidence record was not found.",
            }

        evidence_path = Path(evidence["file_path"]).resolve()

        # Confirm that the registered evidence still exists.
        if not evidence_path.is_file():
            return {
                "success": False,
                "status": "MISSING",
                "message": "The registered evidence file is missing.",
            }

        # Verify the original evidence before analysis.
        current_hash = calculate_sha256(evidence_path)
        original_hash = evidence["sha256_hash"]

        if current_hash.lower() != original_hash.lower():
            return {
                "success": False,
                "status": "COMPROMISED",
                "message": (
                    "Evidence integrity check failed. "
                    "Analysis was blocked."
                ),
                "original_hash": original_hash,
                "current_hash": current_hash,
            }

        # Execute the approved Volatility plugin.
        result = run_plugin(
            evidence_path=str(evidence_path),
            plugin=plugin,
            timeout=timeout,
        )

        completed_at = current_timestamp()

        status = result.get("status", "ERROR")
        output = result.get("output", "")
        error = result.get("error", result.get("message", ""))
        return_code = result.get("return_code")

        # Save analysis history with the authenticated actor.
        cursor = connection.execute(
            """
            INSERT INTO memory_analyses (
                evidence_id,
                plugin,
                status,
                output,
                error,
                return_code,
                actor,
                started_at,
                completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                plugin,
                status,
                output,
                error,
                return_code,
                actor,
                started_at,
                completed_at,
            ),
        )

        analysis_id = cursor.lastrowid

        # Record the analysis activity in the evidence audit trail.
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
                "MEMORY_ANALYSIS",
                actor,
                (
                    f"Analysis ID: {analysis_id}; "
                    f"Plugin: {plugin}; "
                    f"Status: {status}"
                ),
                completed_at,
            ),
        )

        connection.commit()

        return {
            "success": result.get("success", False),
            "analysis_id": analysis_id,
            "evidence_id": evidence_id,
            "filename": evidence["filename"],
            "plugin": plugin,
            "status": status,
            "output": output,
            "error": error,
            "return_code": return_code,
            "started_at": started_at,
            "completed_at": completed_at,
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
