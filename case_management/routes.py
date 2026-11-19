
from datetime import datetime, timezone
import uuid

from flask import Blueprint, current_app, jsonify, request

from database import get_connection


cases_bp = Blueprint("cases", __name__)

ALLOWED_STATUSES = {
    "OPEN",
    "IN_PROGRESS",
    "ON_HOLD",
    "CLOSED",
}

ALLOWED_PRIORITIES = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def record_case_activity(connection, case_id, action, details=None, actor="SYSTEM"):
    connection.execute(
        """
        INSERT INTO case_activity
        (case_id, action, actor, details, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            case_id,
            action,
            actor,
            details,
            current_timestamp(),
        ),
    )


def get_case(connection, case_id):
    row = connection.execute(
        "SELECT * FROM cases WHERE id = ?",
        (case_id,),
    ).fetchone()

    return dict(row) if row else None


def valid_text(value, maximum=5000):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= maximum


@cases_bp.route("/api/cases", methods=["POST"])
def create_case():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "A JSON object is required."}), 400

    title = data.get("title")
    description = data.get("description", "")
    priority = str(data.get("priority", "MEDIUM")).upper()
    assigned_to = data.get("assigned_to")
    actor = data.get("created_by", "SYSTEM")

    if not valid_text(title, 200):
        return jsonify({"success": False, "error": "A valid title is required (maximum 200 characters)."}), 400

    if not isinstance(description, str) or len(description) > 5000:
        return jsonify({"success": False, "error": "Description must be 5000 characters or fewer."}), 400

    if priority not in ALLOWED_PRIORITIES:
        return jsonify({"success": False, "error": "Invalid priority."}), 400

    if assigned_to is not None and not valid_text(assigned_to, 100):
        return jsonify({"success": False, "error": "Invalid assigned_to value."}), 400

    if not valid_text(actor, 100):
        return jsonify({"success": False, "error": "Invalid created_by value."}), 400

    timestamp = current_timestamp()
    case_number = (
        f"FS-{datetime.now(timezone.utc).strftime('%Y%m%d')}-"
        f"{uuid.uuid4().hex[:8].upper()}"
    )

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO cases (
                case_number, title, description, status, priority,
                assigned_to, created_by, created_at, updated_at
            )
            VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?)
            """,
            (
                case_number,
                title.strip(),
                description.strip(),
                priority,
                assigned_to.strip() if assigned_to else None,
                actor.strip(),
                timestamp,
                timestamp,
            ),
        )

        case_id = cursor.lastrowid

        record_case_activity(
            connection,
            case_id,
            "CASE_CREATED",
            f"Case {case_number} created.",
            actor.strip(),
        )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Case created successfully.",
            "case": get_case(connection, case_id),
        }), 201

    except Exception:
        connection.rollback()
        current_app.logger.exception("Failed to create case.")
        return jsonify({"success": False, "error": "Unable to create case."}), 500

    finally:
        connection.close()


@cases_bp.route("/api/cases", methods=["GET"])
def list_cases():
    status = request.args.get("status")
    priority = request.args.get("priority")
    search = request.args.get("search", "").strip()

    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        return jsonify({"success": False, "error": "Limit must be an integer."}), 400

    if not 1 <= limit <= 200:
        return jsonify({"success": False, "error": "Limit must be between 1 and 200."}), 400

    if status:
        status = status.upper()
        if status not in ALLOWED_STATUSES:
            return jsonify({"success": False, "error": "Invalid status filter."}), 400

    if priority:
        priority = priority.upper()
        if priority not in ALLOWED_PRIORITIES:
            return jsonify({"success": False, "error": "Invalid priority filter."}), 400

    connection = get_connection()

    try:
        query = """
            SELECT
                c.*,
                (
                    SELECT COUNT(*)
                    FROM case_evidence ce
                    WHERE ce.case_id = c.id
                ) AS evidence_count
            FROM cases c
            WHERE 1 = 1
        """

        parameters = []

        if status:
            query += " AND c.status = ?"
            parameters.append(status)

        if priority:
            query += " AND c.priority = ?"
            parameters.append(priority)

        if search:
            query += " AND (c.case_number LIKE ? OR c.title LIKE ?)"
            parameters.extend([f"%{search}%", f"%{search}%"])

        query += " ORDER BY c.created_at DESC LIMIT ?"
        parameters.append(limit)

        rows = connection.execute(query, parameters).fetchall()

        return jsonify({
            "success": True,
            "count": len(rows),
            "cases": [dict(row) for row in rows],
        }), 200

    except Exception:
        current_app.logger.exception("Failed to retrieve cases.")
        return jsonify({"success": False, "error": "Unable to retrieve cases."}), 500

    finally:
        connection.close()


@cases_bp.route("/api/cases/<int:case_id>", methods=["GET"])
def get_case_details(case_id):
    connection = get_connection()

    try:
        case = get_case(connection, case_id)

        if not case:
            return jsonify({"success": False, "error": "Case not found."}), 404

        evidence_rows = connection.execute(
            """
            SELECT
                ce.id AS link_id,
                ce.case_id,
                ce.evidence_id,
                ce.linked_by,
                ce.linked_at,
                ce.notes,
                e.filename,
                e.sha256_hash
            FROM case_evidence ce
            JOIN evidence e ON e.id = ce.evidence_id
            WHERE ce.case_id = ?
            ORDER BY ce.linked_at DESC
            """,
            (case_id,),
        ).fetchall()

        activity_rows = connection.execute(
            """
            SELECT *
            FROM case_activity
            WHERE case_id = ?
            ORDER BY created_at DESC
            LIMIT 100
            """,
            (case_id,),
        ).fetchall()

        return jsonify({
            "success": True,
            "case": case,
            "evidence": [dict(row) for row in evidence_rows],
            "activity": [dict(row) for row in activity_rows],
        }), 200

    except Exception:
        current_app.logger.exception("Failed to retrieve case details.")
        return jsonify({"success": False, "error": "Unable to retrieve case details."}), 500

    finally:
        connection.close()


@cases_bp.route("/api/cases/<int:case_id>", methods=["PATCH"])
def update_case(case_id):
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "A JSON object is required."}), 400

    allowed_fields = {
        "title",
        "description",
        "status",
        "priority",
        "assigned_to",
        "actor",
    }

    invalid_fields = set(data.keys()) - allowed_fields

    if invalid_fields:
        return jsonify({
            "success": False,
            "error": "Unsupported fields.",
            "fields": sorted(invalid_fields),
        }), 400

    actor = data.get("actor", "SYSTEM")

    if not valid_text(actor, 100):
        return jsonify({"success": False, "error": "Invalid actor value."}), 400

    updates = {
        key: value
        for key, value in data.items()
        if key in allowed_fields - {"actor"}
    }

    if not updates:
        return jsonify({"success": False, "error": "At least one case field must be provided."}), 400

    if "title" in updates and not valid_text(updates["title"], 200):
        return jsonify({"success": False, "error": "Invalid title."}), 400

    if "description" in updates:
        if not isinstance(updates["description"], str) or len(updates["description"]) > 5000:
            return jsonify({"success": False, "error": "Invalid description."}), 400

    if "priority" in updates:
        updates["priority"] = str(updates["priority"]).upper()
        if updates["priority"] not in ALLOWED_PRIORITIES:
            return jsonify({"success": False, "error": "Invalid priority."}), 400

    if "status" in updates:
        updates["status"] = str(updates["status"]).upper()
        if updates["status"] not in ALLOWED_STATUSES:
            return jsonify({"success": False, "error": "Invalid status."}), 400

    if "assigned_to" in updates:
        value = updates["assigned_to"]
        if value is not None and not valid_text(value, 100):
            return jsonify({"success": False, "error": "Invalid assigned_to value."}), 400
        if isinstance(value, str):
            updates["assigned_to"] = value.strip()

    if "title" in updates:
        updates["title"] = updates["title"].strip()

    if "description" in updates:
        updates["description"] = updates["description"].strip()

    connection = get_connection()

    try:
        existing = get_case(connection, case_id)

        if not existing:
            return jsonify({"success": False, "error": "Case not found."}), 404

        timestamp = current_timestamp()
        old_status = existing["status"]

        assignments = [f"{field} = ?" for field in updates]
        values = list(updates.values())

        assignments.append("updated_at = ?")
        values.append(timestamp)

        if "status" in updates:
            assignments.append("closed_at = ?")
            values.append(timestamp if updates["status"] == "CLOSED" else None)

        values.append(case_id)

        connection.execute(
            f"UPDATE cases SET {', '.join(assignments)} WHERE id = ?",
            values,
        )

        record_case_activity(
            connection,
            case_id,
            "CASE_UPDATED",
            f"Updated fields: {', '.join(updates.keys())}",
            actor.strip(),
        )

        if "status" in updates and updates["status"] != old_status:
            record_case_activity(
                connection,
                case_id,
                "CASE_STATUS_CHANGED",
                f"Status changed from {old_status} to {updates['status']}.",
                actor.strip(),
            )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Case updated successfully.",
            "case": get_case(connection, case_id),
        }), 200

    except Exception:
        connection.rollback()
        current_app.logger.exception("Failed to update case.")
        return jsonify({"success": False, "error": "Unable to update case."}), 500

    finally:
        connection.close()


@cases_bp.route("/api/cases/<int:case_id>/evidence", methods=["POST"])
def link_evidence(case_id):
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "A JSON object is required."}), 400

    evidence_id = data.get("evidence_id")
    notes = data.get("notes", "")
    actor = data.get("linked_by", "SYSTEM")

    if type(evidence_id) is not int or evidence_id <= 0:
        return jsonify({"success": False, "error": "A valid evidence_id is required."}), 400

    if not isinstance(notes, str) or len(notes) > 2000:
        return jsonify({"success": False, "error": "Notes must be 2000 characters or fewer."}), 400

    if not valid_text(actor, 100):
        return jsonify({"success": False, "error": "Invalid linked_by value."}), 400

    connection = get_connection()

    try:
        case = get_case(connection, case_id)

        if not case:
            return jsonify({"success": False, "error": "Case not found."}), 404

        if case["status"] == "CLOSED":
            return jsonify({"success": False, "error": "Cannot link evidence to a closed case."}), 409

        evidence = connection.execute(
            "SELECT id, filename FROM evidence WHERE id = ?",
            (evidence_id,),
        ).fetchone()

        if not evidence:
            return jsonify({"success": False, "error": "Evidence not found."}), 404

        existing_link = connection.execute(
            """
            SELECT id FROM case_evidence
            WHERE case_id = ? AND evidence_id = ?
            """,
            (case_id, evidence_id),
        ).fetchone()

        if existing_link:
            return jsonify({"success": False, "error": "Evidence is already linked to this case."}), 409

        timestamp = current_timestamp()

        cursor = connection.execute(
            """
            INSERT INTO case_evidence
            (case_id, evidence_id, linked_by, linked_at, notes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                case_id,
                evidence_id,
                actor.strip(),
                timestamp,
                notes.strip(),
            ),
        )

        record_case_activity(
            connection,
            case_id,
            "EVIDENCE_LINKED",
            f"Evidence ID {evidence_id} ({evidence['filename']}) linked to case.",
            actor.strip(),
        )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Evidence linked successfully.",
            "link_id": cursor.lastrowid,
            "case_id": case_id,
            "evidence_id": evidence_id,
        }), 201

    except Exception:
        connection.rollback()
        current_app.logger.exception("Failed to link evidence.")
        return jsonify({"success": False, "error": "Unable to link evidence."}), 500

    finally:
        connection.close()


@cases_bp.route("/api/cases/<int:case_id>/activity", methods=["GET"])
def get_case_activity(case_id):
    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        return jsonify({"success": False, "error": "Limit must be an integer."}), 400

    if not 1 <= limit <= 500:
        return jsonify({"success": False, "error": "Limit must be between 1 and 500."}), 400

    connection = get_connection()

    try:
        if not get_case(connection, case_id):
            return jsonify({"success": False, "error": "Case not found."}), 404

        rows = connection.execute(
            """
            SELECT *
            FROM case_activity
            WHERE case_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (case_id, limit),
        ).fetchall()

        return jsonify({
            "success": True,
            "count": len(rows),
            "activity": [dict(row) for row in rows],
        }), 200

    except Exception:
        current_app.logger.exception("Failed to retrieve case activity.")
        return jsonify({"success": False, "error": "Unable to retrieve case activity."}), 500

    finally:
        connection.close()
