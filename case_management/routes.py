
from datetime import datetime, timezone
import uuid

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user

from database import get_connection
from authorization import (
    require_role,
    can_access_case,
    can_access_evidence,
)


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

MEMBER_ROLES = {
    "INVESTIGATOR",
    "AUDITOR",
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def current_actor():
    return str(current_user.username)


def current_user_id():
    return int(current_user.id)


def record_case_activity(
    connection,
    case_id,
    action,
    details=None,
    actor=None,
):
    connection.execute(
        """
        INSERT INTO case_activity
        (case_id, action, actor, details, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            case_id,
            action,
            actor or current_actor(),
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
    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= maximum
    )


def case_not_found():
    return jsonify({
        "success": False,
        "error": "Case not found.",
    }), 404


def require_case_membership(connection, case_id):
    if not can_access_case(connection, case_id):
        return False
    return True


def evidence_can_be_linked(connection, evidence_id):
    """
    Existing evidence can be linked when it is unlinked,
    or when the current user can access every case already
    associated with that evidence.
    """

    evidence = connection.execute(
        "SELECT id FROM evidence WHERE id = ?",
        (evidence_id,),
    ).fetchone()

    if not evidence:
        return False

    linked_cases = connection.execute(
        """
        SELECT case_id
        FROM case_evidence
        WHERE evidence_id = ?
        """,
        (evidence_id,),
    ).fetchall()

    for row in linked_cases:
        if not can_access_case(connection, row["case_id"]):
            return False

    return True


# --------------------------------------------------
# CREATE CASE
# --------------------------------------------------

@cases_bp.route("/api/cases", methods=["POST"])
@require_role("ADMIN", "INVESTIGATOR")
def create_case():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "A JSON object is required.",
        }), 400

    allowed_fields = {
        "title",
        "description",
        "priority",
        "assigned_to",
    }

    invalid_fields = set(data) - allowed_fields

    if invalid_fields:
        return jsonify({
            "success": False,
            "error": "Unsupported fields.",
            "fields": sorted(invalid_fields),
        }), 400

    title = data.get("title")
    description = data.get("description", "")
    priority = str(data.get("priority", "MEDIUM")).strip().upper()
    assigned_to = data.get("assigned_to")

    if not valid_text(title, 200):
        return jsonify({
            "success": False,
            "error": "A valid title is required (maximum 200 characters).",
        }), 400

    if not isinstance(description, str) or len(description) > 5000:
        return jsonify({
            "success": False,
            "error": "Description must be 5000 characters or fewer.",
        }), 400

    if priority not in ALLOWED_PRIORITIES:
        return jsonify({
            "success": False,
            "error": "Invalid priority.",
        }), 400

    if assigned_to is not None:
        if not valid_text(assigned_to, 100):
            return jsonify({
                "success": False,
                "error": "Invalid assigned_to value.",
            }), 400

        if str(current_user.role).upper() != "ADMIN":
            return jsonify({
                "success": False,
                "error": "Only administrators can change the legacy assignee field.",
            }), 403

    timestamp = current_timestamp()

    case_number = (
        f"FS-{datetime.now(timezone.utc).strftime('%Y%m%d')}-"
        f"{uuid.uuid4().hex[:8].upper()}"
    )

    actor = current_actor()
    user_id = current_user_id()

    connection = get_connection()

    try:
        if assigned_to is not None:
            assignee = connection.execute(
                """
                SELECT id
                FROM users
                WHERE username = ?
                  AND role = 'INVESTIGATOR'
                  AND is_active = 1
                """,
                (assigned_to.strip(),),
            ).fetchone()

            if not assignee:
                return jsonify({
                    "success": False,
                    "error": "Primary assignee must be an active INVESTIGATOR username.",
                }), 400

        cursor = connection.execute(
            """
            INSERT INTO cases (
                case_number,
                title,
                description,
                status,
                priority,
                assigned_to,
                created_by,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?)
            """,
            (
                case_number,
                title.strip(),
                description.strip(),
                priority,
                assigned_to.strip() if assigned_to else None,
                actor,
                timestamp,
                timestamp,
            ),
        )

        case_id = cursor.lastrowid

        if assigned_to is not None:
            membership_cursor = connection.execute(
                """
                INSERT OR IGNORE INTO case_memberships
                (case_id, user_id, added_by, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (case_id, assignee["id"], user_id, timestamp),
            )

            if membership_cursor.rowcount:
                record_case_activity(
                    connection,
                    case_id,
                    "CASE_PRIMARY_ASSIGNEE_SET",
                    f"Primary investigator {assigned_to.strip()} assigned to case.",
                    actor,
                )

        if str(current_user.role).upper() == "INVESTIGATOR":
            connection.execute(
                """
                INSERT INTO case_memberships
                (case_id, user_id, added_by, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (case_id, user_id, user_id, timestamp),
            )

        record_case_activity(
            connection,
            case_id,
            "CASE_CREATED",
            f"Case {case_number} created.",
            actor,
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

        return jsonify({
            "success": False,
            "error": "Unable to create case.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# LIST ACCESSIBLE CASES
# --------------------------------------------------

@cases_bp.route("/api/cases", methods=["GET"])
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def list_cases():
    status = request.args.get("status")
    priority = request.args.get("priority")
    search = request.args.get("search", "").strip()

    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        return jsonify({
            "success": False,
            "error": "Limit must be an integer.",
        }), 400

    if not 1 <= limit <= 200:
        return jsonify({
            "success": False,
            "error": "Limit must be between 1 and 200.",
        }), 400

    if status:
        status = status.upper()
        if status not in ALLOWED_STATUSES:
            return jsonify({
                "success": False,
                "error": "Invalid status filter.",
            }), 400

    if priority:
        priority = priority.upper()
        if priority not in ALLOWED_PRIORITIES:
            return jsonify({
                "success": False,
                "error": "Invalid priority filter.",
            }), 400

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

        if str(current_user.role).upper() != "ADMIN":
            query += """
                AND EXISTS (
                    SELECT 1
                    FROM case_memberships cm
                    WHERE cm.case_id = c.id
                      AND cm.user_id = ?
                )
            """
            parameters.append(current_user_id())

        if status:
            query += " AND c.status = ?"
            parameters.append(status)

        if priority:
            query += " AND c.priority = ?"
            parameters.append(priority)

        if search:
            query += """
                AND (
                    c.case_number LIKE ?
                    OR c.title LIKE ?
                )
            """
            parameters.extend([
                f"%{search}%",
                f"%{search}%",
            ])

        query += " ORDER BY c.created_at DESC LIMIT ?"
        parameters.append(limit)

        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

        return jsonify({
            "success": True,
            "count": len(rows),
            "cases": [dict(row) for row in rows],
        }), 200

    except Exception:
        current_app.logger.exception("Failed to retrieve cases.")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve cases.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# CASE DETAILS
# --------------------------------------------------

@cases_bp.route("/api/cases/<int:case_id>", methods=["GET"])
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def get_case_details(case_id):
    connection = get_connection()

    try:
        case = get_case(connection, case_id)

        if not case or not require_case_membership(connection, case_id):
            return case_not_found()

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

        # Security: expose evidence only when the current user
        # is authorized to access that evidence across ALL its cases.
        accessible_evidence = [
            dict(row)
            for row in evidence_rows
            if can_access_evidence(connection, row["evidence_id"])
        ]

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
            "evidence": accessible_evidence,
            "activity": [dict(row) for row in activity_rows],
        }), 200

    except Exception:
        current_app.logger.exception("Failed to retrieve case details.")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve case details.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# UPDATE CASE
# --------------------------------------------------

@cases_bp.route("/api/cases/<int:case_id>", methods=["PATCH"])
@require_role("ADMIN", "INVESTIGATOR")
def update_case(case_id):
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "A JSON object is required.",
        }), 400

    allowed_fields = {
        "title",
        "description",
        "status",
        "priority",
        "assigned_to",
    }

    invalid_fields = set(data) - allowed_fields

    if invalid_fields:
        return jsonify({
            "success": False,
            "error": "Unsupported fields.",
            "fields": sorted(invalid_fields),
        }), 400

    updates = dict(data)

    if not updates:
        return jsonify({
            "success": False,
            "error": "At least one case field must be provided.",
        }), 400

    if "assigned_to" in updates:
        if str(current_user.role).upper() != "ADMIN":
            return jsonify({
                "success": False,
                "error": "Only administrators can change the legacy assignee field.",
            }), 403

        value = updates["assigned_to"]

        if value is not None and not valid_text(value, 100):
            return jsonify({
                "success": False,
                "error": "Invalid assigned_to value.",
            }), 400

        if isinstance(value, str):
            updates["assigned_to"] = value.strip()

    if "title" in updates:
        if not valid_text(updates["title"], 200):
            return jsonify({
                "success": False,
                "error": "Invalid title.",
            }), 400

        updates["title"] = updates["title"].strip()

    if "description" in updates:
        if (
            not isinstance(updates["description"], str)
            or len(updates["description"]) > 5000
        ):
            return jsonify({
                "success": False,
                "error": "Invalid description.",
            }), 400

        updates["description"] = updates["description"].strip()

    if "priority" in updates:
        updates["priority"] = str(updates["priority"]).upper()

        if updates["priority"] not in ALLOWED_PRIORITIES:
            return jsonify({
                "success": False,
                "error": "Invalid priority.",
            }), 400

    if "status" in updates:
        updates["status"] = str(updates["status"]).upper()

        if updates["status"] not in ALLOWED_STATUSES:
            return jsonify({
                "success": False,
                "error": "Invalid status.",
            }), 400

    connection = get_connection()

    try:
        existing = get_case(connection, case_id)

        if not existing or not require_case_membership(connection, case_id):
            return case_not_found()

        assigned_user_id = None

        if "assigned_to" in updates and updates["assigned_to"] is not None:
            assignee = connection.execute(
                """
                SELECT id
                FROM users
                WHERE username = ?
                  AND role = 'INVESTIGATOR'
                  AND is_active = 1
                """,
                (updates["assigned_to"],),
            ).fetchone()

            if not assignee:
                return jsonify({
                    "success": False,
                    "error": "Primary assignee must be an active INVESTIGATOR username.",
                }), 400

            assigned_user_id = assignee["id"]
        timestamp = current_timestamp()
        actor = current_actor()
        old_status = existing["status"]

        assignments = [
            f"{field} = ?"
            for field in updates
        ]

        values = list(updates.values())

        assignments.append("updated_at = ?")
        values.append(timestamp)

        if "status" in updates:
            assignments.append("closed_at = ?")
            values.append(
                timestamp
                if updates["status"] == "CLOSED"
                else None
            )

        values.append(case_id)

        connection.execute(
            f"""
            UPDATE cases
            SET {", ".join(assignments)}
            WHERE id = ?
            """,
            values,
        )

        if assigned_user_id is not None:
            membership_cursor = connection.execute(
                """
                INSERT OR IGNORE INTO case_memberships
                (case_id, user_id, added_by, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (case_id, assigned_user_id, current_user_id(), timestamp),
            )

            if membership_cursor.rowcount:
                record_case_activity(
                    connection,
                    case_id,
                    "CASE_MEMBER_ADDED",
                    f"Primary investigator {updates['assigned_to']} added to case membership.",
                    actor,
                )

            old_assignee = existing["assigned_to"]
            if old_assignee != updates["assigned_to"]:
                action = (
                    "CASE_PRIMARY_ASSIGNEE_CHANGED"
                    if old_assignee
                    else "CASE_PRIMARY_ASSIGNEE_SET"
                )
                record_case_activity(
                    connection,
                    case_id,
                    action,
                    f"Primary assignee changed from {old_assignee or 'None'} to {updates['assigned_to']}.",
                    actor,
                )

        record_case_activity(
            connection,
            case_id,
            "CASE_UPDATED",
            f"Updated fields: {', '.join(updates.keys())}",
            actor,
        )

        if (
            "status" in updates
            and updates["status"] != old_status
        ):
            record_case_activity(
                connection,
                case_id,
                "CASE_STATUS_CHANGED",
                f"Status changed from {old_status} to {updates['status']}.",
                actor,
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

        return jsonify({
            "success": False,
            "error": "Unable to update case.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# LINK EVIDENCE TO CASE
# --------------------------------------------------

@cases_bp.route(
    "/api/cases/<int:case_id>/evidence",
    methods=["POST"],
)
@require_role("ADMIN", "INVESTIGATOR")
def link_evidence(case_id):
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "A JSON object is required.",
        }), 400

    invalid_fields = set(data) - {
        "evidence_id",
        "notes",
    }

    if invalid_fields:
        return jsonify({
            "success": False,
            "error": "Unsupported fields.",
            "fields": sorted(invalid_fields),
        }), 400

    evidence_id = data.get("evidence_id")
    notes = data.get("notes", "")

    if type(evidence_id) is not int or evidence_id <= 0:
        return jsonify({
            "success": False,
            "error": "A valid evidence_id is required.",
        }), 400

    if not isinstance(notes, str) or len(notes) > 2000:
        return jsonify({
            "success": False,
            "error": "Notes must be 2000 characters or fewer.",
        }), 400

    connection = get_connection()

    try:
        case = get_case(connection, case_id)

        if not case or not require_case_membership(connection, case_id):
            return case_not_found()

        if case["status"] == "CLOSED":
            return jsonify({
                "success": False,
                "error": "Cannot link evidence to a closed case.",
            }), 409

        evidence = connection.execute(
            """
            SELECT id, filename
            FROM evidence
            WHERE id = ?
            """,
            (evidence_id,),
        ).fetchone()

        if not evidence:
            return jsonify({
                "success": False,
                "error": "Evidence not found.",
            }), 404

        if not evidence_can_be_linked(connection, evidence_id):
            return jsonify({
                "success": False,
                "error": "You cannot link evidence associated with an inaccessible case.",
            }), 404

        existing_link = connection.execute(
            """
            SELECT id
            FROM case_evidence
            WHERE case_id = ? AND evidence_id = ?
            """,
            (case_id, evidence_id),
        ).fetchone()

        if existing_link:
            return jsonify({
                "success": False,
                "error": "Evidence is already linked to this case.",
            }), 409

        timestamp = current_timestamp()
        actor = current_actor()

        cursor = connection.execute(
            """
            INSERT INTO case_evidence
            (case_id, evidence_id, linked_by, linked_at, notes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                case_id,
                evidence_id,
                actor,
                timestamp,
                notes.strip(),
            ),
        )

        record_case_activity(
            connection,
            case_id,
            "EVIDENCE_LINKED",
            f"Evidence ID {evidence_id} ({evidence['filename']}) linked to case.",
            actor,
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

        return jsonify({
            "success": False,
            "error": "Unable to link evidence.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# CASE ACTIVITY
# --------------------------------------------------

@cases_bp.route(
    "/api/cases/<int:case_id>/activity",
    methods=["GET"],
)
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def get_case_activity(case_id):
    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        return jsonify({
            "success": False,
            "error": "Limit must be an integer.",
        }), 400

    if not 1 <= limit <= 500:
        return jsonify({
            "success": False,
            "error": "Limit must be between 1 and 500.",
        }), 400

    connection = get_connection()

    try:
        if (
            not get_case(connection, case_id)
            or not require_case_membership(connection, case_id)
        ):
            return case_not_found()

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

        return jsonify({
            "success": False,
            "error": "Unable to retrieve case activity.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# ADMIN: LIST CASE MEMBERS
# --------------------------------------------------

@cases_bp.route(
    "/api/cases/<int:case_id>/members",
    methods=["GET"],
)
@require_role("ADMIN")
def list_case_members(case_id):
    connection = get_connection()

    try:
        if not get_case(connection, case_id):
            return case_not_found()

        rows = connection.execute(
            """
            SELECT
                cm.id AS membership_id,
                cm.case_id,
                cm.user_id,
                cm.added_by,
                cm.created_at,
                u.username,
                u.email,
                u.role,
                u.is_active
            FROM case_memberships cm
            JOIN users u ON u.id = cm.user_id
            WHERE cm.case_id = ?
            ORDER BY cm.created_at
            """,
            (case_id,),
        ).fetchall()

        return jsonify({
            "success": True,
            "count": len(rows),
            "members": [dict(row) for row in rows],
        }), 200

    except Exception:
        current_app.logger.exception("Failed to retrieve case members.")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve case members.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# ADMIN: ADD CASE MEMBER
# --------------------------------------------------

@cases_bp.route(
    "/api/cases/<int:case_id>/members",
    methods=["POST"],
)
@require_role("ADMIN")
def add_case_member(case_id):
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "A JSON object is required.",
        }), 400

    if set(data) != {"user_id"}:
        return jsonify({
            "success": False,
            "error": "Only user_id is accepted.",
        }), 400

    user_id = data.get("user_id")

    if type(user_id) is not int or user_id <= 0:
        return jsonify({
            "success": False,
            "error": "A valid user_id is required.",
        }), 400

    connection = get_connection()

    try:
        case = get_case(connection, case_id)

        if not case:
            return case_not_found()

        user = connection.execute(
            """
            SELECT id, username, role, is_active
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

        if not user:
            return jsonify({
                "success": False,
                "error": "User not found.",
            }), 404

        if not user["is_active"]:
            return jsonify({
                "success": False,
                "error": "Inactive users cannot be assigned to cases.",
            }), 409

        if user["role"] not in MEMBER_ROLES:
            return jsonify({
                "success": False,
                "error": "Only INVESTIGATOR and AUDITOR accounts can be assigned.",
            }), 400

        existing = connection.execute(
            """
            SELECT id
            FROM case_memberships
            WHERE case_id = ? AND user_id = ?
            """,
            (case_id, user_id),
        ).fetchone()

        if existing:
            return jsonify({
                "success": False,
                "error": "User is already a member of this case.",
            }), 409

        timestamp = current_timestamp()
        actor = current_actor()

        connection.execute(
            """
            INSERT INTO case_memberships
            (case_id, user_id, added_by, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                case_id,
                user_id,
                current_user_id(),
                timestamp,
            ),
        )

        record_case_activity(
            connection,
            case_id,
            "CASE_MEMBER_ADDED",
            f"{user['username']} ({user['role']}) added to case.",
            actor,
        )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Case member added successfully.",
            "case_id": case_id,
            "user_id": user_id,
            "username": user["username"],
            "role": user["role"],
        }), 201

    except Exception:
        connection.rollback()
        current_app.logger.exception("Failed to add case member.")

        return jsonify({
            "success": False,
            "error": "Unable to add case member.",
        }), 500

    finally:
        connection.close()


# --------------------------------------------------
# ADMIN: REMOVE CASE MEMBER
# --------------------------------------------------

@cases_bp.route(
    "/api/cases/<int:case_id>/members/<int:user_id>",
    methods=["DELETE"],
)
@require_role("ADMIN")
def remove_case_member(case_id, user_id):
    connection = get_connection()

    try:
        case = connection.execute(
            """
            SELECT id, assigned_to
            FROM cases
            WHERE id = ?
            """,
            (case_id,),
        ).fetchone()

        if not case:
            return case_not_found()

        membership = connection.execute(
            """
            SELECT cm.id, u.username, u.role
            FROM case_memberships cm
            JOIN users u ON u.id = cm.user_id
            WHERE cm.case_id = ? AND cm.user_id = ?
            """,
            (case_id, user_id),
        ).fetchone()

        if not membership:
            return jsonify({
                "success": False,
                "error": "Case membership not found.",
            }), 404

        clear_primary_assignee = (
            membership["role"] == "INVESTIGATOR"
            and case["assigned_to"] == membership["username"]
        )

        connection.execute(
            """
            DELETE FROM case_memberships
            WHERE case_id = ? AND user_id = ?
            """,
            (case_id, user_id),
        )

        if clear_primary_assignee:
            connection.execute(
                """
                UPDATE cases
                SET assigned_to = NULL
                WHERE id = ?
                """,
                (case_id,),
            )

            record_case_activity(
                connection,
                case_id,
                "CASE_PRIMARY_ASSIGNEE_CLEARED",
                f"Primary investigator {membership['username']} removed; primary assignment cleared.",
                current_actor(),
            )

        record_case_activity(
            connection,
            case_id,
            "CASE_MEMBER_REMOVED",
            f"{membership['username']} ({membership['role']}) removed from case.",
            current_actor(),
        )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Case member removed successfully.",
            "case_id": case_id,
            "user_id": user_id,
            "primary_assignee_cleared": clear_primary_assignee,
        }), 200

    except Exception:
        connection.rollback()
        current_app.logger.exception("Failed to remove case member.")

        return jsonify({
            "success": False,
            "error": "Unable to remove case member.",
        }), 500

    finally:
        connection.close()
