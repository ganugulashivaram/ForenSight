
import hashlib
import json
import os

from flask import Blueprint, jsonify, request, send_file
from flask_login import current_user

from database import get_connection
from authorization import (
    require_role,
    can_access_case,
    can_access_evidence,
)
from forensic_reports.generator import (
    generate_report,
    ALLOWED_REPORT_TYPES,
    REPORT_DIRECTORY,
)


reports_bp = Blueprint("reports", __name__)


def parse_positive_id(value):
    if isinstance(value, bool):
        return None

    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None

    if parsed <= 0:
        return None

    if isinstance(value, float) and not value.is_integer():
        return None

    if isinstance(value, str) and str(parsed) != value.strip():
        return None

    return parsed


def parse_report_snapshot(value):
    if not value:
        return {}

    try:
        snapshot = json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None

    if not isinstance(snapshot, dict):
        return None

    return snapshot


def report_to_dict(row):
    record = dict(row)

    snapshot = parse_report_snapshot(
        record.get("content_snapshot")
    )

    record["content_snapshot"] = (
        snapshot if snapshot is not None else {}
    )

    return record


def get_report(report_id):
    connection = get_connection()

    try:
        row = connection.execute(
            """
            SELECT id, report_number, title, report_type, case_id,
                   file_path, sha256_hash, content_snapshot,
                   generated_by, generated_at
            FROM forensic_reports
            WHERE id = ?
            """,
            (report_id,),
        ).fetchone()

        return dict(row) if row else None

    finally:
        connection.close()


def report_is_accessible(connection, report):
    """
    Check whether the current user can access every case and
    evidence record represented by an existing report.
    """

    if current_user.role == "ADMIN":
        return True

    case_id = report.get("case_id")

    if case_id is not None:
        case_id = parse_positive_id(case_id)

        if case_id is None:
            return False

        if not can_access_case(connection, case_id):
            return False

    snapshot = parse_report_snapshot(
        report.get("content_snapshot")
    )

    if snapshot is None:
        return False

    evidence_ids = snapshot.get("evidence_ids")

    if not isinstance(evidence_ids, list):
        return False

    parsed_evidence_ids = []

    for evidence_id in evidence_ids:
        parsed_id = parse_positive_id(evidence_id)

        if parsed_id is None:
            return False

        parsed_evidence_ids.append(parsed_id)

    for evidence_id in parsed_evidence_ids:
        if not can_access_evidence(connection, evidence_id):
            return False

    # A non-admin report must have an identifiable authorized scope.
    if case_id is None and not parsed_evidence_ids:
        return False

    return True


def resolve_report_path(stored_path):
    if not stored_path:
        return None

    base_directory = os.path.realpath(REPORT_DIRECTORY)
    resolved_path = os.path.realpath(stored_path)

    try:
        if os.path.commonpath(
            [base_directory, resolved_path]
        ) != base_directory:
            return None
    except ValueError:
        return None

    return resolved_path


def report_not_found():
    return jsonify({
        "success": False,
        "error": "Report not found.",
    }), 404


@reports_bp.route("/api/reports", methods=["POST"])
@require_role("ADMIN", "INVESTIGATOR")
def create_report():
    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "A valid JSON request body is required.",
        }), 400

    report_type = str(
        payload.get("report_type", "")
    ).strip().upper()

    title = str(payload.get("title", "")).strip()

    if report_type not in ALLOWED_REPORT_TYPES:
        return jsonify({
            "success": False,
            "error": "Invalid report type.",
            "allowed_types": sorted(ALLOWED_REPORT_TYPES),
        }), 400

    if not title:
        return jsonify({
            "success": False,
            "error": "Report title is required.",
        }), 400

    if len(title) > 150:
        return jsonify({
            "success": False,
            "error": "Report title cannot exceed 150 characters.",
        }), 400

    raw_case_id = payload.get("case_id")
    raw_evidence_id = payload.get("evidence_id")

    case_id = None
    evidence_id = None

    if report_type in {"CASE_SUMMARY", "FULL_FORENSIC"}:
        if raw_case_id is None:
            return jsonify({
                "success": False,
                "error": (
                    f"case_id is required for {report_type}."
                ),
            }), 400

        case_id = parse_positive_id(raw_case_id)

        if case_id is None:
            return jsonify({
                "success": False,
                "error": "case_id must be a positive integer.",
            }), 400

    elif raw_case_id is not None:
        case_id = parse_positive_id(raw_case_id)

        if case_id is None:
            return jsonify({
                "success": False,
                "error": "case_id must be a positive integer.",
            }), 400

    if report_type == "EVIDENCE_SUMMARY":
        if raw_evidence_id is None:
            return jsonify({
                "success": False,
                "error": (
                    "evidence_id is required for EVIDENCE_SUMMARY."
                ),
            }), 400

        evidence_id = parse_positive_id(raw_evidence_id)

        if evidence_id is None:
            return jsonify({
                "success": False,
                "error": "evidence_id must be a positive integer.",
            }), 400

    elif raw_evidence_id is not None:
        evidence_id = parse_positive_id(raw_evidence_id)

        if evidence_id is None:
            return jsonify({
                "success": False,
                "error": "evidence_id must be a positive integer.",
            }), 400

    connection = get_connection()

    try:
        if case_id is not None:
            case_exists = connection.execute(
                "SELECT 1 FROM cases WHERE id = ?",
                (case_id,),
            ).fetchone()

            if not case_exists:
                return jsonify({
                    "success": False,
                    "error": "Case not found or access denied.",
                }), 404

            if not can_access_case(connection, case_id):
                return jsonify({
                    "success": False,
                    "error": "Case not found or access denied.",
                }), 404

        if evidence_id is not None:
            evidence_exists = connection.execute(
                "SELECT 1 FROM evidence WHERE id = ?",
                (evidence_id,),
            ).fetchone()

            if not evidence_exists:
                return jsonify({
                    "success": False,
                    "error": "Evidence not found or access denied.",
                }), 404

            if not can_access_evidence(connection, evidence_id):
                return jsonify({
                    "success": False,
                    "error": "Evidence not found or access denied.",
                }), 404

        if case_id is not None:
            case_evidence_rows = connection.execute(
                """
                SELECT evidence_id
                FROM case_evidence
                WHERE case_id = ?
                ORDER BY evidence_id
                """,
                (case_id,),
            ).fetchall()

            for row in case_evidence_rows:
                linked_evidence_id = row["evidence_id"]

                if not can_access_evidence(
                    connection,
                    linked_evidence_id,
                ):
                    return jsonify({
                        "success": False,
                        "error": (
                            "The requested report includes evidence "
                            "that you are not authorized to access."
                        ),
                    }), 404

        if (
            case_id is not None
            and evidence_id is not None
            and report_type in {"CASE_SUMMARY", "FULL_FORENSIC"}
        ):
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
                return jsonify({
                    "success": False,
                    "error": (
                        "The selected evidence is not linked "
                        "to the selected case."
                    ),
                }), 400

    finally:
        connection.close()

    try:
        result = generate_report(
            report_type=report_type,
            title=title,
            case_id=case_id,
            evidence_id=evidence_id,
            generated_by=current_user.username,
        )

        return jsonify(result), 201

    except (TypeError, ValueError) as error:
        return jsonify({
            "success": False,
            "error": str(error),
        }), 400

    except Exception:
        return jsonify({
            "success": False,
            "error": "Report generation failed. Check the application logs.",
        }), 500


@reports_bp.route("/api/reports", methods=["GET"])
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def list_reports():
    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT id, report_number, title, report_type,
                   case_id, sha256_hash, generated_by,
                   generated_at, content_snapshot
            FROM forensic_reports
            ORDER BY generated_at DESC
            """
        ).fetchall()

        reports = []

        for row in rows:
            record = dict(row)

            if not report_is_accessible(connection, record):
                continue

            record.pop("content_snapshot", None)
            reports.append(record)

        return jsonify({
            "success": True,
            "count": len(reports),
            "reports": reports,
        })

    finally:
        connection.close()


@reports_bp.route("/api/reports/<int:report_id>", methods=["GET"])
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def report_details(report_id):
    connection = get_connection()

    try:
        record = get_report(report_id)

        if not record:
            return report_not_found()

        if not report_is_accessible(connection, record):
            return report_not_found()

        record = report_to_dict(record)

        return jsonify({
            "success": True,
            "report": record,
        })

    finally:
        connection.close()


@reports_bp.route(
    "/api/reports/<int:report_id>/download",
    methods=["GET"],
)
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def download_report(report_id):
    connection = get_connection()

    try:
        record = get_report(report_id)

        if not record:
            return report_not_found()

        if not report_is_accessible(connection, record):
            return report_not_found()

    finally:
        connection.close()

    file_path = resolve_report_path(record["file_path"])

    if not file_path or not os.path.isfile(file_path):
        return jsonify({
            "success": False,
            "error": "Report PDF file is missing or inaccessible.",
        }), 404

    return send_file(
        file_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{record['report_number']}.pdf",
    )


@reports_bp.route(
    "/api/reports/<int:report_id>/verify",
    methods=["GET"],
)
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def verify_report(report_id):
    connection = get_connection()

    try:
        record = get_report(report_id)

        if not record:
            return report_not_found()

        if not report_is_accessible(connection, record):
            return report_not_found()

    finally:
        connection.close()

    file_path = resolve_report_path(record["file_path"])

    if not file_path or not os.path.isfile(file_path):
        return jsonify({
            "success": True,
            "report_id": report_id,
            "integrity": "MISSING",
            "message": "The stored PDF file is missing or inaccessible.",
        })

    hasher = hashlib.sha256()

    try:
        with open(file_path, "rb") as report_file:
            for chunk in iter(
                lambda: report_file.read(1024 * 1024),
                b"",
            ):
                hasher.update(chunk)

    except OSError:
        return jsonify({
            "success": True,
            "report_id": report_id,
            "integrity": "MISSING",
            "message": "The PDF could not be read.",
        })

    current_hash = hasher.hexdigest()
    original_hash = record["sha256_hash"]

    if current_hash == original_hash:
        integrity = "VERIFIED"
        message = "PDF SHA-256 hash matches the stored report hash."
    else:
        integrity = "COMPROMISED"
        message = "PDF SHA-256 hash does not match the stored report hash."

    return jsonify({
        "success": True,
        "report_id": report_id,
        "report_number": record["report_number"],
        "integrity": integrity,
        "original_hash": original_hash,
        "current_hash": current_hash,
        "message": message,
    })
