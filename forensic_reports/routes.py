
import hashlib
import json
import os

from flask import Blueprint, jsonify, request, send_file

from database import get_connection
from forensic_reports.generator import (
    generate_report,
    ALLOWED_REPORT_TYPES,
    REPORT_DIRECTORY,
)


reports_bp = Blueprint("reports", __name__)


def report_to_dict(row):
    record = dict(row)

    record["content_snapshot"] = json.loads(
        record.get("content_snapshot") or "{}"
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


@reports_bp.route("/api/reports", methods=["POST"])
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

    case_id = payload.get("case_id")
    evidence_id = payload.get("evidence_id")

    try:
        if report_type == "CASE_SUMMARY":
            if case_id is None:
                return jsonify({
                    "success": False,
                    "error": "case_id is required for CASE_SUMMARY.",
                }), 400

            case_id = int(case_id)

        elif report_type == "EVIDENCE_SUMMARY":
            if evidence_id is None:
                return jsonify({
                    "success": False,
                    "error": (
                        "evidence_id is required for EVIDENCE_SUMMARY."
                    ),
                }), 400

            evidence_id = int(evidence_id)

        else:
            if case_id is not None:
                case_id = int(case_id)

            if evidence_id is not None:
                evidence_id = int(evidence_id)

        result = generate_report(
            report_type=report_type,
            title=title,
            case_id=case_id,
            evidence_id=evidence_id,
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
def list_reports():
    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT id, report_number, title, report_type,
                   case_id, sha256_hash, generated_by, generated_at
            FROM forensic_reports
            ORDER BY generated_at DESC
            """
        ).fetchall()

        return jsonify({
            "success": True,
            "count": len(rows),
            "reports": [dict(row) for row in rows],
        })

    finally:
        connection.close()


@reports_bp.route("/api/reports/<int:report_id>", methods=["GET"])
def report_details(report_id):
    record = get_report(report_id)

    if not record:
        return jsonify({
            "success": False,
            "error": "Report not found.",
        }), 404

    record["content_snapshot"] = json.loads(
        record.get("content_snapshot") or "{}"
    )

    return jsonify({
        "success": True,
        "report": record,
    })


@reports_bp.route(
    "/api/reports/<int:report_id>/download",
    methods=["GET"],
)
def download_report(report_id):
    record = get_report(report_id)

    if not record:
        return jsonify({
            "success": False,
            "error": "Report not found.",
        }), 404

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
def verify_report(report_id):
    record = get_report(report_id)

    if not record:
        return jsonify({
            "success": False,
            "error": "Report not found.",
        }), 404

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
