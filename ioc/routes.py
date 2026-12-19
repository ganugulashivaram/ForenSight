
import ipaddress
import json
import re

from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from flask import Blueprint, jsonify, request
from flask_login import current_user

from database import get_connection
from authorization import require_role, can_access_case


ioc_bp = Blueprint("ioc", __name__)


ALLOWED_TYPES = {
    "IP",
    "DOMAIN",
    "URL",
    "MD5",
    "SHA1",
    "SHA256",
    "SHA512",
}

ALLOWED_SEVERITIES = {
    "INFO",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}

ALLOWED_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "CONFIRMED_MALICIOUS",
    "BENIGN",
    "RESOLVED",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def validate_domain(value):
    value = value.strip().lower().rstrip(".")

    if len(value) > 253:
        raise ValueError("Domain name is too long.")

    pattern = (
        r"(?:[a-z0-9]"
        r"(?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}"
    )

    if not re.fullmatch(pattern, value):
        raise ValueError("Invalid domain name.")

    return value


def normalize_indicator(indicator_type, value):
    if not isinstance(value, str):
        raise ValueError("Indicator value must be a string.")

    value = value.strip()

    if not value:
        raise ValueError("Indicator value cannot be empty.")

    if len(value) > 2048:
        raise ValueError("Indicator value is too long.")

    if indicator_type == "IP":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 address.")

    if indicator_type == "DOMAIN":
        return validate_domain(value)

    if indicator_type == "URL":
        if any(character.isspace() for character in value):
            raise ValueError("URL cannot contain whitespace.")

        try:
            parsed = urlsplit(value)

            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError("URL must use HTTP or HTTPS.")

            if not parsed.netloc or not parsed.hostname:
                raise ValueError("URL must contain a valid hostname.")

            if parsed.username or parsed.password:
                raise ValueError("URLs containing credentials are not allowed.")

            hostname = parsed.hostname

            try:
                hostname = str(ipaddress.ip_address(hostname))
            except ValueError:
                hostname = validate_domain(hostname)

            port = parsed.port

            if ":" in hostname and not hostname.startswith("["):
                hostname = f"[{hostname}]"

            netloc = hostname

            if port is not None:
                netloc = f"{netloc}:{port}"

            return urlunsplit((
                parsed.scheme.lower(),
                netloc,
                parsed.path or "",
                parsed.query,
                parsed.fragment,
            ))

        except ValueError:
            raise
        except Exception:
            raise ValueError("Invalid URL.")

    hash_lengths = {
        "MD5": 32,
        "SHA1": 40,
        "SHA256": 64,
        "SHA512": 128,
    }

    if indicator_type in hash_lengths:
        expected_length = hash_lengths[indicator_type]

        if not re.fullmatch(
            rf"[0-9a-fA-F]{{{expected_length}}}",
            value
        ):
            raise ValueError(
                f"{indicator_type} must contain exactly "
                f"{expected_length} hexadecimal characters."
            )

        return value.lower()

    raise ValueError("Unsupported indicator type.")


def validate_case_id(value):
    if type(value) is not int or value <= 0:
        raise ValueError("case_id must be a positive integer.")

    return value


def validate_severity(value):
    if not isinstance(value, str):
        raise ValueError("Severity must be a string.")

    value = value.strip().upper()

    if value not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid severity.")

    return value


def validate_status(value):
    if not isinstance(value, str):
        raise ValueError("Status must be a string.")

    value = value.strip().upper()

    if value not in ALLOWED_STATUSES:
        raise ValueError("Invalid IOC status.")

    return value


def record_ioc_activity(
    connection,
    case_id,
    action,
    details
):
    connection.execute(
        """
        INSERT INTO case_activity (
            case_id,
            action,
            actor,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            case_id,
            action,
            current_user.username,
            json.dumps(details),
            utc_now(),
        ),
    )


def accessible_ioc_record(connection, ioc_id):
    record = connection.execute(
        """
        SELECT *
        FROM ioc_indicators
        WHERE id = ?
        """,
        (ioc_id,),
    ).fetchone()

    if record is None:
        return None

    if not can_access_case(connection, record["case_id"]):
        return None

    return record


@ioc_bp.route("/api/ioc", methods=["GET"])
@require_role("ADMIN", "INVESTIGATOR", "AUDITOR")
def get_iocs():

    case_id_value = request.args.get("case_id")

    connection = get_connection()

    try:
        role = str(current_user.role).strip().upper()

        if case_id_value is not None:
            try:
                case_id = int(case_id_value)
            except (TypeError, ValueError):
                return jsonify({
                    "success": False,
                    "error": "Invalid case_id."
                }), 400

            if not can_access_case(connection, case_id):
                return jsonify({
                    "success": False,
                    "error": "Case not found."
                }), 404

            query = """
                SELECT i.*, c.case_number, c.title AS case_title
                FROM ioc_indicators i
                JOIN cases c ON c.id = i.case_id
                WHERE i.case_id = ?
                ORDER BY i.created_at DESC, i.id DESC
            """

            records = connection.execute(
                query,
                (case_id,)
            ).fetchall()

        elif role == "ADMIN":

            records = connection.execute("""
                SELECT i.*, c.case_number, c.title AS case_title
                FROM ioc_indicators i
                JOIN cases c ON c.id = i.case_id
                ORDER BY i.created_at DESC, i.id DESC
            """).fetchall()

        else:

            records = connection.execute("""
                SELECT i.*, c.case_number, c.title AS case_title
                FROM ioc_indicators i
                JOIN cases c ON c.id = i.case_id
                JOIN case_memberships cm
                    ON cm.case_id = i.case_id
                WHERE cm.user_id = ?
                ORDER BY i.created_at DESC, i.id DESC
            """, (int(current_user.id),)).fetchall()

        return jsonify({
            "success": True,
            "count": len(records),
            "indicators": [dict(record) for record in records],
        }), 200

    finally:
        connection.close()


@ioc_bp.route("/api/ioc", methods=["POST"])
@require_role("ADMIN", "INVESTIGATOR")
def create_ioc():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "A valid JSON object is required."
        }), 400

    try:
        case_id = validate_case_id(data.get("case_id"))

        indicator_type = data.get("indicator_type")

        if not isinstance(indicator_type, str):
            raise ValueError("indicator_type is required.")

        indicator_type = indicator_type.strip().upper()

        if indicator_type not in ALLOWED_TYPES:
            raise ValueError("Unsupported indicator type.")

        value = data.get("value")
        normalized_value = normalize_indicator(
            indicator_type,
            value
        )

        severity = validate_severity(
            data.get("severity", "MEDIUM")
        )

        confidence = data.get("confidence", 50)

        if type(confidence) is not int or not 0 <= confidence <= 100:
            raise ValueError("Confidence must be an integer from 0 to 100.")

        source = data.get("source", "MANUAL")

        if not isinstance(source, str):
            raise ValueError("Source must be a string.")

        source = source.strip()

        if not source or len(source) > 120:
            raise ValueError("Source must contain 1 to 120 characters.")

        analyst_notes = data.get("analyst_notes", "")

        if not isinstance(analyst_notes, str):
            raise ValueError("Analyst notes must be text.")

        if len(analyst_notes) > 5000:
            raise ValueError("Analyst notes cannot exceed 5000 characters.")

    except ValueError as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400

    connection = get_connection()

    try:
        if not can_access_case(connection, case_id):
            return jsonify({
                "success": False,
                "error": "Case not found."
            }), 404

        timestamp = utc_now()

        cursor = connection.execute(
            """
            INSERT INTO ioc_indicators (
                case_id,
                indicator_type,
                value,
                normalized_value,
                severity,
                status,
                source,
                confidence,
                analyst_notes,
                created_by,
                updated_by,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, 'NEW', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                indicator_type,
                value.strip(),
                normalized_value,
                severity,
                source,
                confidence,
                analyst_notes.strip(),
                current_user.username,
                current_user.username,
                timestamp,
                timestamp,
            ),
        )

        ioc_id = cursor.lastrowid

        record_ioc_activity(
            connection,
            case_id,
            "IOC_CREATED",
            {
                "ioc_id": ioc_id,
                "indicator_type": indicator_type,
                "value": normalized_value,
                "severity": severity,
            }
        )

        connection.commit()

        record = connection.execute(
            """
            SELECT *
            FROM ioc_indicators
            WHERE id = ?
            """,
            (ioc_id,),
        ).fetchone()

        return jsonify({
            "success": True,
            "message": "IOC registered successfully.",
            "indicator": dict(record),
        }), 201

    except Exception as error:
        connection.rollback()

        if "UNIQUE constraint failed" in str(error):
            return jsonify({
                "success": False,
                "error": "This indicator already exists in this case."
            }), 409

        raise

    finally:
        connection.close()


@ioc_bp.route("/api/ioc/<int:ioc_id>", methods=["PATCH"])
@require_role("ADMIN", "INVESTIGATOR")
def update_ioc(ioc_id):

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "A valid JSON object is required."
        }), 400

    allowed_fields = {
        "status",
        "severity",
        "confidence",
        "analyst_notes",
    }

    if not data or set(data.keys()) - allowed_fields:
        return jsonify({
            "success": False,
            "error": "Only status, severity, confidence and analyst_notes can be updated."
        }), 400

    updates = {}

    try:
        if "status" in data:
            updates["status"] = validate_status(data["status"])

        if "severity" in data:
            updates["severity"] = validate_severity(data["severity"])

        if "confidence" in data:
            confidence = data["confidence"]

            if type(confidence) is not int or not 0 <= confidence <= 100:
                raise ValueError("Confidence must be an integer from 0 to 100.")

            updates["confidence"] = confidence

        if "analyst_notes" in data:
            notes = data["analyst_notes"]

            if not isinstance(notes, str) or len(notes) > 5000:
                raise ValueError("Analyst notes must be text up to 5000 characters.")

            updates["analyst_notes"] = notes.strip()

    except ValueError as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400

    connection = get_connection()

    try:
        record = accessible_ioc_record(connection, ioc_id)

        if record is None:
            return jsonify({
                "success": False,
                "error": "IOC record not found."
            }), 404

        old_values = {
            key: record[key]
            for key in updates
        }

        updates["updated_by"] = current_user.username
        updates["updated_at"] = utc_now()

        assignments = ", ".join(
            f"{field} = ?" for field in updates
        )

        values = list(updates.values())
        values.append(ioc_id)

        connection.execute(
            f"""
            UPDATE ioc_indicators
            SET {assignments}
            WHERE id = ?
            """,
            values,
        )

        new_values = {
            key: updates[key]
            for key in old_values
        }

        record_ioc_activity(
            connection,
            record["case_id"],
            "IOC_UPDATED",
            {
                "ioc_id": ioc_id,
                "old_values": old_values,
                "new_values": new_values,
            }
        )

        connection.commit()

        updated_record = connection.execute(
            """
            SELECT *
            FROM ioc_indicators
            WHERE id = ?
            """,
            (ioc_id,),
        ).fetchone()

        return jsonify({
            "success": True,
            "message": "IOC updated successfully.",
            "indicator": dict(updated_record),
        }), 200

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
