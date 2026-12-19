
import hashlib
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

from database import get_connection


BASE_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = BASE_DIR / "evidence_storage"

ALLOWED_UPLOAD_ROLES = {"ADMIN", "INVESTIGATOR"}
ACTIVE_CASE_STATUSES = {"OPEN", "IN_PROGRESS"}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def protect_evidence_file(file_path):
    """
    Apply read-only protection to an evidence file.

    This is an application-level safeguard.
    It does not prevent an administrator from changing
    file permissions or modifying the file directly.
    """
    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError("Evidence file does not exist.")

    os.chmod(file_path, stat.S_IREAD)

    if os.access(file_path, os.W_OK):
        raise OSError("Could not apply read-only protection.")

    return True


def remove_read_only_protection(file_path):
    """
    Restore write permission when cleanup is required.
    """
    file_path = Path(file_path)

    if file_path.exists():
        os.chmod(file_path, stat.S_IREAD | stat.S_IWRITE)


def validate_upload_identity(actor, user_id, user_role):
    actor = str(actor or "").strip()
    role = str(user_role or "").strip().upper()

    if not actor:
        raise ValueError("Authenticated username is required.")

    if role not in ALLOWED_UPLOAD_ROLES:
        raise PermissionError("This role cannot upload evidence.")

    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        raise ValueError("A valid authenticated user ID is required.")

    if user_id <= 0:
        raise ValueError("A valid authenticated user ID is required.")

    return actor, user_id, role


def validate_upload_case(connection, case_id, user_id, role):
    """
    Validate the case inside the active database transaction.

    ADMIN:
        May upload without a case or into any existing case.

    INVESTIGATOR:
        Must upload into a case where they are a member.
        The case must be OPEN or IN_PROGRESS.
    """

    if role == "ADMIN":
        if case_id in (None, ""):
            return None

        try:
            case_id = int(case_id)
        except (TypeError, ValueError):
            raise ValueError("Invalid case ID.")

        if case_id <= 0:
            raise ValueError("Invalid case ID.")

        case = connection.execute(
            """
            SELECT id
            FROM cases
            WHERE id = ?
            """,
            (case_id,),
        ).fetchone()

        if case is None:
            raise ValueError("Selected case does not exist.")

        return case_id

    if case_id in (None, ""):
        raise PermissionError(
            "Investigators must select an assigned case."
        )

    try:
        case_id = int(case_id)
    except (TypeError, ValueError):
        raise ValueError("Invalid case ID.")

    if case_id <= 0:
        raise ValueError("Invalid case ID.")

    case = connection.execute(
        """
        SELECT id, status
        FROM cases
        WHERE id = ?
        """,
        (case_id,),
    ).fetchone()

    if case is None:
        raise ValueError("Selected case does not exist.")

    membership = connection.execute(
        """
        SELECT 1
        FROM case_memberships
        WHERE case_id = ?
          AND user_id = ?
        LIMIT 1
        """,
        (case_id, user_id),
    ).fetchone()

    if membership is None:
        raise PermissionError(
            "You are not assigned to the selected case."
        )

    status = str(case["status"]).strip().upper()

    if status not in ACTIVE_CASE_STATUSES:
        raise PermissionError(
            "Evidence can only be uploaded into OPEN or IN_PROGRESS cases."
        )

    return case_id


def register_evidence(
    uploaded_file,
    actor,
    user_id,
    user_role,
    case_id=None,
):
    """
    Save and register original evidence.

    Evidence registration, audit records, optional case linking,
    and case activity are committed in one database transaction.
    """

    actor, user_id, role = validate_upload_identity(
        actor,
        user_id,
        user_role,
    )

    if not uploaded_file or not uploaded_file.filename:
        raise ValueError("No file was selected.")

    original_filename = Path(uploaded_file.filename).name

    if original_filename in ("", ".", ".."):
        raise ValueError("Invalid filename.")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    stored_filename = f"{uuid.uuid4().hex}_{original_filename}"
    destination = EVIDENCE_DIR / stored_filename

    connection = None
    transaction_started = False
    database_committed = False

    try:
        uploaded_file.save(destination)

        if not destination.is_file():
            raise OSError("Evidence file could not be saved.")

        file_size = destination.stat().st_size
        file_hash = calculate_sha256(destination)
        uploaded_at = current_timestamp()

        protect_evidence_file(destination)

        connection = get_connection()

        # Prevent concurrent changes between authorization checks
        # and evidence registration.
        connection.execute("BEGIN IMMEDIATE")
        transaction_started = True

        validated_case_id = validate_upload_case(
            connection,
            case_id,
            user_id,
            role,
        )

        cursor = connection.execute(
            """
            INSERT INTO evidence (
                filename,
                stored_filename,
                file_path,
                file_size,
                sha256_hash,
                uploaded_at,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                original_filename,
                stored_filename,
                str(destination),
                file_size,
                file_hash,
                uploaded_at,
                "PRESERVED",
            ),
        )

        evidence_id = cursor.lastrowid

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
                "UPLOAD",
                actor,
                f"Evidence uploaded and registered. SHA-256: {file_hash}",
                uploaded_at,
            ),
        )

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
                "READ_ONLY_PROTECTION",
                actor,
                "Read-only filesystem protection applied to original evidence.",
                uploaded_at,
            ),
        )

        if validated_case_id is not None:
            connection.execute(
                """
                INSERT INTO case_evidence (
                    case_id,
                    evidence_id,
                    linked_by,
                    linked_at,
                    notes
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    validated_case_id,
                    evidence_id,
                    actor,
                    uploaded_at,
                    "Automatically linked during evidence upload.",
                ),
            )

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
                    validated_case_id,
                    "EVIDENCE_UPLOADED",
                    actor,
                    (
                        f"Evidence '{original_filename}' "
                        f"(ID: {evidence_id}) uploaded and linked. "
                        f"SHA-256: {file_hash}"
                    ),
                    uploaded_at,
                ),
            )

        connection.commit()
        database_committed = True

        return {
            "evidence_id": evidence_id,
            "filename": original_filename,
            "stored_filename": stored_filename,
            "file_size": file_size,
            "sha256_hash": file_hash,
            "uploaded_at": uploaded_at,
            "status": "PRESERVED",
            "read_only_protected": True,
            "case_id": validated_case_id,
            "uploaded_by": actor,
        }

    except Exception:
        if connection is not None and transaction_started:
            connection.rollback()

        # Never delete a file after its database transaction committed.
        if not database_committed and destination.exists():
            remove_read_only_protection(destination)
            destination.unlink()

        raise

    finally:
        if connection is not None:
            connection.close()


def verify_evidence(evidence_id, actor="SYSTEM"):
    """
    Verify stored evidence using its original SHA-256 hash.

    The caller must authorize access before invoking this function.
    """

    actor = str(actor or "").strip()

    if not actor:
        raise ValueError("Verification actor is required.")

    connection = get_connection()

    try:
        record = connection.execute(
            """
            SELECT id, filename, file_path, sha256_hash
            FROM evidence
            WHERE id = ?
            """,
            (evidence_id,),
        ).fetchone()

    finally:
        connection.close()

    if record is None:
        return {
            "success": False,
            "message": "Evidence record not found.",
        }

    file_path = Path(record["file_path"])
    original_hash = record["sha256_hash"]
    verified_at = current_timestamp()

    if not file_path.is_file():
        integrity = "MISSING"
        current_hash = None
        message = "Stored evidence file is missing."

    else:
        current_hash = calculate_sha256(file_path)

        if original_hash == current_hash:
            integrity = "VERIFIED"
            message = "Evidence integrity verified. Hashes match."
        else:
            integrity = "COMPROMISED"
            message = (
                "Evidence integrity check failed. Hashes do not match."
            )

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO evidence_verifications (
                evidence_id,
                actor,
                integrity,
                original_hash,
                current_hash,
                message,
                verified_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                actor,
                integrity,
                original_hash,
                current_hash,
                message,
                verified_at,
            ),
        )

        verification_id = cursor.lastrowid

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
                "INTEGRITY_VERIFICATION",
                actor,
                f"Integrity result: {integrity}. {message}",
                verified_at,
            ),
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    return {
        "success": True,
        "evidence_id": evidence_id,
        "verification_id": verification_id,
        "filename": record["filename"],
        "original_hash": original_hash,
        "current_hash": current_hash,
        "integrity": integrity,
        "message": message,
        "verified_at": verified_at,
        "verified_by": actor,
    }
