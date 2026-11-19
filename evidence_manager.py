
import hashlib
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

from database import get_connection

BASE_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = BASE_DIR / "evidence_storage"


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


def register_evidence(uploaded_file):
    if not uploaded_file or not uploaded_file.filename:
        raise ValueError("No file was selected.")

    original_filename = Path(uploaded_file.filename).name

    if original_filename in ("", ".", ".."):
        raise ValueError("Invalid filename.")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    stored_filename = f"{uuid.uuid4().hex}_{original_filename}"
    destination = EVIDENCE_DIR / stored_filename

    try:
        uploaded_file.save(destination)

        if not destination.is_file():
            raise OSError("Evidence file could not be saved.")

        file_size = destination.stat().st_size
        file_hash = calculate_sha256(destination)
        uploaded_at = current_timestamp()

        # Protect the original evidence before registration.
        protect_evidence_file(destination)

        connection = get_connection()

        try:
            cursor = connection.execute("""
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
            """, (
                original_filename,
                stored_filename,
                str(destination),
                file_size,
                file_hash,
                uploaded_at,
                "PRESERVED"
            ))

            evidence_id = cursor.lastrowid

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
                "UPLOAD",
                "SYSTEM",
                f"Evidence uploaded and registered. SHA-256: {file_hash}",
                uploaded_at
            ))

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
                "READ_ONLY_PROTECTION",
                "SYSTEM",
                "Read-only filesystem protection applied to original evidence.",
                uploaded_at
            ))

            connection.commit()

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

        return {
            "evidence_id": evidence_id,
            "filename": original_filename,
            "stored_filename": stored_filename,
            "file_size": file_size,
            "sha256_hash": file_hash,
            "uploaded_at": uploaded_at,
            "status": "PRESERVED",
            "read_only_protected": True
        }

    except Exception:
        if destination.exists():
            remove_read_only_protection(destination)
            destination.unlink()
        raise


def verify_evidence(evidence_id):
    connection = get_connection()

    try:
        record = connection.execute("""
            SELECT id, filename, file_path, sha256_hash
            FROM evidence
            WHERE id = ?
        """, (evidence_id,)).fetchone()

    finally:
        connection.close()

    if record is None:
        return {
            "success": False,
            "message": "Evidence record not found."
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
            message = "Evidence integrity check failed. Hashes do not match."

    connection = get_connection()

    try:
        cursor = connection.execute("""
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
        """, (
            evidence_id,
            "SYSTEM",
            integrity,
            original_hash,
            current_hash,
            message,
            verified_at
        ))

        verification_id = cursor.lastrowid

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
            "INTEGRITY_VERIFICATION",
            "SYSTEM",
            f"Integrity result: {integrity}. {message}",
            verified_at
        ))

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
        "verified_at": verified_at
    }
