
from datetime import datetime, timezone
from pathlib import Path
import sqlite3


BASE_DIR = Path(__file__).resolve().parents[1]
DATABASE_PATH = BASE_DIR / "instance" / "forensics.db"
BACKUP_DIR = BASE_DIR / "backups"

MIGRATION_VERSION = "001"
MIGRATION_NAME = "rbac_case_memberships"

EXPECTED_ROLES = {
    "ADMIN": 1,
    "INVESTIGATOR": 4,
}

EXPECTED_USER_SEQUENCE = 5

COUNT_TABLES = [
    "users",
    "cases",
    "case_evidence",
    "case_activity",
    "evidence",
    "evidence_audit",
    "evidence_verifications",
    "memory_analyses",
    "event_log_analyses",
    "network_analyses",
    "threat_detections",
    "forensic_reports",
    "account_requests",
]


def connect_database(path):
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def check_integrity(path):
    connection = sqlite3.connect(
        f"file:{path.as_posix()}?mode=ro",
        uri=True,
    )

    try:
        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        foreign_keys = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if integrity != "ok":
            raise RuntimeError(
                f"Integrity check failed: {integrity}"
            )

        if foreign_keys:
            raise RuntimeError(
                f"Foreign key errors: {foreign_keys}"
            )

    finally:
        connection.close()


def create_backup():
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S")

    backup_path = BACKUP_DIR / (
        f"forensics_pre_migration_{timestamp}.db"
    )

    source = sqlite3.connect(DATABASE_PATH)
    destination = sqlite3.connect(backup_path)

    try:
        source.backup(destination)
        destination.commit()
    finally:
        destination.close()
        source.close()

    check_integrity(backup_path)

    print(f"Backup created: {backup_path}")
    print("Backup integrity: PASSED")

    return backup_path


def get_record_counts(connection):
    counts = {}

    for table in COUNT_TABLES:
        counts[table] = connection.execute(
            f'SELECT COUNT(*) FROM "{table}"'
        ).fetchone()[0]

    return counts


def get_user_sequence(connection):
    row = connection.execute(
        """
        SELECT seq
        FROM sqlite_sequence
        WHERE name = 'users'
        """
    ).fetchone()

    return row["seq"] if row else 0


def check_preconditions(connection):
    tables = {
        row["name"]
        for row in connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            """
        )
    }

    required = {
        "users",
        "cases",
        "account_requests",
        "sqlite_sequence",
    }

    if not required.issubset(tables):
        raise RuntimeError(
            "Required database tables are missing."
        )

    if "case_memberships" in tables:
        raise RuntimeError(
            "case_memberships already exists. Aborting."
        )

    if "schema_migrations" in tables:
        applied = connection.execute(
            """
            SELECT version
            FROM schema_migrations
            WHERE version = ?
            """,
            (MIGRATION_VERSION,),
        ).fetchone()

        if applied:
            raise RuntimeError(
                "Migration 001 has already been applied."
            )

    columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(users)"
        )
    }

    expected_columns = {
        "id",
        "username",
        "email",
        "password_hash",
        "role",
        "is_active",
        "failed_login_attempts",
        "locked_until",
        "created_at",
        "updated_at",
        "last_login_at",
    }

    if columns != expected_columns:
        raise RuntimeError(
            f"Unexpected users schema: {columns}"
        )

    roles = {
        row["role"]: row["total"]
        for row in connection.execute(
            """
            SELECT role, COUNT(*) AS total
            FROM users
            GROUP BY role
            """
        )
    }

    if roles != EXPECTED_ROLES:
        raise RuntimeError(
            f"Unexpected roles: {roles}"
        )

    if get_user_sequence(connection) != EXPECTED_USER_SEQUENCE:
        raise RuntimeError(
            "Unexpected users AUTOINCREMENT sequence."
        )

    if connection.execute(
        "PRAGMA foreign_key_list(users)"
    ).fetchall():
        raise RuntimeError(
            "Users table has foreign keys."
        )

    for row in connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
        AND name NOT LIKE 'sqlite_%'
        """
    ):
        table = row["name"]

        foreign_keys = connection.execute(
            f'PRAGMA foreign_key_list("{table}")'
        ).fetchall()

        if any(fk["table"] == "users" for fk in foreign_keys):
            raise RuntimeError(
                f"{table} references users. Aborting."
            )

    triggers = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'trigger'
        AND tbl_name = 'users'
        """
    ).fetchall()

    if triggers:
        raise RuntimeError(
            "Users table has triggers."
        )


def migrate():
    if not DATABASE_PATH.exists():
        raise RuntimeError(
            f"Database not found: {DATABASE_PATH}"
        )

    print("ForenSight RBAC Migration 001")
    print("--------------------------------")

    connection = connect_database(DATABASE_PATH)

    try:
        check_preconditions(connection)
        before_counts = get_record_counts(connection)

    finally:
        connection.close()

    print("Preconditions: PASSED")
    print("Record counts captured.")

    backup_path = create_backup()

    connection = connect_database(DATABASE_PATH)

    try:
        connection.execute("BEGIN IMMEDIATE")

        check_preconditions(connection)

        before_counts_locked = get_record_counts(connection)

        if before_counts_locked != before_counts:
            raise RuntimeError(
                "Database changed after baseline capture."
            )

        old_sequence = get_user_sequence(connection)

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE users_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'INVESTIGATOR'
                    CHECK (
                        role IN (
                            'ADMIN',
                            'INVESTIGATOR',
                            'AUDITOR'
                        )
                    ),
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK (is_active IN (0, 1)),
                failed_login_attempts INTEGER NOT NULL DEFAULT 0
                    CHECK (failed_login_attempts >= 0),
                locked_until TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_login_at TEXT
            )
            """
        )

        connection.execute(
            """
            INSERT INTO users_new (
                id,
                username,
                email,
                password_hash,
                role,
                is_active,
                failed_login_attempts,
                locked_until,
                created_at,
                updated_at,
                last_login_at
            )
            SELECT
                id,
                username,
                email,
                password_hash,
                role,
                is_active,
                failed_login_attempts,
                locked_until,
                created_at,
                updated_at,
                last_login_at
            FROM users
            """
        )

        connection.execute("DROP TABLE users")

        connection.execute(
            "ALTER TABLE users_new RENAME TO users"
        )

        connection.execute(
            """
            UPDATE sqlite_sequence
            SET seq = ?
            WHERE name = 'users'
            """,
            (old_sequence,),
        )

        connection.execute(
            """
            CREATE INDEX idx_users_role
            ON users(role)
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_users_is_active
            ON users(is_active)
            """
        )

        connection.execute(
            """
            CREATE TABLE case_memberships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                added_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,

                FOREIGN KEY (case_id)
                    REFERENCES cases(id)
                    ON DELETE RESTRICT,

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE RESTRICT,

                FOREIGN KEY (added_by)
                    REFERENCES users(id)
                    ON DELETE RESTRICT,

                UNIQUE (case_id, user_id)
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_case_memberships_case
            ON case_memberships(case_id)
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_case_memberships_user
            ON case_memberships(user_id)
            """
        )

        connection.execute(
            """
            INSERT INTO schema_migrations (
                version,
                name,
                applied_at
            )
            VALUES (?, ?, ?)
            """,
            (
                MIGRATION_VERSION,
                MIGRATION_NAME,
                datetime.now(timezone.utc).isoformat(),
            ),
        )

        after_counts = get_record_counts(connection)

        if before_counts != after_counts:
            raise RuntimeError(
                "Existing record counts changed.\n"
                f"Before: {before_counts}\n"
                f"After: {after_counts}"
            )

        if get_user_sequence(connection) != old_sequence:
            raise RuntimeError(
                "Users AUTOINCREMENT sequence changed."
            )

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if foreign_key_errors:
            raise RuntimeError(
                f"Foreign key errors: {foreign_key_errors}"
            )

        connection.commit()

        print("\nMIGRATION COMMITTED")
        print("Existing records preserved.")
        print("User sequence preserved.")
        print("AUDITOR role enabled.")
        print("Case memberships created.")
        print("Foreign keys: PASSED")
        print(f"Backup: {backup_path}")

    except Exception:
        connection.rollback()
        print("\nMIGRATION FAILED")
        print("Transaction rolled back.")
        raise

    finally:
        connection.close()

    check_integrity(DATABASE_PATH)

    print("Final integrity check: PASSED")

    verify = connect_database(DATABASE_PATH)

    try:
        print("\nFINAL RECORD COUNTS:")

        for table, count in get_record_counts(verify).items():
            print(f"{table}: {count}")

        print(
            "Users sequence:",
            get_user_sequence(verify),
        )

    finally:
        verify.close()


if __name__ == "__main__":
    migrate()
