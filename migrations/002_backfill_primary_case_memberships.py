
import argparse
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[1]
DATABASE_PATH = BASE_DIR / "instance" / "forensics.db"
BACKUP_DIR = BASE_DIR / "backups"

MIGRATION_VERSION = "002"
MIGRATION_NAME = "backfill_primary_case_memberships"


def connect(path=DATABASE_PATH):
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def table_exists(connection, table_name):
    row = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table' AND name = ?
        """,
        (table_name,),
    ).fetchone()
    return row is not None


def table_columns(connection, table_name):
    return {
        row["name"]
        for row in connection.execute(
            f'PRAGMA table_info("{table_name}")'
        ).fetchall()
    }


def verify_foreign_keys(connection):
    foreign_keys = connection.execute(
        "PRAGMA foreign_key_list(case_memberships)"
    ).fetchall()

    required = {
        ("cases", "case_id", "id", "RESTRICT"),
        ("users", "user_id", "id", "RESTRICT"),
        ("users", "added_by", "id", "RESTRICT"),
    }

    actual = {
        (
            row["table"],
            row["from"],
            row["to"],
            row["on_delete"].upper(),
        )
        for row in foreign_keys
    }

    missing = required - actual
    if missing:
        raise RuntimeError(
            f"case_memberships foreign-key definitions are incorrect: {missing}"
        )


def check_preconditions(connection):
    required_tables = {
        "users",
        "cases",
        "case_memberships",
        "schema_migrations",
    }

    missing_tables = {
        table for table in required_tables
        if not table_exists(connection, table)
    }

    if missing_tables:
        raise RuntimeError(
            f"Required tables missing: {sorted(missing_tables)}"
        )

    required_columns = {
        "users": {"id", "username", "role", "is_active"},
        "cases": {"id", "assigned_to"},
        "case_memberships": {
            "id", "case_id", "user_id", "added_by", "created_at"
        },
        "schema_migrations": {"version", "name", "applied_at"},
    }

    for table, expected in required_columns.items():
        actual = table_columns(connection, table)
        missing = expected - actual

        if missing:
            raise RuntimeError(
                f"{table} is missing required columns: {sorted(missing)}"
            )

    migration_001 = connection.execute(
        "SELECT version FROM schema_migrations WHERE version = '001'"
    ).fetchone()

    if migration_001 is None:
        raise RuntimeError("Migration 001 is not recorded as applied.")

    migration_002 = connection.execute(
        "SELECT version FROM schema_migrations WHERE version = ?",
        (MIGRATION_VERSION,),
    ).fetchone()

    if migration_002 is not None:
        raise RuntimeError("Migration 002 is already recorded as applied.")

    verify_foreign_keys(connection)


def get_candidates(connection):
    rows = connection.execute(
        """
        SELECT
            c.id AS case_id,
            c.assigned_to,
            u.id AS user_id,
            u.username
        FROM cases AS c
        JOIN users AS u
          ON u.username = c.assigned_to COLLATE NOCASE
        WHERE c.assigned_to IS NOT NULL
          AND TRIM(c.assigned_to) <> ''
          AND u.role = 'INVESTIGATOR'
          AND u.is_active = 1
        ORDER BY c.id, u.id
        """
    ).fetchall()

    candidates = []

    for row in rows:
        existing = connection.execute(
            """
            SELECT 1
            FROM case_memberships
            WHERE case_id = ? AND user_id = ?
            """,
            (row["case_id"], row["user_id"]),
        ).fetchone()

        if existing is None:
            candidates.append(
                (
                    row["case_id"],
                    row["user_id"],
                    row["assigned_to"],
                    row["username"],
                )
            )

    return candidates


def get_active_admin(connection):
    row = connection.execute(
        """
        SELECT id, username
        FROM users
        WHERE role = 'ADMIN' AND is_active = 1
        ORDER BY id
        LIMIT 1
        """
    ).fetchone()

    return row


def make_backup(connection):
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S_%fZ"
    )

    backup_path = BACKUP_DIR / (
        f"forensics_pre_migration_002_{timestamp}.db"
    )

    if backup_path.exists():
        raise RuntimeError("Backup filename collision. Aborting.")

    destination = sqlite3.connect(backup_path)

    try:
        connection.backup(destination)

        result = destination.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        if result != "ok":
            raise RuntimeError(
                f"Backup integrity check failed: {result}"
            )

        foreign_key_errors = destination.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if foreign_key_errors:
            raise RuntimeError(
                "Backup contains foreign-key violations."
            )
    finally:
        destination.close()

    return backup_path


def preview(connection, candidates):
    print("\nMigration 002 PREVIEW — no database changes")

    print(f"Database: {DATABASE_PATH}")
    print(f"Valid missing memberships: {len(candidates)}")

    if not candidates:
        print("No membership backfill is required.")
        return

    print("\nProposed mappings:")

    for case_id, user_id, assigned_to, username in candidates:
        print(
            f"Case ID {case_id}: "
            f"assigned_to={assigned_to!r} "
            f"-> user ID {user_id} ({username})"
        )


def apply_migration(connection, candidates, admin):
    backup_path = make_backup(connection)
    print(f"\nSafety backup created: {backup_path}")

    try:
        connection.execute("BEGIN IMMEDIATE")

        # Recheck candidates after obtaining the write lock.
        current_candidates = get_candidates(connection)

        if current_candidates != candidates:
            raise RuntimeError(
                "Candidate mappings changed since preview. "
                "Migration aborted."
            )

        current_admin = get_active_admin(connection)

        if current_admin is None or current_admin["id"] != admin["id"]:
            raise RuntimeError(
                "Active administrator changed. Migration aborted."
            )

        created_at = datetime.now(timezone.utc).isoformat()

        for case_id, user_id, assigned_to, username in candidates:
            connection.execute(
                """
                INSERT INTO case_memberships (
                    case_id,
                    user_id,
                    added_by,
                    created_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    case_id,
                    user_id,
                    admin["id"],
                    created_at,
                ),
            )

        # Confirm all proposed memberships now exist.
        for case_id, user_id, assigned_to, username in candidates:
            exists = connection.execute(
                """
                SELECT 1
                FROM case_memberships
                WHERE case_id = ? AND user_id = ?
                """,
                (case_id, user_id),
            ).fetchone()

            if exists is None:
                raise RuntimeError(
                    f"Membership verification failed for case {case_id}."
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
                created_at,
            ),
        )

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if foreign_key_errors:
            raise RuntimeError(
                f"Foreign-key check failed: {foreign_key_errors}"
            )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    # Verify committed database integrity.
    result = connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    if result != "ok":
        raise RuntimeError(
            f"Post-migration integrity check failed: {result}. "
            f"Safety backup: {backup_path}"
        )

    print("\nMigration 002 applied successfully.")
    print(f"Memberships inserted: {len(candidates)}")
    print(f"Safety backup: {backup_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Backfill valid primary case investigator memberships."
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply the migration. Without this flag, preview only.",
    )

    args = parser.parse_args()

    if not DATABASE_PATH.is_file():
        raise RuntimeError(
            f"Database file not found: {DATABASE_PATH}"
        )

    connection = connect()

    try:
        check_preconditions(connection)

        candidates = get_candidates(connection)
        preview(connection, candidates)

        if not args.apply:
            print(
                "\nPreview only. No database changes were made."
            )
            print(
                "Review the mappings before running with --apply."
            )
            return

        admin = get_active_admin(connection)

        if candidates and admin is None:
            raise RuntimeError(
                "No active ADMIN account is available for added_by."
            )

        if not candidates:
            print(
                "\nNo backfill required. Migration 002 was not applied."
            )
            return

        apply_migration(connection, candidates, admin)

    finally:
        connection.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\nERROR: {error}", file=sys.stderr)
        sys.exit(1)
