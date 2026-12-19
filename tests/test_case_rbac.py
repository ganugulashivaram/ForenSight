
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path


# --------------------------------------------------
# ISOLATED TEST DATABASE
# --------------------------------------------------

_TEMP_DIR = tempfile.TemporaryDirectory(
    prefix="forensight_rbac_tests_"
)

TEST_DB_PATH = Path(_TEMP_DIR.name) / "test_forensics.db"

os.environ["FORENSIGHT_SECRET_KEY"] = (
    "test-only-secret-key-not-for-production-123456789"
)


def create_test_database():
    connection = sqlite3.connect(TEST_DB_PATH)

    try:
        connection.executescript(
            """
            PRAGMA foreign_keys = ON;

            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'INVESTIGATOR'
                    CHECK (role IN (
                        'ADMIN',
                        'INVESTIGATOR',
                        'AUDITOR'
                    )),
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK (is_active IN (0, 1)),
                failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE TABLE cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_number TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN'
                    CHECK (status IN (
                        'OPEN',
                        'IN_PROGRESS',
                        'ON_HOLD',
                        'CLOSED'
                    )),
                priority TEXT NOT NULL DEFAULT 'MEDIUM'
                    CHECK (priority IN (
                        'LOW',
                        'MEDIUM',
                        'HIGH',
                        'CRITICAL'
                    )),
                assigned_to TEXT,
                created_by TEXT NOT NULL DEFAULT 'SYSTEM',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT
            );

            CREATE TABLE evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL UNIQUE,
                file_path TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                sha256_hash TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PRESERVED'
            );

            CREATE TABLE case_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                evidence_id INTEGER NOT NULL,
                linked_by TEXT NOT NULL DEFAULT 'SYSTEM',
                linked_at TEXT NOT NULL,
                notes TEXT,
                FOREIGN KEY (case_id)
                    REFERENCES cases(id) ON DELETE RESTRICT,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT,
                UNIQUE (case_id, evidence_id)
            );

            CREATE TABLE case_memberships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                added_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id)
                    REFERENCES cases(id) ON DELETE RESTRICT,
                FOREIGN KEY (user_id)
                    REFERENCES users(id) ON DELETE RESTRICT,
                FOREIGN KEY (added_by)
                    REFERENCES users(id) ON DELETE RESTRICT,
                UNIQUE (case_id, user_id)
            );

            CREATE TABLE case_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id)
                    REFERENCES cases(id) ON DELETE RESTRICT
            );
            """
        )

        connection.commit()

    finally:
        connection.close()


create_test_database()


# --------------------------------------------------
# APPLICATION INITIALIZATION
# --------------------------------------------------

import database

database.DATABASE_PATH = TEST_DB_PATH

from run import app
from auth import login_manager


app.config.update(
    TESTING=True,
    WTF_CSRF_ENABLED=False,
)


# --------------------------------------------------
# TEST DATABASE RESET
# --------------------------------------------------

def reset_test_database(connection):
    """
    Clear every table in the isolated test database.

    This prevents leftover analysis, audit, verification,
    timeline, and case records from affecting another test.

    Foreign keys are disabled only during this test reset.
    They are re-enabled before test data is inserted.
    """

    connection.execute("PRAGMA foreign_keys = OFF")

    try:
        tables = connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
            """
        ).fetchall()

        for row in tables:
            table_name = row["name"]
            quoted_name = '"' + table_name.replace('"', '""') + '"'

            connection.execute(
                f"DELETE FROM {quoted_name}"
            )

        # Reset AUTOINCREMENT counters where available.
        sequence_exists = connection.execute(
            """
            SELECT 1
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'sqlite_sequence'
            """
        ).fetchone()

        if sequence_exists:
            connection.execute(
                "DELETE FROM sqlite_sequence"
            )

        connection.commit()

    finally:
        connection.execute("PRAGMA foreign_keys = ON")

    foreign_keys_enabled = connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0]

    if foreign_keys_enabled != 1:
        raise RuntimeError(
            "SQLite foreign-key enforcement was not restored."
        )


# --------------------------------------------------
# TEST FIXTURE
# --------------------------------------------------

class CaseRBACIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.connection = None

        try:
            self.connection = sqlite3.connect(
                TEST_DB_PATH,
                timeout=30
            )

            self.connection.row_factory = sqlite3.Row

            self.connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            reset_test_database(self.connection)

            timestamp = "2026-12-15T00:00:00+00:00"

            users = [
                (1, "admin_test", "admin@test.local", "ADMIN"),
                (
                    2,
                    "investigator_test",
                    "investigator@test.local",
                    "INVESTIGATOR",
                ),
                (
                    3,
                    "auditor_test",
                    "auditor@test.local",
                    "AUDITOR",
                ),
                (
                    4,
                    "outsider_test",
                    "outsider@test.local",
                    "INVESTIGATOR",
                ),
            ]

            for user_id, username, email, role in users:
                self.connection.execute(
                    """
                    INSERT INTO users (
                        id, username, email, password_hash,
                        role, is_active, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        user_id,
                        username,
                        email,
                        "test-only-password-hash",
                        role,
                        timestamp,
                        timestamp,
                    ),
                )

            cases = [
                (1, "FS-TEST-0001", "Authorized Case"),
                (2, "FS-TEST-0002", "Restricted Case"),
            ]

            for case_id, case_number, title in cases:
                self.connection.execute(
                    """
                    INSERT INTO cases (
                        id, case_number, title, description,
                        status, priority, created_by,
                        created_at, updated_at
                    )
                    VALUES (?, ?, ?, '', 'OPEN', 'MEDIUM',
                            'admin_test', ?, ?)
                    """,
                    (
                        case_id,
                        case_number,
                        title,
                        timestamp,
                        timestamp,
                    ),
                )

            # Investigator and auditor belong only to case 1.
            for user_id in (2, 3):
                self.connection.execute(
                    """
                    INSERT INTO case_memberships
                    (case_id, user_id, added_by, created_at)
                    VALUES (1, ?, 1, ?)
                    """,
                    (user_id, timestamp),
                )

            evidence_items = [
                (1, "shared.evtx", "shared.evtx", "a" * 64),
                (
                    2,
                    "case1_only.evtx",
                    "case1_only.evtx",
                    "b" * 64,
                ),
                (
                    3,
                    "unlinked.evtx",
                    "unlinked.evtx",
                    "c" * 64,
                ),
            ]

            for (
                evidence_id,
                filename,
                stored_filename,
                sha256,
            ) in evidence_items:
                self.connection.execute(
                    """
                    INSERT INTO evidence (
                        id, filename, stored_filename, file_path,
                        file_size, sha256_hash, uploaded_at, status
                    )
                    VALUES (?, ?, ?, ?, 100, ?, ?, 'PRESERVED')
                    """,
                    (
                        evidence_id,
                        filename,
                        stored_filename,
                        f"test/{stored_filename}",
                        sha256,
                        timestamp,
                    ),
                )

            # Evidence 1 is shared across two cases.
            links = [
                (1, 1),
                (2, 1),
                (1, 2),
            ]

            for case_id, evidence_id in links:
                self.connection.execute(
                    """
                    INSERT INTO case_evidence (
                        case_id, evidence_id,
                        linked_by, linked_at, notes
                    )
                    VALUES (?, ?, 'admin_test', ?, '')
                    """,
                    (case_id, evidence_id, timestamp),
                )

            self.connection.commit()

            self.client = app.test_client()

        except Exception:
            if self.connection is not None:
                self.connection.close()
                self.connection = None

            raise

    def tearDown(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    # --------------------------------------------------
    # AUTHENTICATED TEST CLIENT
    # --------------------------------------------------

    def authenticated_client(self, user_id):
        client = app.test_client()

        # Generate the session identifier using the same
        # environment that the test client will use.
        with app.test_request_context(
            "/",
            environ_base=client.environ_base,
        ):
            session_identifier = (
                login_manager._session_identifier_generator()
            )

        with client.session_transaction() as session:
            session["_user_id"] = str(user_id)
            session["_fresh"] = True
            session["_id"] = session_identifier

        return client

    # --------------------------------------------------
    # TEST 1: ADMIN CASE VISIBILITY
    # --------------------------------------------------

    def test_admin_can_see_all_cases(self):
        client = self.authenticated_client(1)

        response = client.get("/api/cases")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["count"], 2)

    # --------------------------------------------------
    # TEST 2: INVESTIGATOR CASE VISIBILITY
    # --------------------------------------------------

    def test_investigator_sees_only_member_cases(self):
        client = self.authenticated_client(2)

        response = client.get("/api/cases")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["count"], 1)
        self.assertEqual(data["cases"][0]["id"], 1)

    # --------------------------------------------------
    # TEST 3: AUDITOR READ-ONLY ACCESS
    # --------------------------------------------------

    def test_auditor_can_read_but_cannot_modify_case(self):
        client = self.authenticated_client(3)

        read_response = client.get("/api/cases/1")

        self.assertEqual(read_response.status_code, 200)

        update_response = client.patch(
            "/api/cases/1",
            json={"title": "Unauthorized Change"},
        )

        self.assertEqual(update_response.status_code, 403)

        create_response = client.post(
            "/api/cases",
            json={"title": "Unauthorized New Case"},
        )

        self.assertEqual(create_response.status_code, 403)

    # --------------------------------------------------
    # TEST 4: CASE ISOLATION
    # --------------------------------------------------

    def test_non_member_cannot_view_case_details_or_activity(self):
        client = self.authenticated_client(2)

        details_response = client.get("/api/cases/2")
        activity_response = client.get("/api/cases/2/activity")

        self.assertEqual(details_response.status_code, 404)
        self.assertEqual(activity_response.status_code, 404)

    # --------------------------------------------------
    # TEST 5: SHARED EVIDENCE METADATA PROTECTION
    # --------------------------------------------------

    def test_case_details_does_not_expose_evidence_shared_with_inaccessible_case(self):
        client = self.authenticated_client(2)

        response = client.get("/api/cases/1")

        self.assertEqual(response.status_code, 200)

        evidence_ids = {
            item["evidence_id"]
            for item in response.get_json()["evidence"]
        }

        self.assertNotIn(1, evidence_ids)
        self.assertIn(2, evidence_ids)

    # --------------------------------------------------
    # TEST 6: AUDIT ACTOR CANNOT BE SPOOFED
    # --------------------------------------------------

    def test_client_cannot_impersonate_audit_actor(self):
        client = self.authenticated_client(2)

        spoofed_response = client.post(
            "/api/cases",
            json={
                "title": "Spoofed Case",
                "created_by": "admin_test",
            },
        )

        self.assertEqual(spoofed_response.status_code, 400)

        valid_response = client.post(
            "/api/cases",
            json={
                "title": "Legitimate Investigator Case",
            },
        )

        self.assertEqual(valid_response.status_code, 201)

        created_case = valid_response.get_json()["case"]
        new_case_id = created_case["id"]

        self.assertEqual(
            created_case["created_by"],
            "investigator_test",
        )

        activity = self.connection.execute(
            """
            SELECT actor
            FROM case_activity
            WHERE case_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (new_case_id,),
        ).fetchone()

        self.assertIsNotNone(activity)
        self.assertEqual(
            activity["actor"],
            "investigator_test",
        )

    # --------------------------------------------------
    # TEST 7: UNAUTHENTICATED API ACCESS
    # --------------------------------------------------

    def test_unauthenticated_user_cannot_access_case_api(self):
        response = self.client.get("/api/cases")

        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
