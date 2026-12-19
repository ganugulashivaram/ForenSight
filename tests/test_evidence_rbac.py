
import unittest
import tempfile
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import tests.test_case_rbac as case_tests
import evidence_manager


class EvidenceRBACIntegrationTests(unittest.TestCase):

    def setUp(self):
        case_tests.CaseRBACIntegrationTests.setUp(self)

        try:
            self.original_evidence_dir = evidence_manager.EVIDENCE_DIR

            self.temp_evidence_dir = tempfile.TemporaryDirectory(
                prefix="forensight_evidence_tests_"
            )

            evidence_manager.EVIDENCE_DIR = Path(
                self.temp_evidence_dir.name
            )

            self.create_evidence_tables()
            self.seed_evidence_history()

        except Exception:
            case_tests.CaseRBACIntegrationTests.tearDown(self)
            raise

    def tearDown(self):
        try:
            self.connection.execute("DELETE FROM evidence_audit")
            self.connection.execute(
                "DELETE FROM evidence_verifications"
            )
            self.connection.commit()

        finally:
            if hasattr(self, "original_evidence_dir"):
                evidence_manager.EVIDENCE_DIR = (
                    self.original_evidence_dir
                )

            if hasattr(self, "temp_evidence_dir"):
                self.temp_evidence_dir.cleanup()

            case_tests.CaseRBACIntegrationTests.tearDown(self)

    def create_evidence_tables(self):
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS evidence_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT
            );

            CREATE TABLE IF NOT EXISTS evidence_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                integrity TEXT NOT NULL,
                original_hash TEXT,
                current_hash TEXT,
                message TEXT NOT NULL,
                verified_at TEXT NOT NULL,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT
            );
            """
        )

        self.connection.commit()

    def seed_evidence_history(self):
        timestamp = "2026-12-15T00:00:00+00:00"

        self.connection.execute(
            """
            INSERT INTO evidence_verifications (
                evidence_id, actor, integrity,
                original_hash, current_hash,
                message, verified_at
            )
            VALUES (
                2, 'admin_test', 'VERIFIED',
                ?, ?, 'Test verification', ?
            )
            """,
            ("b" * 64, "b" * 64, timestamp),
        )

        self.connection.execute(
            """
            INSERT INTO evidence_audit (
                evidence_id, action, actor, details, created_at
            )
            VALUES (
                2, 'INTEGRITY_VERIFICATION',
                'admin_test', 'Test audit record', ?
            )
            """,
            (timestamp,),
        )

        self.connection.commit()

    def authenticated_client(self, user_id):
        return case_tests.CaseRBACIntegrationTests.authenticated_client(
            self, user_id
        )

    def upload_file(self, client, filename="test_evidence.evtx",
                    case_id=None):

        data = {
            "file": (
                BytesIO(b"Temporary forensic test evidence"),
                filename,
            )
        }

        if case_id is not None:
            data["case_id"] = str(case_id)

        # Avoid OS-specific read-only permission behavior in tests.
        # The upload authorization and database registration still run.
        with patch(
            "evidence_manager.protect_evidence_file",
            return_value=True,
        ):
            return client.post(
                "/api/evidence",
                data=data,
                content_type="multipart/form-data",
            )

    def set_case_status(self, case_id, status):
        self.connection.execute(
            "UPDATE cases SET status = ? WHERE id = ?",
            (status, case_id),
        )
        self.connection.commit()

    # --------------------------------------------------
    # UPLOAD AUTHORIZATION
    # --------------------------------------------------

    def test_admin_can_upload_unlinked_evidence(self):
        client = self.authenticated_client(1)

        response = self.upload_file(client)

        self.assertEqual(response.status_code, 201)

        data = response.get_json()
        evidence_id = data["evidence"]["evidence_id"]

        self.assertIsNone(data["evidence"]["case_id"])
        self.assertEqual(
            data["evidence"]["uploaded_by"],
            "admin_test",
        )

        record = self.connection.execute(
            "SELECT id FROM evidence WHERE id = ?",
            (evidence_id,),
        ).fetchone()

        self.assertIsNotNone(record)

        links = self.connection.execute(
            """
            SELECT id FROM case_evidence
            WHERE evidence_id = ?
            """,
            (evidence_id,),
        ).fetchall()

        self.assertEqual(len(links), 0)

    def test_admin_can_upload_into_closed_case(self):
        self.set_case_status(2, "CLOSED")

        client = self.authenticated_client(1)

        response = self.upload_file(client, case_id=2)

        self.assertEqual(response.status_code, 201)

        data = response.get_json()

        self.assertEqual(data["evidence"]["case_id"], 2)

    def test_investigator_can_upload_to_assigned_active_case(self):
        client = self.authenticated_client(2)

        response = self.upload_file(client, case_id=1)

        self.assertEqual(response.status_code, 201)

        data = response.get_json()
        evidence_id = data["evidence"]["evidence_id"]

        self.assertEqual(data["evidence"]["case_id"], 1)
        self.assertEqual(
            data["evidence"]["uploaded_by"],
            "investigator_test",
        )

        link = self.connection.execute(
            """
            SELECT case_id, linked_by
            FROM case_evidence
            WHERE evidence_id = ?
            """,
            (evidence_id,),
        ).fetchone()

        self.assertIsNotNone(link)
        self.assertEqual(link["case_id"], 1)
        self.assertEqual(link["linked_by"], "investigator_test")

    def test_investigator_cannot_upload_without_case(self):
        client = self.authenticated_client(2)

        response = self.upload_file(client)

        self.assertEqual(response.status_code, 403)

    def test_investigator_cannot_upload_to_unassigned_case(self):
        client = self.authenticated_client(2)

        response = self.upload_file(client, case_id=2)

        self.assertEqual(response.status_code, 403)

    def test_investigator_cannot_upload_to_closed_case(self):
        self.set_case_status(1, "CLOSED")

        client = self.authenticated_client(2)

        response = self.upload_file(client, case_id=1)

        self.assertEqual(response.status_code, 403)

    def test_auditor_cannot_upload_evidence(self):
        client = self.authenticated_client(3)

        response = self.upload_file(client, case_id=1)

        self.assertEqual(response.status_code, 403)

    # --------------------------------------------------
    # EVIDENCE VISIBILITY
    # --------------------------------------------------

    def test_admin_can_see_all_evidence(self):
        client = self.authenticated_client(1)

        response = client.get("/api/evidence")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["count"], 3)

    def test_investigator_sees_only_evidence_accessible_through_all_linked_cases(self):
        client = self.authenticated_client(2)

        response = client.get("/api/evidence")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        # Evidence 1 is linked to cases 1 and 2.
        # Investigator belongs only to case 1.
        # Evidence 3 is unlinked and therefore ADMIN-only.
        # Only evidence 2 should be visible.
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["evidence"][0]["id"], 2)

    def test_auditor_sees_only_authorized_evidence(self):
        client = self.authenticated_client(3)

        response = client.get("/api/evidence")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["count"], 1)
        self.assertEqual(data["evidence"][0]["id"], 2)

    # --------------------------------------------------
    # VERIFICATION AND AUDIT ACCESS
    # --------------------------------------------------

    def test_auditor_can_read_authorized_verification_and_audit(self):
        client = self.authenticated_client(3)

        verification_response = client.get(
            "/api/evidence/2/verifications"
        )

        audit_response = client.get(
            "/api/evidence/2/audit"
        )

        self.assertEqual(verification_response.status_code, 200)
        self.assertEqual(audit_response.status_code, 200)

        self.assertEqual(
            verification_response.get_json()["count"],
            1,
        )

        self.assertEqual(
            audit_response.get_json()["count"],
            1,
        )

    def test_investigator_cannot_read_shared_evidence_history(self):
        client = self.authenticated_client(2)

        verification_response = client.get(
            "/api/evidence/1/verifications"
        )

        audit_response = client.get(
            "/api/evidence/1/audit"
        )

        self.assertEqual(verification_response.status_code, 404)
        self.assertEqual(audit_response.status_code, 404)

    def test_investigator_cannot_read_unlinked_evidence_history(self):
        client = self.authenticated_client(2)

        verification_response = client.get(
            "/api/evidence/3/verifications"
        )

        audit_response = client.get(
            "/api/evidence/3/audit"
        )

        self.assertEqual(verification_response.status_code, 404)
        self.assertEqual(audit_response.status_code, 404)

    def test_investigator_cannot_verify_shared_evidence(self):
        client = self.authenticated_client(2)

        response = client.post(
            "/api/evidence/1/verify"
        )

        self.assertEqual(response.status_code, 404)

    def test_auditor_cannot_verify_evidence(self):
        client = self.authenticated_client(3)

        response = client.post(
            "/api/evidence/2/verify"
        )

        self.assertEqual(response.status_code, 403)

    def test_investigator_can_verify_authorized_evidence(self):
        client = self.authenticated_client(2)

        response = client.post(
            "/api/evidence/2/verify"
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertTrue(data["success"])
        self.assertEqual(data["evidence_id"], 2)

        verification = self.connection.execute(
            """
            SELECT actor, integrity
            FROM evidence_verifications
            WHERE evidence_id = 2
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()

        self.assertIsNotNone(verification)
        self.assertEqual(
            verification["actor"],
            "investigator_test",
        )

        audit = self.connection.execute(
            """
            SELECT actor, action
            FROM evidence_audit
            WHERE evidence_id = 2
              AND action = 'INTEGRITY_VERIFICATION'
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()

        self.assertIsNotNone(audit)
        self.assertEqual(audit["actor"], "investigator_test")


if __name__ == "__main__":
    unittest.main()
