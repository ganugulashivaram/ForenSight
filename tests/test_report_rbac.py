
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import tests.test_case_rbac as case_tests
import forensic_reports.routes as report_routes


class ReportRBACIntegrationTests(unittest.TestCase):

    def setUp(self):
        case_tests.CaseRBACIntegrationTests.setUp(self)

        self.temp_directory = tempfile.TemporaryDirectory()
        self.report_directory_patcher = patch.object(
            report_routes,
            "REPORT_DIRECTORY",
            self.temp_directory.name,
        )
        self.report_directory_patcher.start()

        try:
            self.create_report_table()
            self.seed_reports()
        except Exception:
            self.report_directory_patcher.stop()
            self.temp_directory.cleanup()
            case_tests.CaseRBACIntegrationTests.tearDown(self)
            raise

    def tearDown(self):
        try:
            self.report_directory_patcher.stop()
            self.temp_directory.cleanup()
        finally:
            case_tests.CaseRBACIntegrationTests.tearDown(self)

    def authenticated_client(self, user_id):
        return case_tests.CaseRBACIntegrationTests.authenticated_client(
            self,
            user_id,
        )

    def create_report_table(self):
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS forensic_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_number TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                report_type TEXT NOT NULL
                    CHECK (
                        report_type IN (
                            'CASE_SUMMARY',
                            'EVIDENCE_SUMMARY',
                            'FULL_FORENSIC'
                        )
                    ),
                case_id INTEGER,
                file_path TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                content_snapshot TEXT NOT NULL,
                generated_by TEXT NOT NULL DEFAULT 'SYSTEM',
                generated_at TEXT NOT NULL,
                FOREIGN KEY (case_id)
                    REFERENCES cases(id) ON DELETE RESTRICT
            )
            """
        )
        self.connection.commit()

    def insert_report(
        self,
        report_number,
        case_id,
        evidence_ids,
        file_path=None,
        content_snapshot=None,
    ):
        timestamp = "2026-12-16T00:00:00+00:00"

        if content_snapshot is None:
            content_snapshot = {
                "report_number": report_number,
                "title": f"Test report {report_number}",
                "report_type": "CASE_SUMMARY",
                "case_id": case_id,
                "evidence_ids": evidence_ids,
                "generated_at": timestamp,
                "generated_by": "admin_test",
            }

        if file_path is None:
            file_path = os.path.join(
                self.temp_directory.name,
                f"{report_number}.pdf",
            )

        pdf_content = b"ForenSight test PDF content"
        pdf_hash = hashlib.sha256(pdf_content).hexdigest()

        with open(file_path, "wb") as report_file:
            report_file.write(pdf_content)

        cursor = self.connection.execute(
            """
            INSERT INTO forensic_reports (
                report_number,
                title,
                report_type,
                case_id,
                file_path,
                sha256_hash,
                content_snapshot,
                generated_by,
                generated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_number,
                f"Test report {report_number}",
                "CASE_SUMMARY" if case_id else "EVIDENCE_SUMMARY",
                case_id,
                file_path,
                pdf_hash,
                json.dumps(content_snapshot),
                "admin_test",
                timestamp,
            ),
        )

        self.connection.commit()
        return cursor.lastrowid

    def seed_reports(self):
        # Evidence 2 belongs only to case 1 and is accessible
        # to the investigator and auditor in the base fixture.
        self.authorized_report_id = self.insert_report(
            "FSR-TEST-AUTHORIZED",
            1,
            [2],
        )

        # Evidence 1 is shared with case 2. The non-admin users
        # are not members of case 2.
        self.restricted_report_id = self.insert_report(
            "FSR-TEST-RESTRICTED",
            2,
            [1],
        )

        # Unlinked evidence is ADMIN-only.
        self.unlinked_report_id = self.insert_report(
            "FSR-TEST-UNLINKED",
            None,
            [3],
        )

    def test_admin_can_create_evidence_report(self):
        client = self.authenticated_client(1)

        with patch.object(
            report_routes,
            "generate_report",
            return_value={
                "success": True,
                "report_id": 100,
                "report_number": "FSR-TEST-CREATED",
                "generated_by": "admin_test",
            },
        ) as generator:
            response = client.post(
                "/api/reports",
                json={
                    "report_type": "EVIDENCE_SUMMARY",
                    "title": "Admin evidence report",
                    "evidence_id": 3,
                },
            )

        self.assertEqual(response.status_code, 201)
        generator.assert_called_once()

        self.assertEqual(
            generator.call_args.kwargs["generated_by"],
            "admin_test",
        )

    def test_investigator_can_create_authorized_evidence_report(self):
        client = self.authenticated_client(2)

        with patch.object(
            report_routes,
            "generate_report",
            return_value={
                "success": True,
                "report_id": 101,
                "report_number": "FSR-TEST-INVESTIGATOR",
            },
        ) as generator:
            response = client.post(
                "/api/reports",
                json={
                    "report_type": "EVIDENCE_SUMMARY",
                    "title": "Investigator evidence report",
                    "evidence_id": 2,
                },
            )

        self.assertEqual(response.status_code, 201)
        generator.assert_called_once()

        self.assertEqual(
            generator.call_args.kwargs["generated_by"],
            "investigator_test",
        )

    def test_auditor_cannot_create_report(self):
        client = self.authenticated_client(3)

        with patch.object(
            report_routes,
            "generate_report",
        ) as generator:
            response = client.post(
                "/api/reports",
                json={
                    "report_type": "EVIDENCE_SUMMARY",
                    "title": "Auditor report",
                    "evidence_id": 2,
                },
            )

        self.assertEqual(response.status_code, 403)
        generator.assert_not_called()

    def test_investigator_cannot_create_report_for_shared_evidence(self):
        client = self.authenticated_client(2)

        with patch.object(
            report_routes,
            "generate_report",
        ) as generator:
            response = client.post(
                "/api/reports",
                json={
                    "report_type": "EVIDENCE_SUMMARY",
                    "title": "Shared evidence report",
                    "evidence_id": 1,
                },
            )

        self.assertEqual(response.status_code, 404)
        generator.assert_not_called()

    def test_investigator_cannot_create_report_for_unlinked_evidence(self):
        client = self.authenticated_client(2)

        with patch.object(
            report_routes,
            "generate_report",
        ) as generator:
            response = client.post(
                "/api/reports",
                json={
                    "report_type": "EVIDENCE_SUMMARY",
                    "title": "Unlinked evidence report",
                    "evidence_id": 3,
                },
            )

        self.assertEqual(response.status_code, 404)
        generator.assert_not_called()

    def test_investigator_cannot_create_report_for_unassigned_case(self):
        client = self.authenticated_client(2)

        with patch.object(
            report_routes,
            "generate_report",
        ) as generator:
            response = client.post(
                "/api/reports",
                json={
                    "report_type": "FULL_FORENSIC",
                    "title": "Restricted case report",
                    "case_id": 2,
                },
            )

        self.assertEqual(response.status_code, 404)
        generator.assert_not_called()

    def test_full_forensic_report_requires_case_id(self):
        client = self.authenticated_client(1)

        response = client.post(
            "/api/reports",
            json={
                "report_type": "FULL_FORENSIC",
                "title": "Missing case report",
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_admin_can_see_all_reports(self):
        client = self.authenticated_client(1)

        response = client.get("/api/reports")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["count"], 3)

        report_ids = {
            report["id"] for report in data["reports"]
        }

        self.assertEqual(
            report_ids,
            {
                self.authorized_report_id,
                self.restricted_report_id,
                self.unlinked_report_id,
            },
        )

    def test_investigator_sees_only_authorized_reports(self):
        client = self.authenticated_client(2)

        response = client.get("/api/reports")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        report_ids = {
            report["id"] for report in data["reports"]
        }

        self.assertEqual(
            report_ids,
            {self.authorized_report_id},
        )

    def test_auditor_sees_only_authorized_reports(self):
        client = self.authenticated_client(3)

        response = client.get("/api/reports")

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        report_ids = {
            report["id"] for report in data["reports"]
        }

        self.assertEqual(
            report_ids,
            {self.authorized_report_id},
        )

    def test_investigator_can_view_authorized_report_details(self):
        client = self.authenticated_client(2)

        response = client.get(
            f"/api/reports/{self.authorized_report_id}"
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertTrue(data["success"])
        self.assertEqual(
            data["report"]["id"],
            self.authorized_report_id,
        )

    def test_investigator_cannot_view_restricted_report_details(self):
        client = self.authenticated_client(2)

        response = client.get(
            f"/api/reports/{self.restricted_report_id}"
        )

        self.assertEqual(response.status_code, 404)

    def test_auditor_cannot_view_unlinked_report_details(self):
        client = self.authenticated_client(3)

        response = client.get(
            f"/api/reports/{self.unlinked_report_id}"
        )

        self.assertEqual(response.status_code, 404)

    def test_investigator_can_download_authorized_report(self):
        client = self.authenticated_client(2)

        response = client.get(
            f"/api/reports/{self.authorized_report_id}/download"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.mimetype,
            "application/pdf",
        )

    def test_investigator_cannot_download_restricted_report(self):
        client = self.authenticated_client(2)

        response = client.get(
            f"/api/reports/{self.restricted_report_id}/download"
        )

        self.assertEqual(response.status_code, 404)

    def test_auditor_can_verify_authorized_report(self):
        client = self.authenticated_client(3)

        response = client.get(
            f"/api/reports/{self.authorized_report_id}/verify"
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["integrity"], "VERIFIED")

    def test_report_verification_detects_modified_pdf(self):
        client = self.authenticated_client(2)

        report_path = os.path.join(
            self.temp_directory.name,
            "modified.pdf",
        )

        report_id = self.insert_report(
            "FSR-TEST-MODIFIED",
            1,
            [2],
            file_path=report_path,
        )

        with open(report_path, "wb") as report_file:
            report_file.write(b"Modified PDF content")

        response = client.get(
            f"/api/reports/{report_id}/verify"
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["integrity"], "COMPROMISED")

    def test_report_download_rejects_path_traversal(self):
        client = self.authenticated_client(2)

        outside_path = os.path.join(
            os.path.dirname(self.temp_directory.name),
            "outside_report_test.pdf",
        )

        with open(outside_path, "wb") as report_file:
            report_file.write(b"Outside test PDF")

        try:
            report_id = self.insert_report(
                "FSR-TEST-OUTSIDE",
                1,
                [2],
                file_path=outside_path,
            )

            response = client.get(
                f"/api/reports/{report_id}/download"
            )

            self.assertEqual(response.status_code, 404)

        finally:
            if os.path.exists(outside_path):
                os.remove(outside_path)

    def test_invalid_report_id_returns_404(self):
        client = self.authenticated_client(2)

        response = client.get("/api/reports/999999")

        self.assertEqual(response.status_code, 404)

    def test_report_with_malformed_snapshot_is_hidden_from_non_admin(self):
        client = self.authenticated_client(2)

        cursor = self.connection.execute(
            """
            INSERT INTO forensic_reports (
                report_number,
                title,
                report_type,
                case_id,
                file_path,
                sha256_hash,
                content_snapshot,
                generated_by,
                generated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "FSR-TEST-MALFORMED",
                "Malformed snapshot",
                "CASE_SUMMARY",
                1,
                os.path.join(
                    self.temp_directory.name,
                    "malformed.pdf",
                ),
                "a" * 64,
                "{invalid-json",
                "admin_test",
                "2026-12-16T00:00:00+00:00",
            ),
        )

        self.connection.commit()
        malformed_id = cursor.lastrowid

        response = client.get(
            f"/api/reports/{malformed_id}"
        )

        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
