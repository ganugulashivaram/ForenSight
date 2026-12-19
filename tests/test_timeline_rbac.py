
import unittest

import tests.test_case_rbac as case_tests
import tests.test_analysis_rbac as analysis_tests


class TimelineRBACIntegrationTests(unittest.TestCase):

    def setUp(self):
        case_tests.CaseRBACIntegrationTests.setUp(self)

        try:
            analysis_tests.AnalysisRBACIntegrationTests.create_analysis_tables(
                self
            )
            analysis_tests.AnalysisRBACIntegrationTests.clear_analysis_records(
                self
            )
            analysis_tests.AnalysisRBACIntegrationTests.seed_analysis_records(
                self
            )
            self.create_timeline_tables()
            self.seed_timeline_records()

        except Exception:
            case_tests.CaseRBACIntegrationTests.tearDown(self)
            raise

    def tearDown(self):
        try:
            self.connection.execute("DELETE FROM evidence_audit")
            self.connection.commit()
        finally:
            case_tests.CaseRBACIntegrationTests.tearDown(self)

    def authenticated_client(self, user_id):
        from run import app
        from auth import login_manager

        client = app.test_client()

        # Generate the session identifier using the same request
        # environment that the test client will use.
        with app.test_request_context(
            "/",
            environ_base=client.environ_base
        ):
            identifier = login_manager._session_identifier_generator()

        with client.session_transaction() as session:
            session["_user_id"] = str(user_id)
            session["_fresh"] = True
            session["_id"] = identifier

        return client

    def create_timeline_tables(self):
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS evidence_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                integrity TEXT NOT NULL,
                original_hash TEXT,
                current_hash TEXT,
                message TEXT NOT NULL,
                verified_at TEXT NOT NULL
            );
            """
        )
        self.connection.commit()

    def seed_timeline_records(self):
        timestamp = "2026-12-15T00:00:00+00:00"

        self.connection.execute(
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
            VALUES (2, 'investigator_test', 'VERIFIED',
                    ?, ?, 'Test integrity verification', ?)
            """,
            ("b" * 64, "b" * 64, timestamp),
        )

        self.connection.execute(
            """
            INSERT INTO evidence_audit (
                evidence_id,
                action,
                actor,
                details,
                created_at
            )
            VALUES (
                2,
                'TEST_AUDIT',
                'investigator_test',
                'Timeline RBAC test audit record',
                ?
            )
            """,
            (timestamp,),
        )

        self.connection.commit()

    def get_timeline(self, client, **params):
        return client.get("/api/timeline", query_string=params)

    def assert_successful_timeline(self, response):
        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertTrue(data["success"])
        self.assertIn("count", data)
        self.assertIn("filters", data)
        self.assertIn("timeline", data)

        return data["timeline"]

    # --------------------------------------------------
    # TEST 1: ADMIN CAN SEE ALL EVIDENCE TIMELINE EVENTS
    # --------------------------------------------------

    def test_admin_can_see_all_evidence_timeline_events(self):
        client = self.authenticated_client(1)

        events = self.assert_successful_timeline(
            self.get_timeline(client)
        )

        evidence_ids = {
            event["evidence_id"]
            for event in events
        }

        self.assertEqual(evidence_ids, {1, 2, 3})

    # --------------------------------------------------
    # TEST 2: INVESTIGATOR SEES ONLY AUTHORIZED EVIDENCE
    # --------------------------------------------------

    def test_investigator_sees_only_authorized_evidence_events(self):
        client = self.authenticated_client(2)

        events = self.assert_successful_timeline(
            self.get_timeline(client)
        )

        evidence_ids = {
            event["evidence_id"]
            for event in events
        }

        self.assertEqual(evidence_ids, {2})

    # --------------------------------------------------
    # TEST 3: AUDITOR SEES ONLY AUTHORIZED EVIDENCE
    # --------------------------------------------------

    def test_auditor_sees_only_authorized_evidence_events(self):
        client = self.authenticated_client(3)

        events = self.assert_successful_timeline(
            self.get_timeline(client)
        )

        evidence_ids = {
            event["evidence_id"]
            for event in events
        }

        self.assertEqual(evidence_ids, {2})

    # --------------------------------------------------
    # TEST 4: SHARED EVIDENCE IS NOT VISIBLE TO INVESTIGATOR
    # --------------------------------------------------

    def test_investigator_cannot_view_shared_evidence_timeline(self):
        client = self.authenticated_client(2)

        response = self.get_timeline(
            client,
            evidence_id=1
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 5: SHARED EVIDENCE IS NOT VISIBLE TO AUDITOR
    # --------------------------------------------------

    def test_auditor_cannot_view_shared_evidence_timeline(self):
        client = self.authenticated_client(3)

        response = self.get_timeline(
            client,
            evidence_id=1
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 6: UNLINKED EVIDENCE IS ADMIN ONLY
    # --------------------------------------------------

    def test_investigator_cannot_view_unlinked_evidence_timeline(self):
        client = self.authenticated_client(2)

        response = self.get_timeline(
            client,
            evidence_id=3
        )

        self.assertEqual(response.status_code, 404)

    def test_auditor_cannot_view_unlinked_evidence_timeline(self):
        client = self.authenticated_client(3)

        response = self.get_timeline(
            client,
            evidence_id=3
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 7: AUTHORIZED EVIDENCE DETAIL IS AVAILABLE
    # --------------------------------------------------

    def test_investigator_can_view_authorized_evidence_timeline(self):
        client = self.authenticated_client(2)

        events = self.assert_successful_timeline(
            self.get_timeline(
                client,
                evidence_id=2
            )
        )

        self.assertGreater(len(events), 0)

        self.assertTrue(
            all(event["evidence_id"] == 2 for event in events)
        )

    def test_auditor_can_view_authorized_evidence_timeline(self):
        client = self.authenticated_client(3)

        events = self.assert_successful_timeline(
            self.get_timeline(
                client,
                evidence_id=2
            )
        )

        self.assertGreater(len(events), 0)

        self.assertTrue(
            all(event["evidence_id"] == 2 for event in events)
        )

    # --------------------------------------------------
    # TEST 8: EVENT TYPE FILTER
    # --------------------------------------------------

    def test_investigator_event_type_filter(self):
        client = self.authenticated_client(2)

        events = self.assert_successful_timeline(
            self.get_timeline(
                client,
                event_type="EVIDENCE"
            )
        )

        self.assertGreater(len(events), 0)

        self.assertTrue(
            all(event["event_type"] == "EVIDENCE" for event in events)
        )

        self.assertTrue(
            all(event["evidence_id"] == 2 for event in events)
        )

    # --------------------------------------------------
    # TEST 9: LIMIT IS APPLIED AFTER ACCESS FILTERING
    # --------------------------------------------------

    def test_investigator_limit_does_not_expose_other_evidence(self):
        client = self.authenticated_client(2)

        events = self.assert_successful_timeline(
            self.get_timeline(
                client,
                limit=1
            )
        )

        self.assertLessEqual(len(events), 1)

        self.assertTrue(
            all(event["evidence_id"] == 2 for event in events)
        )

    # --------------------------------------------------
    # TEST 10: INVALID EVIDENCE ID
    # --------------------------------------------------

    def test_invalid_evidence_id_returns_bad_request(self):
        client = self.authenticated_client(1)

        for invalid_id in ("abc", "0", "-1"):
            with self.subTest(evidence_id=invalid_id):
                response = self.get_timeline(
                    client,
                    evidence_id=invalid_id
                )

                self.assertEqual(response.status_code, 400)

    # --------------------------------------------------
    # TEST 11: INVALID EVENT TYPE
    # --------------------------------------------------

    def test_invalid_event_type_returns_bad_request(self):
        client = self.authenticated_client(1)

        response = self.get_timeline(
            client,
            event_type="INVALID_EVENT"
        )

        self.assertEqual(response.status_code, 400)

    # --------------------------------------------------
    # TEST 12: INVALID LIMIT
    # --------------------------------------------------

    def test_invalid_limit_returns_bad_request(self):
        client = self.authenticated_client(1)

        for invalid_limit in ("0", "1001", "abc"):
            with self.subTest(limit=invalid_limit):
                response = self.get_timeline(
                    client,
                    limit=invalid_limit
                )

                self.assertEqual(response.status_code, 400)

    # --------------------------------------------------
    # TEST 13: UNAUTHENTICATED USER
    # --------------------------------------------------

    def test_unauthenticated_user_cannot_access_timeline(self):
        from run import app

        client = app.test_client()

        response = client.get("/api/timeline")

        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
