
import unittest

import tests.test_case_rbac as case_tests

from ioc.database import initialize_ioc_database
from ioc.routes import normalize_indicator


class IOCIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.connection = None

        case_tests.CaseRBACIntegrationTests.setUp(self)

        try:
            # Initialize IOC tables only in the isolated test database.
            initialize_ioc_database()

        except Exception:
            case_tests.CaseRBACIntegrationTests.tearDown(self)
            raise

    def tearDown(self):
        case_tests.CaseRBACIntegrationTests.tearDown(self)

    # --------------------------------------------------
    # AUTHENTICATED TEST CLIENT
    # --------------------------------------------------

    def authenticated_client(self, user_id):
        return case_tests.CaseRBACIntegrationTests.authenticated_client(
            self,
            user_id
        )

    # --------------------------------------------------
    # IOC CREATION HELPER
    # --------------------------------------------------

    def create_ioc(
        self,
        client,
        case_id=1,
        indicator_type="IP",
        value="192.0.2.10",
        severity="HIGH",
        confidence=85,
        source="UNIT_TEST",
        analyst_notes="Test indicator"
    ):
        return client.post(
            "/api/ioc",
            json={
                "case_id": case_id,
                "indicator_type": indicator_type,
                "value": value,
                "severity": severity,
                "confidence": confidence,
                "source": source,
                "analyst_notes": analyst_notes,
            },
        )

    # --------------------------------------------------
    # TEST 1: IOC DATABASE INITIALIZATION
    # --------------------------------------------------

    def test_ioc_database_initialization_is_idempotent(self):
        initialize_ioc_database()
        initialize_ioc_database()

        result = self.connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'ioc_indicators'
            """
        ).fetchone()

        self.assertIsNotNone(result)

    # --------------------------------------------------
    # TEST 2: IP NORMALIZATION
    # --------------------------------------------------

    def test_ipv4_normalization(self):
        result = normalize_indicator(
            "IP",
            "192.0.2.10"
        )

        self.assertEqual(result, "192.0.2.10")

    def test_ipv6_normalization(self):
        result = normalize_indicator(
            "IP",
            "2001:0DB8:0000:0000:0000:0000:0000:0001"
        )

        self.assertEqual(result, "2001:db8::1")

    # --------------------------------------------------
    # TEST 3: DOMAIN NORMALIZATION
    # --------------------------------------------------

    def test_domain_normalization(self):
        result = normalize_indicator(
            "DOMAIN",
            "Example.COM."
        )

        self.assertEqual(result, "example.com")

    # --------------------------------------------------
    # TEST 4: URL NORMALIZATION
    # --------------------------------------------------

    def test_url_normalization(self):
        result = normalize_indicator(
            "URL",
            "HTTPS://Example.COM/path"
        )

        self.assertEqual(
            result,
            "https://example.com/path"
        )

    # --------------------------------------------------
    # TEST 5: HASH NORMALIZATION
    # --------------------------------------------------

    def test_hash_normalization(self):
        hash_value = "A" * 64

        result = normalize_indicator(
            "SHA256",
            hash_value
        )

        self.assertEqual(result, "a" * 64)

    # --------------------------------------------------
    # TEST 6: INVALID INDICATORS
    # --------------------------------------------------

    def test_invalid_ipv4_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator(
                "IP",
                "999.999.999.999"
            )

    def test_invalid_domain_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator(
                "DOMAIN",
                "invalid_domain"
            )

    def test_invalid_url_scheme_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator(
                "URL",
                "ftp://example.com/file"
            )

    def test_invalid_hash_length_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator(
                "MD5",
                "123456"
            )

    # --------------------------------------------------
    # TEST 7: ADMIN CAN CREATE IOC
    # --------------------------------------------------

    def test_admin_can_create_ioc(self):
        client = self.authenticated_client(1)

        response = self.create_ioc(client)

        self.assertEqual(response.status_code, 201)

        data = response.get_json()

        self.assertTrue(data["success"])
        self.assertEqual(
            data["indicator"]["indicator_type"],
            "IP"
        )
        self.assertEqual(
            data["indicator"]["status"],
            "NEW"
        )

    # --------------------------------------------------
    # TEST 8: INVESTIGATOR CAN CREATE IOC IN ASSIGNED CASE
    # --------------------------------------------------

    def test_investigator_can_create_ioc_in_assigned_case(self):
        client = self.authenticated_client(2)

        response = self.create_ioc(
            client,
            case_id=1,
            value="192.0.2.20"
        )

        self.assertEqual(response.status_code, 201)

    # --------------------------------------------------
    # TEST 9: INVESTIGATOR CANNOT CREATE IOC IN UNASSIGNED CASE
    # --------------------------------------------------

    def test_investigator_cannot_create_ioc_in_unassigned_case(self):
        client = self.authenticated_client(2)

        response = self.create_ioc(
            client,
            case_id=2,
            value="192.0.2.21"
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 10: AUDITOR CANNOT CREATE IOC
    # --------------------------------------------------

    def test_auditor_cannot_create_ioc(self):
        client = self.authenticated_client(3)

        response = self.create_ioc(client)

        self.assertEqual(response.status_code, 403)

    # --------------------------------------------------
    # TEST 11: OUTSIDER CANNOT CREATE IOC
    # --------------------------------------------------

    def test_outsider_cannot_create_ioc(self):
        client = self.authenticated_client(4)

        response = self.create_ioc(client)

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 12: DUPLICATE IOC PREVENTION
    # --------------------------------------------------

    def test_duplicate_normalized_domain_is_rejected(self):
        client = self.authenticated_client(1)

        first_response = self.create_ioc(
            client,
            indicator_type="DOMAIN",
            value="Example.COM."
        )

        second_response = self.create_ioc(
            client,
            indicator_type="DOMAIN",
            value="example.com"
        )

        self.assertEqual(first_response.status_code, 201)
        self.assertEqual(second_response.status_code, 409)

    # --------------------------------------------------
    # TEST 13: ADMIN CAN VIEW ALL IOC RECORDS
    # --------------------------------------------------

    def test_admin_can_view_iocs_from_all_cases(self):
        client = self.authenticated_client(1)

        first_response = self.create_ioc(
            client,
            case_id=1,
            value="192.0.2.30"
        )

        second_response = self.create_ioc(
            client,
            case_id=2,
            value="192.0.2.31"
        )

        self.assertEqual(first_response.status_code, 201)
        self.assertEqual(second_response.status_code, 201)

        response = client.get("/api/ioc")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["count"], 2)

    # --------------------------------------------------
    # TEST 14: INVESTIGATOR CASE VISIBILITY
    # --------------------------------------------------

    def test_investigator_sees_only_assigned_case_iocs(self):
        admin_client = self.authenticated_client(1)

        self.assertEqual(
            self.create_ioc(
                admin_client,
                case_id=1,
                value="192.0.2.40"
            ).status_code,
            201
        )

        self.assertEqual(
            self.create_ioc(
                admin_client,
                case_id=2,
                value="192.0.2.41"
            ).status_code,
            201
        )

        investigator_client = self.authenticated_client(2)

        response = investigator_client.get("/api/ioc")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["count"], 1)

        self.assertEqual(
            response.get_json()["indicators"][0]["case_id"],
            1
        )

    # --------------------------------------------------
    # TEST 15: AUDITOR READ ACCESS
    # --------------------------------------------------

    def test_auditor_can_read_assigned_case_iocs(self):
        admin_client = self.authenticated_client(1)

        create_response = self.create_ioc(
            admin_client,
            case_id=1,
            value="192.0.2.50"
        )

        self.assertEqual(create_response.status_code, 201)

        auditor_client = self.authenticated_client(3)

        response = auditor_client.get(
            "/api/ioc?case_id=1"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["count"], 1)

    # --------------------------------------------------
    # TEST 16: AUDITOR CANNOT READ UNASSIGNED CASE
    # --------------------------------------------------

    def test_auditor_cannot_read_unassigned_case_iocs(self):
        auditor_client = self.authenticated_client(3)

        response = auditor_client.get(
            "/api/ioc?case_id=2"
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 17: INVESTIGATOR CANNOT READ UNASSIGNED CASE
    # --------------------------------------------------

    def test_investigator_cannot_read_unassigned_case_iocs(self):
        investigator_client = self.authenticated_client(2)

        response = investigator_client.get(
            "/api/ioc?case_id=2"
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 18: ADMIN CAN UPDATE IOC
    # --------------------------------------------------

    def test_admin_can_update_ioc(self):
        client = self.authenticated_client(1)

        create_response = self.create_ioc(client)

        self.assertEqual(create_response.status_code, 201)

        ioc_id = create_response.get_json()["indicator"]["id"]

        update_response = client.patch(
            f"/api/ioc/{ioc_id}",
            json={
                "status": "INVESTIGATING",
                "severity": "CRITICAL",
                "confidence": 95,
                "analyst_notes": "Investigation started",
            },
        )

        self.assertEqual(update_response.status_code, 200)

        updated = update_response.get_json()["indicator"]

        self.assertEqual(updated["status"], "INVESTIGATING")
        self.assertEqual(updated["severity"], "CRITICAL")
        self.assertEqual(updated["confidence"], 95)

    # --------------------------------------------------
    # TEST 19: INVESTIGATOR CAN UPDATE ASSIGNED CASE IOC
    # --------------------------------------------------

    def test_investigator_can_update_assigned_case_ioc(self):
        admin_client = self.authenticated_client(1)

        create_response = self.create_ioc(admin_client)

        self.assertEqual(create_response.status_code, 201)

        ioc_id = create_response.get_json()["indicator"]["id"]

        investigator_client = self.authenticated_client(2)

        response = investigator_client.patch(
            f"/api/ioc/{ioc_id}",
            json={"status": "INVESTIGATING"},
        )

        self.assertEqual(response.status_code, 200)

    # --------------------------------------------------
    # TEST 20: AUDITOR CANNOT UPDATE IOC
    # --------------------------------------------------

    def test_auditor_cannot_update_ioc(self):
        admin_client = self.authenticated_client(1)

        create_response = self.create_ioc(admin_client)

        self.assertEqual(create_response.status_code, 201)

        ioc_id = create_response.get_json()["indicator"]["id"]

        auditor_client = self.authenticated_client(3)

        response = auditor_client.patch(
            f"/api/ioc/{ioc_id}",
            json={"status": "BENIGN"},
        )

        self.assertEqual(response.status_code, 403)

    # --------------------------------------------------
    # TEST 21: OUTSIDER CANNOT UPDATE IOC
    # --------------------------------------------------

    def test_outsider_cannot_update_ioc(self):
        admin_client = self.authenticated_client(1)

        create_response = self.create_ioc(admin_client)

        self.assertEqual(create_response.status_code, 201)

        ioc_id = create_response.get_json()["indicator"]["id"]

        outsider_client = self.authenticated_client(4)

        response = outsider_client.patch(
            f"/api/ioc/{ioc_id}",
            json={"status": "BENIGN"},
        )

        self.assertEqual(response.status_code, 404)

    # --------------------------------------------------
    # TEST 22: IOC CREATION AUDIT RECORD
    # --------------------------------------------------

    def test_ioc_creation_creates_case_activity_record(self):
        client = self.authenticated_client(1)

        response = self.create_ioc(client)

        self.assertEqual(response.status_code, 201)

        ioc_id = response.get_json()["indicator"]["id"]

        activity = self.connection.execute(
            """
            SELECT action, actor, details
            FROM case_activity
            WHERE action = 'IOC_CREATED'
            """
        ).fetchone()

        self.assertIsNotNone(activity)
        self.assertEqual(activity["actor"], "admin_test")
        self.assertIn(str(ioc_id), activity["details"])

    # --------------------------------------------------
    # TEST 23: IOC UPDATE AUDIT RECORD
    # --------------------------------------------------

    def test_ioc_update_creates_case_activity_record(self):
        client = self.authenticated_client(1)

        create_response = self.create_ioc(client)

        self.assertEqual(create_response.status_code, 201)

        ioc_id = create_response.get_json()["indicator"]["id"]

        update_response = client.patch(
            f"/api/ioc/{ioc_id}",
            json={"status": "RESOLVED"},
        )

        self.assertEqual(update_response.status_code, 200)

        activity = self.connection.execute(
            """
            SELECT action, actor, details
            FROM case_activity
            WHERE action = 'IOC_UPDATED'
            """
        ).fetchone()

        self.assertIsNotNone(activity)
        self.assertEqual(activity["actor"], "admin_test")
        self.assertIn(str(ioc_id), activity["details"])

    # --------------------------------------------------
    # TEST 24: INVALID CONFIDENCE IS REJECTED
    # --------------------------------------------------

    def test_invalid_confidence_is_rejected(self):
        client = self.authenticated_client(1)

        response = self.create_ioc(
            client,
            confidence=101
        )

        self.assertEqual(response.status_code, 400)

    # --------------------------------------------------
    # TEST 25: INVALID UPDATE FIELD IS REJECTED
    # --------------------------------------------------

    def test_unsupported_update_field_is_rejected(self):
        client = self.authenticated_client(1)

        create_response = self.create_ioc(client)

        self.assertEqual(create_response.status_code, 201)

        ioc_id = create_response.get_json()["indicator"]["id"]

        response = client.patch(
            f"/api/ioc/{ioc_id}",
            json={"value": "198.51.100.1"},
        )

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
