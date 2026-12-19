
import json
import unittest

import tests.test_case_rbac as case_tests
from threat_detection import engine


class ThreatDetectionEngineTests(unittest.TestCase):

    def setUp(self):
        self.connection = None

        case_tests.CaseRBACIntegrationTests.setUp(self)

        try:
            self.create_detection_tables()
        except Exception:
            case_tests.CaseRBACIntegrationTests.tearDown(self)
            raise

    def tearDown(self):
        case_tests.CaseRBACIntegrationTests.tearDown(self)

    def create_detection_tables(self):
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

            CREATE TABLE IF NOT EXISTS memory_analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                plugin TEXT NOT NULL,
                status TEXT NOT NULL,
                output TEXT,
                error TEXT,
                return_code INTEGER,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                started_at TEXT NOT NULL,
                completed_at TEXT,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT
            );

            CREATE TABLE IF NOT EXISTS event_log_analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                total_events INTEGER NOT NULL DEFAULT 0,
                skipped_events INTEGER NOT NULL DEFAULT 0,
                recognized_events INTEGER NOT NULL DEFAULT 0,
                failed_logon_count INTEGER NOT NULL DEFAULT 0,
                successful_logon_count INTEGER NOT NULL DEFAULT 0,
                process_creation_count INTEGER NOT NULL DEFAULT 0,
                event_counts TEXT,
                analysis_results TEXT,
                error TEXT,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                started_at TEXT NOT NULL,
                completed_at TEXT,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT
            );

            CREATE TABLE IF NOT EXISTS network_analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                total_packets INTEGER NOT NULL DEFAULT 0,
                ipv4_packets INTEGER NOT NULL DEFAULT 0,
                ipv6_packets INTEGER NOT NULL DEFAULT 0,
                tcp_packets INTEGER NOT NULL DEFAULT 0,
                udp_packets INTEGER NOT NULL DEFAULT 0,
                dns_packets INTEGER NOT NULL DEFAULT 0,
                source_ips TEXT,
                destination_ips TEXT,
                protocol_counts TEXT,
                findings TEXT,
                error TEXT,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                started_at TEXT NOT NULL,
                completed_at TEXT,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT
            );

            CREATE TABLE IF NOT EXISTS threat_detections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                source_type TEXT NOT NULL,
                source_analysis_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT,
                UNIQUE (
                    source_type,
                    source_analysis_id,
                    rule_id
                )
            );
            """
        )
        self.connection.commit()

    def insert_network_analysis(self, evidence_id, findings):
        cursor = self.connection.execute(
            """
            INSERT INTO network_analyses (
                evidence_id,
                status,
                findings,
                started_at,
                completed_at
            )
            VALUES (?, 'COMPLETED', ?, ?, ?)
            """,
            (
                evidence_id,
                json.dumps(findings),
                "2026-12-16T10:00:00+00:00",
                "2026-12-16T10:01:00+00:00",
            ),
        )
        self.connection.commit()
        return cursor.lastrowid

    def insert_event_log_analysis(
        self,
        evidence_id,
        failed_count,
        failed_logons=None,
    ):
        results = {
            "failed_logons": failed_logons or []
        }

        cursor = self.connection.execute(
            """
            INSERT INTO event_log_analyses (
                evidence_id,
                status,
                failed_logon_count,
                analysis_results,
                started_at,
                completed_at
            )
            VALUES (?, 'COMPLETED', ?, ?, ?, ?)
            """,
            (
                evidence_id,
                failed_count,
                json.dumps(results),
                "2026-12-16T10:00:00+00:00",
                "2026-12-16T10:01:00+00:00",
            ),
        )
        self.connection.commit()
        return cursor.lastrowid

    def insert_memory_analysis(self, evidence_id, output):
        cursor = self.connection.execute(
            """
            INSERT INTO memory_analyses (
                evidence_id,
                plugin,
                status,
                output,
                started_at,
                completed_at
            )
            VALUES (
                ?, 'windows.malfind.Malfind',
                'COMPLETED', ?, ?, ?
            )
            """,
            (
                evidence_id,
                output,
                "2026-12-16T10:00:00+00:00",
                "2026-12-16T10:01:00+00:00",
            ),
        )
        self.connection.commit()
        return cursor.lastrowid

    def test_network_findings_create_detection(self):
        self.insert_network_analysis(
            2,
            [
                {
                    "type": "SUSPICIOUS_PORT",
                    "severity": "HIGH",
                    "description": "Unexpected connection to port 4444",
                },
                {
                    "type": "SUSPICIOUS_PORT",
                    "severity": "MEDIUM",
                    "description": "Additional suspicious port activity",
                },
            ],
        )

        result = engine.run_detection(
            evidence_id=2,
            actor="investigator_test",
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 1)

        detection = self.connection.execute(
            """
            SELECT *
            FROM threat_detections
            WHERE evidence_id = 2
              AND rule_id = 'NETWORK_SUSPICIOUS_PORT'
            """
        ).fetchone()

        self.assertIsNotNone(detection)
        self.assertEqual(detection["source_type"], "NETWORK")
        self.assertEqual(detection["severity"], "HIGH")
        self.assertEqual(detection["status"], "OPEN")
        self.assertIn("2 finding(s)", detection["description"])

    def test_four_failed_logons_do_not_trigger_detection(self):
        self.insert_event_log_analysis(
            evidence_id=2,
            failed_count=4,
        )

        result = engine.run_detection(evidence_id=2)

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 0)

        count = self.connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM threat_detections
            WHERE evidence_id = 2
              AND rule_id = 'WINDOWS_REPEATED_FAILED_LOGONS'
            """
        ).fetchone()["total"]

        self.assertEqual(count, 0)

    def test_five_failed_logons_trigger_detection(self):
        failed_logons = [
            {
                "event_data": {
                    "IpAddress": "192.168.1.50"
                }
            }
            for _ in range(5)
        ]

        self.insert_event_log_analysis(
            evidence_id=2,
            failed_count=5,
            failed_logons=failed_logons,
        )

        result = engine.run_detection(
            evidence_id=2,
            actor="investigator_test",
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 1)

        detection = self.connection.execute(
            """
            SELECT *
            FROM threat_detections
            WHERE evidence_id = 2
              AND rule_id = 'WINDOWS_REPEATED_FAILED_LOGONS'
            """
        ).fetchone()

        self.assertIsNotNone(detection)
        self.assertEqual(detection["source_type"], "EVENT_LOG")
        self.assertIn("5 failed logons", detection["description"])
        self.assertIn("192.168.1.50", detection["description"])

    def test_memory_executable_writable_region_creates_detection(self):
        output = (
            "1234 explorer.exe 0x1000 0x2000 VadS "
            "PAGE_EXECUTE_READWRITE"
        )

        self.insert_memory_analysis(2, output)

        result = engine.run_detection(
            evidence_id=2,
            actor="investigator_test",
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 1)

        detection = self.connection.execute(
            """
            SELECT *
            FROM threat_detections
            WHERE evidence_id = 2
              AND rule_id = 'MEMORY_EXECUTE_READWRITE_REGION'
            """
        ).fetchone()

        self.assertIsNotNone(detection)
        self.assertEqual(detection["source_type"], "MEMORY")
        self.assertIn("explorer.exe", detection["description"])
        self.assertIn(
            "PAGE_EXECUTE_READWRITE",
            detection["description"],
        )

    def test_repeated_execution_does_not_create_duplicates(self):
        self.insert_network_analysis(
            2,
            [
                {
                    "type": "SUSPICIOUS_PORT",
                    "severity": "HIGH",
                    "description": "Suspicious port activity",
                }
            ],
        )

        first_result = engine.run_detection(evidence_id=2)
        second_result = engine.run_detection(evidence_id=2)

        self.assertTrue(first_result["success"])
        self.assertTrue(second_result["success"])

        self.assertEqual(first_result["new_detections"], 1)
        self.assertEqual(second_result["new_detections"], 0)

        count = self.connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM threat_detections
            WHERE evidence_id = 2
              AND rule_id = 'NETWORK_SUSPICIOUS_PORT'
            """
        ).fetchone()["total"]

        self.assertEqual(count, 1)

    def test_evidence_filter_limits_detection_to_requested_evidence(self):
        for evidence_id in (1, 2, 3):
            self.insert_network_analysis(
                evidence_id,
                [
                    {
                        "type": "SUSPICIOUS_PORT",
                        "severity": "MEDIUM",
                        "description": (
                            f"Finding for evidence {evidence_id}"
                        ),
                    }
                ],
            )

        result = engine.run_detection(evidence_id=2)

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 1)

        rows = self.connection.execute(
            """
            SELECT evidence_id
            FROM threat_detections
            """
        ).fetchall()

        detected_evidence_ids = {
            row["evidence_id"] for row in rows
        }

        self.assertEqual(detected_evidence_ids, {2})

    def test_detection_audit_records_authenticated_actor(self):
        self.insert_network_analysis(
            2,
            [
                {
                    "type": "SUSPICIOUS_PORT",
                    "severity": "HIGH",
                    "description": "Synthetic actor attribution test",
                }
            ],
        )

        result = engine.run_detection(
            evidence_id=2,
            actor="investigator_test",
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 1)

        audit = self.connection.execute(
            """
            SELECT actor, action, details
            FROM evidence_audit
            WHERE evidence_id = 2
              AND action = 'THREAT_DETECTION'
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()

        self.assertIsNotNone(audit)
        self.assertEqual(audit["actor"], "investigator_test")

        details = json.loads(audit["details"])

        self.assertEqual(
            details["rule_id"],
            "NETWORK_SUSPICIOUS_PORT",
        )
        self.assertEqual(details["source_type"], "NETWORK")

    def test_invalid_evidence_ids_are_rejected(self):
        invalid_ids = (0, -1, True, "2", 2.5)

        for evidence_id in invalid_ids:
            with self.subTest(evidence_id=evidence_id):
                result = engine.run_detection(
                    evidence_id=evidence_id
                )

                self.assertFalse(result["success"])
                self.assertIn(
                    "positive integer",
                    result["error"],
                )

    def test_nonexistent_evidence_is_rejected(self):
        result = engine.run_detection(evidence_id=9999)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "Evidence not found.")

    def test_unknown_network_finding_type_is_ignored(self):
        self.insert_network_analysis(
            2,
            [
                {
                    "type": "UNKNOWN",
                    "severity": "HIGH",
                    "description": "Unknown synthetic finding",
                }
            ],
        )

        result = engine.run_detection(evidence_id=2)

        self.assertTrue(result["success"])
        self.assertEqual(result["new_detections"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
