
import unittest
import json

import tests.test_case_rbac as case_tests
import network_forensics.analysis_manager as network_manager
import event_log_analysis.analysis_manager as event_log_manager


class AnalysisRBACIntegrationTests(unittest.TestCase):

    def setUp(self):
        case_tests.CaseRBACIntegrationTests.setUp(self)

        try:
            self.create_analysis_tables()
            self.clear_analysis_records()
            self.seed_analysis_records()
        except Exception:
            case_tests.CaseRBACIntegrationTests.tearDown(self)
            raise

    def tearDown(self):
        try:
            # Remove audit records created by actor-attribution tests.
            self.connection.execute("DELETE FROM evidence_audit")
            self.connection.commit()
        finally:
            case_tests.CaseRBACIntegrationTests.tearDown(self)

    def authenticated_client(self, user_id):
        return case_tests.CaseRBACIntegrationTests.authenticated_client(
            self, user_id
        )

    def create_analysis_tables(self):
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
                completed_at TEXT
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
                completed_at TEXT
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
                completed_at TEXT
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
                UNIQUE (source_type, source_analysis_id, rule_id)
            );
            """
        )
        self.connection.commit()

    def clear_analysis_records(self):
        tables = (
            "evidence_audit",
            "threat_detections",
            "memory_analyses",
            "event_log_analyses",
            "network_analyses",
        )

        for table in tables:
            self.connection.execute(f"DELETE FROM {table}")

        for table in (
            "memory_analyses",
            "event_log_analyses",
            "network_analyses",
            "threat_detections",
            "evidence_audit",
        ):
            self.connection.execute(
                "DELETE FROM sqlite_sequence WHERE name = ?",
                (table,),
            )

        self.connection.commit()

    def seed_analysis_records(self):
        timestamp = "2026-12-15T00:00:00+00:00"

        for evidence_id in (1, 2, 3):
            self.connection.execute(
                """
                INSERT INTO memory_analyses (
                    evidence_id, plugin, status, output,
                    error, return_code, actor,
                    started_at, completed_at
                )
                VALUES (?, 'windows.info.Info', 'COMPLETED',
                        '{}', NULL, 0, 'admin_test', ?, ?)
                """,
                (evidence_id, timestamp, timestamp),
            )

            self.connection.execute(
                """
                INSERT INTO event_log_analyses (
                    evidence_id, status, total_events,
                    skipped_events, recognized_events,
                    failed_logon_count, successful_logon_count,
                    process_creation_count, event_counts,
                    analysis_results, error, actor,
                    started_at, completed_at
                )
                VALUES (?, 'COMPLETED', 10, 0, 10,
                        1, 8, 1, '{}', '{}', NULL,
                        'admin_test', ?, ?)
                """,
                (evidence_id, timestamp, timestamp),
            )

            self.connection.execute(
                """
                INSERT INTO network_analyses (
                    evidence_id, status, total_packets,
                    ipv4_packets, ipv6_packets,
                    tcp_packets, udp_packets, dns_packets,
                    source_ips, destination_ips,
                    protocol_counts, findings, error,
                    actor, started_at, completed_at
                )
                VALUES (?, 'COMPLETED', 10, 10, 0,
                        5, 5, 1, '{}', '{}',
                        '{}', '{}', NULL,
                        'admin_test', ?, ?)
                """,
                (evidence_id, timestamp, timestamp),
            )

            self.connection.execute(
                """
                INSERT INTO threat_detections (
                    evidence_id, source_type,
                    source_analysis_id, rule_id,
                    title, description, severity,
                    confidence, status, created_at
                )
                VALUES (?, 'MEMORY', ?, ?,
                        'Test Detection', 'Synthetic test record',
                        'HIGH', 'HIGH', 'OPEN', ?)
                """,
                (
                    evidence_id,
                    evidence_id,
                    f"TEST-RULE-{evidence_id}",
                    timestamp,
                ),
            )

        self.connection.commit()

    def get_collection(self, response, endpoint):
        data = response.get_json()
        return (
            data["detections"]
            if endpoint == "/api/threat-detection"
            else data["analyses"]
        )

    def test_network_analysis_stores_authenticated_actor(self):
        analysis_id = network_manager.save_analysis(
            evidence_id=2,
            status="COMPLETED",
            started_at="2026-12-16T10:00:00+00:00",
            result={
                "total_packets": 25,
                "ipv4_packets": 25,
                "tcp_packets": 10,
                "udp_packets": 15,
                "source_ips": {"192.168.1.10": 25},
                "destination_ips": {"192.168.1.20": 25},
                "protocol_counts": {"TCP": 10, "UDP": 15},
                "findings": [],
            },
            actor="investigator_test",
        )

        self.connection.commit()

        analysis = self.connection.execute(
            """
            SELECT actor, status, total_packets
            FROM network_analyses
            WHERE id = ?
            """,
            (analysis_id,),
        ).fetchone()

        audit = self.connection.execute(
            """
            SELECT actor, action, details
            FROM evidence_audit
            WHERE evidence_id = ?
              AND action = 'NETWORK_ANALYSIS'
            ORDER BY id DESC
            LIMIT 1
            """,
            (2,),
        ).fetchone()

        self.assertIsNotNone(analysis)
        self.assertIsNotNone(audit)

        self.assertEqual(analysis["actor"], "investigator_test")
        self.assertEqual(audit["actor"], "investigator_test")
        self.assertEqual(analysis["status"], "COMPLETED")
        self.assertEqual(analysis["total_packets"], 25)

        details = json.loads(audit["details"])
        self.assertEqual(details["analysis_id"], analysis_id)
        self.assertEqual(details["status"], "COMPLETED")
        self.assertEqual(details["total_packets"], 25)

    def test_event_log_analysis_stores_authenticated_actor(self):
        result = event_log_manager.save_analysis(
            evidence_id=2,
            status="COMPLETED",
            total_events=100,
            skipped_events=5,
            recognized_events=95,
            failed_logon_count=4,
            successful_logon_count=80,
            process_creation_count=11,
            event_counts={
                "4624": 80,
                "4625": 4,
                "4688": 11,
            },
            analysis_results={
                "summary": "Synthetic event-log actor test"
            },
            error=None,
            started_at="2026-12-16T10:00:00+00:00",
            completed_at="2026-12-16T10:01:00+00:00",
            actor="investigator_test",
        )

        self.assertTrue(result["success"])
        analysis_id = result["analysis_id"]

        self.connection.commit()

        analysis = self.connection.execute(
            """
            SELECT actor, status, total_events,
                   recognized_events, failed_logon_count
            FROM event_log_analyses
            WHERE id = ?
            """,
            (analysis_id,),
        ).fetchone()

        audit = self.connection.execute(
            """
            SELECT actor, action, details
            FROM evidence_audit
            WHERE evidence_id = ?
              AND action = 'EVENT_LOG_ANALYSIS'
            ORDER BY id DESC
            LIMIT 1
            """,
            (2,),
        ).fetchone()

        self.assertIsNotNone(analysis)
        self.assertIsNotNone(audit)

        self.assertEqual(analysis["actor"], "investigator_test")
        self.assertEqual(audit["actor"], "investigator_test")
        self.assertEqual(analysis["status"], "COMPLETED")
        self.assertEqual(analysis["total_events"], 100)
        self.assertEqual(analysis["recognized_events"], 95)
        self.assertEqual(analysis["failed_logon_count"], 4)

        self.assertEqual(audit["action"], "EVENT_LOG_ANALYSIS")
        self.assertIn(f"Analysis ID: {analysis_id}", audit["details"])
        self.assertIn("Status: COMPLETED", audit["details"])
        self.assertIn("Total events: 100", audit["details"])
        self.assertIn("Recognized events: 95", audit["details"])

    def test_auditor_cannot_run_any_analysis(self):
        client = self.authenticated_client(3)

        requests = [
            ("/api/memory/analyze",
             {"evidence_id": 2, "plugin": "windows.info.Info"}),
            ("/api/event-logs/analyze", {"evidence_id": 2}),
            ("/api/network/analyze", {"evidence_id": 2}),
            ("/api/threat-detection/run", {"evidence_id": 2}),
        ]

        for endpoint, payload in requests:
            with self.subTest(endpoint=endpoint):
                response = client.post(endpoint, json=payload)
                self.assertEqual(response.status_code, 403)

    def test_investigator_cannot_analyze_shared_evidence(self):
        client = self.authenticated_client(2)

        requests = [
            ("/api/memory/analyze",
             {"evidence_id": 1, "plugin": "windows.info.Info"}),
            ("/api/event-logs/analyze", {"evidence_id": 1}),
            ("/api/network/analyze", {"evidence_id": 1}),
            ("/api/threat-detection/run", {"evidence_id": 1}),
        ]

        for endpoint, payload in requests:
            with self.subTest(endpoint=endpoint):
                response = client.post(endpoint, json=payload)
                self.assertEqual(response.status_code, 404)

    def test_investigator_cannot_analyze_unlinked_evidence(self):
        client = self.authenticated_client(2)

        requests = [
            ("/api/memory/analyze",
             {"evidence_id": 3, "plugin": "windows.info.Info"}),
            ("/api/event-logs/analyze", {"evidence_id": 3}),
            ("/api/network/analyze", {"evidence_id": 3}),
            ("/api/threat-detection/run", {"evidence_id": 3}),
        ]

        for endpoint, payload in requests:
            with self.subTest(endpoint=endpoint):
                response = client.post(endpoint, json=payload)
                self.assertEqual(response.status_code, 404)

    def test_investigator_must_provide_evidence_for_threat_detection(self):
        client = self.authenticated_client(2)
        response = client.post("/api/threat-detection/run", json={})
        self.assertEqual(response.status_code, 403)

    def test_investigator_analysis_lists_filter_inaccessible_evidence(self):
        client = self.authenticated_client(2)

        endpoints = [
            "/api/memory/analyses",
            "/api/event-logs/analyses",
            "/api/network/analyses",
            "/api/threat-detection",
        ]

        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                response = client.get(endpoint)
                self.assertEqual(response.status_code, 200)

                records = self.get_collection(response, endpoint)
                evidence_ids = {
                    record["evidence_id"] for record in records
                }
                self.assertEqual(evidence_ids, {2})

    def test_auditor_can_read_authorized_analysis_results(self):
        client = self.authenticated_client(3)

        endpoints = [
            "/api/memory/analyses",
            "/api/event-logs/analyses",
            "/api/network/analyses",
            "/api/threat-detection",
        ]

        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                response = client.get(endpoint)
                self.assertEqual(response.status_code, 200)

                records = self.get_collection(response, endpoint)
                evidence_ids = {
                    record["evidence_id"] for record in records
                }
                self.assertEqual(evidence_ids, {2})

    def test_admin_can_see_all_analysis_records(self):
        client = self.authenticated_client(1)

        endpoints = [
            "/api/memory/analyses",
            "/api/event-logs/analyses",
            "/api/network/analyses",
            "/api/threat-detection",
        ]

        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                response = client.get(endpoint)
                self.assertEqual(response.status_code, 200)

                records = self.get_collection(response, endpoint)
                evidence_ids = {
                    record["evidence_id"] for record in records
                }
                self.assertEqual(evidence_ids, {1, 2, 3})

    def test_investigator_cannot_read_shared_evidence_analysis_details(self):
        client = self.authenticated_client(2)

        endpoints = [
            "/api/memory/analyses/1",
            "/api/event-logs/analyses/1",
            "/api/network/analyses/1",
        ]

        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                response = client.get(endpoint)
                self.assertEqual(response.status_code, 404)

    def test_investigator_can_read_authorized_analysis_details(self):
        client = self.authenticated_client(2)

        endpoints = [
            "/api/memory/analyses/2",
            "/api/event-logs/analyses/2",
            "/api/network/analyses/2",
        ]

        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                response = client.get(endpoint)
                self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
