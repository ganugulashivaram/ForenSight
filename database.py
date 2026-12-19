
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "instance" / "forensics.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = get_connection()

    try:
        # --------------------------------------------------
        # EVIDENCE MANAGEMENT
        # --------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL UNIQUE,
                file_path TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                sha256_hash TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PRESERVED'
            )
        """)

        connection.execute("""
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
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (evidence_id)
                    REFERENCES evidence(id) ON DELETE RESTRICT
            )
        """)

        # --------------------------------------------------
        # MEMORY FORENSICS
        # --------------------------------------------------

        connection.execute("""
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
            )
        """)

        # --------------------------------------------------
        # WINDOWS EVENT LOG ANALYSIS
        # --------------------------------------------------

        connection.execute("""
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
            )
        """)

        # --------------------------------------------------
        # NETWORK FORENSICS
        # --------------------------------------------------

        connection.execute("""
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
            )
        """)

        # --------------------------------------------------
        # THREAT DETECTION
        # --------------------------------------------------

        connection.execute("""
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
            )
        """)

        # --------------------------------------------------
        # CASE MANAGEMENT
        # --------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_number TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN'
                    CHECK (
                        status IN (
                            'OPEN',
                            'IN_PROGRESS',
                            'ON_HOLD',
                            'CLOSED'
                        )
                    ),
                priority TEXT NOT NULL DEFAULT 'MEDIUM'
                    CHECK (
                        priority IN (
                            'LOW',
                            'MEDIUM',
                            'HIGH',
                            'CRITICAL'
                        )
                    ),
                assigned_to TEXT,
                created_by TEXT NOT NULL DEFAULT 'SYSTEM',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT
            )
        """)

        # --------------------------------------------------
        # CASE-EVIDENCE RELATIONSHIP
        # --------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS case_evidence (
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
            )
        """)

        # --------------------------------------------------
        # CASE ACTIVITY AUDIT HISTORY
        # --------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS case_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'SYSTEM',
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id)
                    REFERENCES cases(id) ON DELETE RESTRICT
            )
        """)

        # --------------------------------------------------
        # FORENSIC REPORTS
        # --------------------------------------------------

        connection.execute("""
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
        """)

        # --------------------------------------------------
        # AUTHENTICATION AND USER MANAGEMENT
        # --------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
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
        """)

        # --------------------------------------------------
        # --------------------------------------------------
        # CASE MEMBERSHIPS
        # --------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS case_memberships (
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
            )
        """)

        # DATABASE INDEXES
        # --------------------------------------------------

        indexes = [
            """
            CREATE INDEX IF NOT EXISTS idx_verifications_evidence_id
            ON evidence_verifications(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_audit_evidence_id
            ON evidence_audit(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_audit_created_at
            ON evidence_audit(created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_memory_analyses_evidence_id
            ON memory_analyses(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_memory_analyses_started_at
            ON memory_analyses(started_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_event_log_analyses_evidence_id
            ON event_log_analyses(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_event_log_analyses_started_at
            ON event_log_analyses(started_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_event_log_analyses_status
            ON event_log_analyses(status)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_network_analyses_evidence_id
            ON network_analyses(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_network_analyses_started_at
            ON network_analyses(started_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_network_analyses_status
            ON network_analyses(status)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_threat_detections_evidence_id
            ON threat_detections(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_threat_detections_severity
            ON threat_detections(severity)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_threat_detections_status
            ON threat_detections(status)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_threat_detections_created_at
            ON threat_detections(created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_cases_status
            ON cases(status)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_cases_priority
            ON cases(priority)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_cases_created_at
            ON cases(created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_case_evidence_case_id
            ON case_evidence(case_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_case_evidence_evidence_id
            ON case_evidence(evidence_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_case_activity_case_id
            ON case_activity(case_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_case_activity_created_at
            ON case_activity(created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_forensic_reports_case_id
            ON forensic_reports(case_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_forensic_reports_generated_at
            ON forensic_reports(generated_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_forensic_reports_type
            ON forensic_reports(report_type)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_case_memberships_case
            ON case_memberships(case_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_case_memberships_user
            ON case_memberships(user_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_users_role
            ON users(role)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_users_is_active
            ON users(is_active)
            """
        ]

        for statement in indexes:
            connection.execute(statement)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()

    print("ForenSight database initialized successfully.")
    print(
        "Evidence, verification, audit, memory, event-log, "
        "network-analysis, threat-detection, case-management, "
        "forensic-report and authentication tables are ready."
    )
