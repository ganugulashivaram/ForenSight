
from database import get_connection


def initialize_ioc_database():
    """
    Safely create IOC storage without changing existing tables
    or records.
    """

    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ioc_indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                case_id INTEGER NOT NULL,

                indicator_type TEXT NOT NULL,
                value TEXT NOT NULL,
                normalized_value TEXT NOT NULL,

                severity TEXT NOT NULL DEFAULT 'MEDIUM'
                    CHECK (
                        severity IN (
                            'INFO',
                            'LOW',
                            'MEDIUM',
                            'HIGH',
                            'CRITICAL'
                        )
                    ),

                status TEXT NOT NULL DEFAULT 'NEW'
                    CHECK (
                        status IN (
                            'NEW',
                            'INVESTIGATING',
                            'CONFIRMED_MALICIOUS',
                            'BENIGN',
                            'RESOLVED'
                        )
                    ),

                source TEXT NOT NULL DEFAULT 'MANUAL',
                confidence INTEGER NOT NULL DEFAULT 50
                    CHECK (confidence BETWEEN 0 AND 100),

                analyst_notes TEXT,

                created_by TEXT NOT NULL,
                updated_by TEXT NOT NULL,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (case_id)
                    REFERENCES cases(id) ON DELETE RESTRICT,

                UNIQUE (
                    case_id,
                    indicator_type,
                    normalized_value
                )
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_ioc_case_id
            ON ioc_indicators(case_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_ioc_type
            ON ioc_indicators(indicator_type)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_ioc_status
            ON ioc_indicators(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_ioc_severity
            ON ioc_indicators(severity)
        """)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
