
from database import get_connection

connection = get_connection()

try:
    query = """
        SELECT
            id,
            evidence_id,
            plugin,
            status,
            output
        FROM memory_analyses
        WHERE plugin LIKE '%malfind%'
          AND status = 'COMPLETED'
        ORDER BY id DESC
        LIMIT 1
    """

    result = connection.execute(query).fetchone()

    if result:
        print("Analysis ID:", result["id"])
        print("Evidence ID:", result["evidence_id"])
        print("Plugin:", result["plugin"])
        print("Status:", result["status"])
        print("\nMALFIND OUTPUT:\n")
        print((result["output"] or "")[:5000])
    else:
        print("No successful malfind analysis found.")

finally:
    connection.close()
