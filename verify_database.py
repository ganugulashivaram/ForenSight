
import sqlite3
from database import DATABASE_PATH

connection = sqlite3.connect(DATABASE_PATH)

cursor = connection.cursor()

cursor.execute("""
    PRAGMA table_info(evidence)
""")

columns = cursor.fetchall()

print("Evidence table columns:\n")

for column in columns:
    print(f"Column: {column[1]} | Type: {column[2]}")

connection.close()
