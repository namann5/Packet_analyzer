import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "dpi.db"

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

print("Sessions:")
cursor.execute("SELECT * FROM capture_sessions")
print(cursor.fetchall())

print("\nFlows:")
cursor.execute("SELECT * FROM flows")
print(cursor.fetchall())

print("\nRules:")
cursor.execute("SELECT * FROM rules")
print(cursor.fetchall())

conn.close()
