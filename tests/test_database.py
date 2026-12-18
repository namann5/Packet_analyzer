import sqlite3
import pytest
from pathlib import Path

# Assuming test runs from project root
DB_PATH = Path("data") / "dpi.db"

@pytest.fixture(scope="module")
def db_conn(tmp_path_factory):
    conn = sqlite3.connect(tmp_path_factory.mktemp("database") / "fixture.db")
    conn.executescript((Path(__file__).resolve().parents[1] / "db/schema.sql").read_text())
    yield conn
    conn.close()

def test_db_tables_exist(db_conn):
    cursor = db_conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = [row[0] for row in cursor.fetchall()]
    assert 'capture_sessions' in tables
    assert 'flows' in tables
    assert 'rules' in tables

def test_db_persistence(db_conn):
    cursor = db_conn.cursor()
    cursor.execute("INSERT INTO rules (kind, value, action, source) VALUES (?, ?, ?, ?)",
                   ('domain', 'test.com', 'block', 'manual'))
    db_conn.commit()
    
    # Reconnect to verify
    conn2 = sqlite3.connect(cursor.execute("PRAGMA database_list").fetchone()[2])
    cursor2 = conn2.cursor()
    cursor2.execute("SELECT value FROM rules WHERE value='test.com'")
    result = cursor2.fetchone()
    assert result[0] == 'test.com'
    conn2.close()
    
    # Cleanup
    cursor.execute("DELETE FROM rules WHERE value='test.com'")
    db_conn.commit()
