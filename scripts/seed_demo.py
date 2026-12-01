import sqlite3
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DB_PATH = DATA_DIR / "dpi.db"

def seed_demo():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Clear existing data for a fresh demo
    cursor.execute("DELETE FROM blocked_flows")
    cursor.execute("DELETE FROM security_events")
    cursor.execute("DELETE FROM flows")
    cursor.execute("DELETE FROM capture_sessions")
    cursor.execute("DELETE FROM rules")

    # Seed Session
    cursor.execute("INSERT INTO capture_sessions (source, interface, packets, dropped) VALUES (?, ?, ?, ?)", 
                   ('live', 'eth0', 1000, 0))
    session_id = cursor.lastrowid

    # Seed Flows
    cursor.execute("INSERT INTO flows (session_id, src_ip, dst_ip, src_port, dst_port, protocol, app, bytes, packets, blocked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (session_id, '10.0.0.1', '142.250.1.1', 12345, 443, 'TCP', 'Google', 5000, 10, 0))
    
    # Seed Security Event
    cursor.execute("INSERT INTO security_events (session_id, type, src_ip, severity, details_json) VALUES (?, ?, ?, ?, ?)",
                   (session_id, 'PORT_SCAN', '10.0.0.5', 'HIGH', '{"ports": [80, 443, 22]}'))

    # Seed Rule
    cursor.execute("INSERT INTO rules (kind, value, action, source) VALUES (?, ?, ?, ?)",
                   ('ip', '10.0.0.5', 'block', 'manual'))

    conn.commit()
    conn.close()
    print("[seed] Demo data seeded successfully.")

if __name__ == "__main__":
    seed_demo()
