#!/usr/bin/env python3
with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# Find and replace the reset_state fixture
old_fixture = """@pytest.fixture(autouse=True)
def reset_state():
    \"\"\"Reset global dashboard state before each test.\"\"\"
    state.total_packets = 0
    state.total_bytes = 0
    state.throughput_bps = 0.0
    state._last_bytes = 0
    state._event_counter = 0
    state.app_breakdown.clear()
    state.blocked_total = 0
    state.blocked_reasons.clear()
    state.scan_alerts = 0
    state.syn_flood_alerts = 0
    state.dns_tunnel_alerts = 0
    state.malicious_domain_blocks = 0
    state.vpn_detections = 0
    state.vpn_blocks = 0
    state.connections.clear()
    state.events.clear()"""

new_fixture = """@pytest.fixture(autouse=True)
def reset_state():
    \"\"\"Reset global dashboard state and database before each test.\"\"\"
    state.total_packets = 0
    state.total_bytes = 0
    state.throughput_bps = 0.0
    state._last_bytes = 0
    state._event_counter = 0
    state.app_breakdown.clear()
    state.blocked_total = 0
    state.blocked_reasons.clear()
    state.scan_alerts = 0
    state.syn_flood_alerts = 0
    state.dns_tunnel_alerts = 0
    state.malicious_domain_blocks = 0
    state.vpn_detections = 0
    state.vpn_blocks = 0
    state.connections.clear()
    state.events.clear()
    # Reset SQLite database to ensure clean state between tests
    import dashboard.db_manager as db_manager
    conn = db_manager.get_db_connection()
    conn.close()
    import os
    db_path = os.path.join(os.path.dirname(__file__), "..", "data", "dpi.db")
    if os.path.exists(db_path):
        os.remove(db_path)"""

if old_fixture in content:
    content = content.replace(old_fixture, new_fixture)
    with open('dashboard/test_dashboard.py', 'w') as f:
        f.write(content)
    print("Fixture updated successfully!")
else:
    print("Could not find the fixture to replace")
    # Show what's around line 180-200
    lines = content.split('\n')
    for i in range(175, 210):
        if i < len(lines):
            print(f'{i+1}: {lines[i]}')