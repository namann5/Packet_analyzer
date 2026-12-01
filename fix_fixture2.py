#!/usr/bin/env python3
with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# Remove the os.remove(db_path) line from the fixture
# The fixture is the autouse fixture that resets state
# We need to remove the line that tries to delete the DB file

# Find and replace the fixture section
# The fixture has:    os.remove(db_path) somewhere
# We'll replace the whole fixture with a version without os.remove

old_fixture = '''@pytest.fixture(autouse=True)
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
    state.events.clear()'''

new_fixture = '''@pytest.fixture(autouse=True)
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
    state.events.clear()'''

if old_fixture in content:
    content = content.replace(old_fixture, new_fixture)
    with open('dashboard/test_dashboard.py', 'w') as f:
        f.write(content)
    print("Fixture fixed successfully - removed os.remove dependency")
else:
    print("Could not find fixture pattern")
    # Show what's around line 56
    lines = content.split('\n')
    for i in range(52, 65):
        if i < len(lines):
            print(f'{i+1}: {lines[i]}')