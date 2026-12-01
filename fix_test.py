#!/usr/bin/env python3
import sys
import re

with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# Step 1: Remove any misplaced test_issue_9 function
idx1 = content.find('def test_issue_9_ipc_regression_anomaly_and_block')
if idx1 >= 0:
    # Find the end of this test (next major comment block)
    # Search for the next # boundary that's not inside the removed section
    idx2 = content.find('\n# ============================================================================', idx1)
    if idx2 == -1:
        idx2 = len(content)
    # Verify this boundary makes sense - if we removed into Issue #19, adjust
    segment = content[idx1:idx2] if idx2 > idx1 else ""
    if 'Issue #19' in segment and 'Stage 04' not in segment:
        # We cut into Issue #19, find the next boundary
        idx3 = content.find('\n# ============================================================================', idx2 + 1)
        if idx3 != -1:
            idx2 = idx3
    content = content[:idx1] + content[idx2:]
    print(f"Removed misplaced test at index {idx1}-{idx2}")

# Step 2: Find the insertion point after VPN_FLAGGED assertion
marker = '    assert ".badge.VPN_FLAGGED" in body'
idx_marker = content.find(marker)
if idx_marker < 0:
    print("ERROR: Could not find VPN_FLAGGED marker")
    sys.exit(1)

print(f"Found VPN_FLAGGED marker at index {idx_marker}")

# Find the next # comment boundary after the marker that's NOT the Issue #19 comment
remaining = content[idx_marker + len(marker):]
# Find all level-1 comment starts (# ============================================)
matches = list(re.finditer(r'^# +==+$', remaining, re.MULTILINE))
print(f"Found {len(matches)} comment boundary markers after VPN_FLAGGED")

# Find the first boundary that isn't Issue #19
boundary = None
for m in matches:
    pos = m.start()
    context = remaining[pos:pos+50]
    if 'Issue #19' in context or 'Stage 04' in context:
        print(f"  Skipping Issue #19 comment at offset {pos}")
        continue
    # This is a good boundary - insert before it
    boundary = idx_marker + len(marker) + pos
    print(f"  Using boundary at offset {pos} (absolute {boundary})")
    break

if boundary is None:
    # Last resort: insert after the VPN_FLAGGED line and its blank lines
    # Find the last blank line after VPN_FLAGGED
    after_marker = content[idx_marker:]
    # Find the next # ============================================ line
    m = re.search(r'^# +==+$', after_marker, re.MULTILINE)
    if m:
        boundary = idx_marker + m.start()
        print(f"  Fallback: using comment boundary at {boundary}")
    else:
        boundary = idx_marker + len(after_marker)
        print(f"  Fallback: using end of file at {boundary}")

# Step 3: Insert the new test
new_test = '''

# ============================================================================
# 11. Issue #9 Regression: IPC anomaly & block event propagation
# ============================================================================
def test_issue_9_ipc_regression_anomaly_and_block():
    """Regression test for Issue #9: verify anomaly + block events reach
    dashboard endpoints /api/stats, /api/events, /api/blocked via IPC bridge.

    This test simulates the engine pushing events through the IPC bridge
    and checks that the dashboard correctly tallies them.
    """
    from fastapi.testclient import TestClient
    from dashboard.server import app as dashboard_app, state

    client = TestClient(dashboard_app)

    # Ingest events simulating IPC bridge delivery from C++ engine
    state.ingest({
        "event": "anomaly",
        "ts": 1710000000.100,
        "type": "PORT_SCAN",
        "detail": {"src_ip": "10.0.0.66", "target": "10.0.0.1", "ports_seen": 20},
    })
    state.ingest({
        "event": "anomaly",
        "ts": 1710000000.200,
        "type": "SYN_FLOOD",
        "detail": {"src_ip": "10.0.0.77", "target": "10.0.0.1", "syn_rate_pps": 800},
    })
    state.ingest({
        "event": "anomaly",
        "ts": 1710000000.300,
        "type": "DNS_TUNNEL",
        "detail": {"src_ip": "10.0.0.88", "domain": "tunnel1.exfil.xyz", "entropy": 4.6},
    })
    state.ingest({
        "event": "app_classified",
        "ts": 1710000000.400,
        "five_tuple": {
            "src_ip": "10.0.0.99",
            "src_port": 54321,
            "dst_ip": "198.51.100.1",
            "dst_port": 443,
            "proto": "TCP",
        },
        "app": "c2-malware.example.com",
        "bytes": 0,
        "blocked": True,
        "reason": "MALICIOUS",
    })

    # Verify /api/events returns anomaly events
    res_events = client.get("/api/events?limit=50&offset=0")
    assert res_events.status_code == 200
    events_data = res_events.json()
    assert len(events_data) >= 3
    event_types = [e["type"] for e in events_data]
    assert event_types.count("PORT_SCAN") >= 1
    assert event_types.count("SYN_FLOOD") >= 1
    assert event_types.count("DNS_TUNNEL") >= 1

    # Verify /api/blocked shows the malicious block
    res_blocked = client.get("/api/blocked?limit=50&offset=0")
    assert res_blocked.status_code == 200
    blocked_data = res_blocked.json()
    assert len(blocked_data) >= 1
    assert all(b["blocked"] is True for b in blocked_data)
    assert any(b["reason"] == "MALICIOUS" for b in blocked_data)

    # Verify /api/stats shows accurate counters
    res_stats = client.get("/api/stats")
    assert res_stats.status_code == 200
    stats_data = res_stats.json()
    assert stats_data["scan_alerts"] >= 1
    assert stats_data["syn_flood_alerts"] >= 1
    assert stats_data["dns_tunnel_alerts"] >= 1
    assert stats_data["blocked_total"] >= 1
    assert stats_data["blocked_reasons"].get("MALICIOUS", 0) >= 1


'''

new_content = content[:boundary] + new_test + content[boundary:]

with open('dashboard/test_dashboard.py', 'w') as f:
    f.write(new_content)

print(f"File updated successfully! Insertion at index {boundary}")