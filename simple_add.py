#!/usr/bin/env python3
import sys

with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# The test function to add - using ''' to avoid conflicts with " inside the test
test_code = '''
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

# Add the new test at the end
if content.rstrip().endswith('".badge.VPN_FLAGGED" in body'):
    new_content = content + test_code
else:
    new_content = content.rstrip() + "\n" + test_code

with open('dashboard/test_dashboard.py', 'w') as f:
    f.write(new_content)
print("Test added successfully! File now has", len(new_content), "chars")