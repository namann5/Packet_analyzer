#!/usr/bin/env python3
import sys
import re

with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# Find the corrupted test function definition at the start
corruption_marker = 'def test_issue_9_ipc_regression_anomaly_and_block'
corruption_start = content.find(corruption_marker)
print(f"Corruption start at index: {corruption_start}")

if corruption_start >= 0:
    # Find the end of the Issue #19 test section
    # Look for the closing # comment after the corruption
    # The Issue #19 test has "# 12. Issue #19 Verification: Stage 04 Cards and Badge Styles"
    issue19_comment = '# 12. Issue #19 Verification: Stage 04 Cards and Badge Styles'
    issue19_start = content.find(issue19_comment)
    print(f"Issue #19 comment at index: {issue19_start}")
    
    if issue19_start >= 0:
        # Find the closing comment boundary
        boundary_pattern = re.compile(r'^# +==+$', re.MULTILINE)
        matches = list(boundary_pattern.finditer(content, issue19_start))
        print(f"Found {len(matches)} boundary markers after Issue #19 comment start")
        
        # The Issue #19 test should end at the second boundary (the closing one)
        # The first boundary after issue19_start is the opening ##, the second is the closing ##
        if len(matches) >= 2:
            issue19_end = matches[1].start()
            print(f"Issue #19 test ends at index: {issue19_end}")
            
            # Now find where the test function definitions are
            # The corruption starts at corruption_start and goes to issue19_end
            # But we also need to handle the broken line 1328
            
            # Remove from corruption_start to issue19_end
            # However, we also need to check if there's something after issue19_end
            # that we need to preserve (the actual test functions)
            
            # Check what's after issue19_end
            after_end = content[issue19_end:issue19_end+100]
            print(f"After issue19_end: {repr(after_end)}")
            
            # Remove the corrupted section
            new_content = content[:corruption_start] + content[issue19_end:]
            
            # Now we need to insert the tests in the right place
            # The right place is after the VPN_FLAGGED assertion and before the # 12 comment
            
            # First, let's find the VPN_FLAGGED assertion in the new content
            marker = '    assert ".badge.VPN_FLAGGED" in body'
            idx_marker = new_content.find(marker)
            print(f"VPN_FLAGGED marker at index: {idx_marker}")
            
            if idx_marker >= 0:
                # Find the next # ============================================ after the marker
                remaining = new_content[idx_marker:]
                boundary_matches = list(boundary_pattern.finditer(remaining))
                print(f"Found {len(boundary_matches)} boundaries after VPN_FLAGGED")
                
                # Insert the new test after VPN_FLAGGED and before the first boundary
                if boundary_matches:
                    first_boundary = boundary_matches[0].start()
                    insert_pos = idx_marker + first_boundary
                    print(f"Insert position: {insert_pos}")
                    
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

                    new_content = new_content[:insert_pos] + new_test + new_content[insert_pos:]
                    
                    with open('dashboard/test_dashboard.py', 'w') as f:
                        f.write(new_content)
                    
                    print("File repaired successfully!")
                else:
                    print("No boundary found after VPN_FLAGGED, appending to end")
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
                    new_content += new_test
                    with open('dashboard/test_dashboard.py', 'w') as f:
                        f.write(new_content)
                    print("File appended successfully!")
            else:
                print("Could not find VPN_FLAGGED marker in cleaned content")
        else:
            print(f"Expected at least 2 boundary markers, found {len(matches)}")
    else:
        print("Could not find Issue #19 comment")
else:
    print("Could not find corruption marker")