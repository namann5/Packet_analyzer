"""Receiver transaction, report framing and simulator contract regressions."""
import asyncio
from contextlib import closing
import json
import sys
from unittest.mock import AsyncMock, Mock

import pytest

from dashboard import db_manager as db, server, simulate_feed as feed
from dashboard.pdf_report import render_pdf


def test_pdf_escaped_cells_pagination_and_object_offsets():
    pdf = render_pdf([], [], {"X) Tj (\\": 1, **{f"App{i}": 2 for i in range(110)}}, {}, "block")
    assert b"Page 3 of 3" in pdf and b"App109" in pdf
    assert b"X\\) Tj \\(\\\\" in pdf
    offset = int(pdf.split(b"startxref\n")[-1].splitlines()[0])
    table = pdf[offset:].splitlines()
    assert table[0] == b"xref"
    for i in range(1, int(table[1].split()[1])):
        pos = int(table[i+2].split()[0])
        assert pdf[pos:].startswith(f"{i} 0 obj\n".encode())


@pytest.fixture
def receiver(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path/"ipc.db")
    db.init_db()
    monkeypatch.setattr(server, "state", server.DashboardState())
    return server.state


def deliver(payload, ack):
    data = json.dumps(payload).encode()+b"\n"
    read = AsyncMock(side_effect=[data[1:13], data[13:-1], data[-1:], b""])
    writer = Mock(wait_closed=AsyncMock())
    asyncio.run(server._consume_engine_frames(read, writer, data[:1], ack))
    writer.close.assert_called_once()
    assert writer not in server._active_engine_conns


def packet(n):
    return dict(event="app_classified", durable=True, delivery_id="a"*32+f":{n}", bytes=120)


def test_batch_fails_atomically_and_replays_after_storage_recovery(receiver):
    batch = {"delivery_batch": [packet(1), packet(2)]}
    ack = AsyncMock()
    with closing(db.get_db_connection()) as conn:
        conn.execute("""CREATE TRIGGER full BEFORE INSERT ON flows WHEN (SELECT COUNT(*) FROM flows)=1
                        BEGIN SELECT RAISE(ABORT, 'storage full'); END""")
        deliver(batch, ack)
        ack.assert_not_awaited()
        assert receiver.total_packets == 0
        assert conn.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0] == 0
        assert not db.get_recent_flows()
        conn.execute("DROP TRIGGER full")
        for _ in range(2):
            deliver(batch, ack)
        assert ack.await_count == 2
        ack.assert_awaited_with(batch=True)
        assert len(db.get_recent_flows()) == receiver.total_packets == 2
        assert conn.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0] == 2


@pytest.mark.parametrize("items", [[], [packet(1)]*65, "bad", [packet(1), {}],
                                   [dict(packet(1), delivery_id="bad")], [dict(packet(1), durable=False)]])
def test_invalid_batch_never_acknowledged(receiver, items):
    ack = AsyncMock()
    deliver({"delivery_batch": items}, ack)
    ack.assert_not_awaited()
    assert not db.get_recent_flows() and receiver.total_packets == 0


def test_lost_ack_reconnect_and_truncated_frame(receiver):
    event = dict(packet(3), delivery_ack=True)
    deliver(event, AsyncMock(side_effect=ConnectionResetError()))
    ack = AsyncMock()
    deliver(event, ack)
    ack.assert_awaited_once_with()
    asyncio.run(server._consume_engine_frames(AsyncMock(return_value=b""), Mock(wait_closed=AsyncMock()),
                                             json.dumps(packet(4)).encode(), ack))
    assert receiver.total_packets == len(db.get_recent_flows()) == 1


@pytest.mark.parametrize("bad", [dict(total_packets=True), dict(throughput_bps=float("inf")),
                                  dict(blocked_reasons=[]), dict(app_breakdown={"A": -1})])
def test_stats_snapshot_rejects_invalid_updates(receiver, bad):
    stats = dict(event="stats", total_packets=3, total_bytes=100, blocked_total=1,
                 throughput_bps=42, app_breakdown={"A": 3}, blocked_reasons={"policy": 1},
                 scan_alerts=2, syn_flood_alerts=3, dns_tunnel_alerts=4, malicious_domain_blocks=5,
                 vpn_detections=6, vpn_blocks=7, telemetry_rejected=8)
    assert receiver.ingest(stats)
    assert receiver.ingest({**stats, **bad}) is None
    snapshot = receiver.stats_snapshot()
    assert all(snapshot[k] == v for k, v in stats.items() if k != "event")


@pytest.mark.parametrize("kind", ["PORT_SCAN", "SYN_FLOOD", "DNS_TUNNEL"])
def test_demo_alerts_persist_with_policy(monkeypatch, receiver, kind):
    monkeypatch.setattr(server.random, "random", lambda: 0)
    monkeypatch.setattr(server, "_ANOMALIES", [kind])
    monkeypatch.setattr(feed, "ANOMALY_TYPES", [kind])
    for event in (server._maybe_anomaly_event(), feed.generate_anomaly_event()):
        assert receiver.ingest(event)
    assert len(db.get_recent_events(event_type=kind, src_ip="192.168.")) == 1
    assert len(db.get_recent_events(event_type=kind)) == 2
    alert = server._maybe_security_alert()
    assert alert["blocked"] and alert["alert_type"] == "MALICIOUS"
    values = iter([0, .9])
    monkeypatch.setattr(server.random, "random", lambda: next(values))
    monkeypatch.setattr(server, "VPN_ACTION", "block")
    assert server._maybe_security_alert()["reason"] == "VPN_DETECTED"


@pytest.mark.parametrize("failure", [False, True])
def test_simulator_reconnect_framing_and_cleanup(monkeypatch, failure):
    sock = Mock()
    refused = Mock()
    refused.connect.side_effect = ConnectionRefusedError()
    monkeypatch.setattr(feed.socket, "socket", Mock(side_effect=[refused, sock]))
    monkeypatch.setattr(sys, "argv", ["feed", "--duration", "4", "--anomalies", "1", "--rate", "1"])
    monkeypatch.setenv("VPN_ACTION", "")
    monkeypatch.setenv("DASHBOARD_BLOCK_VPN", "true")
    monkeypatch.setattr(feed.time, "sleep", Mock())
    now = iter([0, 2, 3, 3, 3, 5, 6])
    monkeypatch.setattr(feed.time, "time", lambda: next(now, 7))
    monkeypatch.setattr(feed.random, "random", lambda: 0)
    if failure:
        sock.sendall.side_effect = BrokenPipeError()
    feed.main()
    refused.close.assert_called_once()
    sock.close.assert_called_once()
    frames = [call.args[0] for call in sock.sendall.call_args_list]
    assert all(f.endswith(b"\n") for f in frames)
    assert [json.loads(f)["event"] for f in frames] == (
        ["app_classified"] if failure else ["app_classified", "security_alert", "anomaly"])

def test_proposals_require_approval_and_reject_invalid_inputs():
    import ai_agent as ai
    suggest = ai._suggest_block_rule_tool
    with pytest.raises(ValueError):
        suggest("unsupported", "example.org", "test")
    assert "error" in suggest("domain", "unsafe|value", "test")
    assert "error" in suggest("domain", "example.org", "unsafe;reason")
    result = suggest("domain", "example.org", "review")
    assert result["requires_human_approval"] and "example.org" in result["suggestion"]
    assert ai.fallback_analyst([{"type": "OTHER", "src_ip": "192.0.2.1"}], {})["suggestions"][0]["value"] == "192.0.2.1"
    assert ai._truncate("z"*300, 200).endswith("[truncated]")


def test_provider_model_discovery_filters_incomplete_results(monkeypatch):
    import ai_agent as ai
    import httpx
    from unittest.mock import MagicMock
    client = MagicMock()
    monkeypatch.setattr(httpx, "Client", client)
    get = client.return_value.__enter__.return_value.get
    get.return_value.status_code = 401
    assert ai._groq_available_models("test") == []
    get.return_value.status_code = 200
    get.return_value.json.return_value = {"data": [None, {}, {"id": "model"}]}
    assert ai._groq_available_models("test") == ["model"]
    assert get.call_args.kwargs["headers"] == {"Authorization": "Bearer test"}


def test_unavailable_storage_prevents_provider_call(monkeypatch):
    import ai_agent as ai
    tools = Mock()
    for name in ("get_ai_stats", "get_ai_events", "get_ai_blocked"):
        setattr(tools, name, AsyncMock(side_effect=OSError("offline")))
    monkeypatch.setattr(ai, "_srv", lambda: tools)
    provider = Mock()
    monkeypatch.setattr(ai, "_call_llm", provider)
    assert asyncio.run(ai.run_analyst_step("status", {})) == ai.fallback_analyst([], {})
    provider.assert_not_called()


@pytest.mark.parametrize("action,blocked", [("block", True), ("flag-only", False)])
def test_vpn_alert_agrees_with_packet_policy(action, blocked, monkeypatch):
    monkeypatch.setattr(feed, "APPS", [("WireGuard", 51820, "UDP", 1)])
    event, alert = feed.generate_packet_event(action)
    assert event["blocked"] is alert["blocked"] is blocked
    assert alert["alert_type"] == "VPN_DETECTED"


@pytest.mark.parametrize("args", [("bad", "host", "block"), ("ip", "", "block"),
                                  ("app", "invalid|name", "block"), ("domain", "host", "bad")])
def test_invalid_operator_rules_rejected(args):
    with pytest.raises(server.HTTPException) as error:
        server._validate_rule(*args)
    assert error.value.status_code == 400


def test_invalid_readers_fail_closed(tmp_path, monkeypatch):
    path = tmp_path/"reader.json"
    monkeypatch.setenv("DASH_CREDENTIAL_FILE", str(path))
    path.write_bytes(b" "*16385)
    assert server._credential("reader") == ""
    path.write_text(json.dumps({"reader": {"secret": "test", "expires_at": 9999999999}}))
    assert not server._reader_authenticated(Mock(headers={"authorization": "Basic !!!"}))


def test_event_pagination_bounds():
    assert db._clamp_limit(None) == 50
    assert db._clamp_limit(-1) == 1
    assert db._clamp_limit(501) == 500
    assert db._clamp_offset("bad") == db._clamp_offset(-4) == 0
