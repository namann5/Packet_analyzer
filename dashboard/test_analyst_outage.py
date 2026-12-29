"""Verify analyst behavior through the HTTP API during provider outages."""
import json
from contextlib import closing

from fastapi.testclient import TestClient
import pytest

import ai_agent
from dashboard import db_manager, server


@pytest.fixture
def isolated_dashboard(monkeypatch, tmp_path):
    monkeypatch.setattr(db_manager, "DB_PATH", tmp_path / "analyst.sqlite")
    monkeypatch.setattr(server, "state", server.DashboardState())
    monkeypatch.setenv("DASH_MODE", "production")
    monkeypatch.setenv("DASH_READER_PASSWORD", "fixture-reader")
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    db_manager.init_db()
    # Avoid starting unrelated capture and background tasks.
    client = TestClient(server.app)
    client.auth = ("reader", "fixture-reader")
    yield client
    client.close()


@pytest.mark.parametrize("event,detail,kind,value", [
    ("PORT_SCAN", {}, "ip", "192.0.2.45"),
    ("SYN_FLOOD", {}, "ip", "192.0.2.45"),
    ("DNS_TUNNEL", {"info": "fixture.example.test"}, "domain", "fixture.example.test"),
    ("MALICIOUS", {}, "ip", "192.0.2.45"),
])
def test_provider_outage_preserves_manual_approval(isolated_dashboard, event, detail, kind, value):
    with closing(db_manager.get_db_connection()) as db:
        db.execute("INSERT INTO security_events(session_id,type,src_ip,details_json) VALUES(1,?,?,?)",
                   (event, "192.0.2.45", json.dumps(detail)))
        db.commit()
    response = isolated_dashboard.post("/api/ai/ask", params={"question": "Summarize recent alerts"})
    assert response.status_code == 200
    body = response.json()
    assert body["answer"] == "Fallback analysis complete."
    assert [(item["kind"], item["value"]) for item in body["suggestions"]] == [(kind, value)]
    assert db_manager.get_rules() == []


def test_provider_outage_empty_database(isolated_dashboard):
    response = isolated_dashboard.post("/api/ai/ask", params={"question": "Summarize recent alerts"})
    assert response.status_code == 200
    assert response.json() == {"answer": "No events to analyse.", "suggestions": []}


def test_missing_question_skips_provider(isolated_dashboard, monkeypatch):
    def unexpected_call(*args):
        pytest.fail("A blank question should never reach the analyst")
    monkeypatch.setattr(ai_agent, "run_analyst_step", unexpected_call)
    response = isolated_dashboard.post("/api/ai/ask", params={"question": "    "})
    assert response.status_code == 400
    assert db_manager.get_rules() == []

