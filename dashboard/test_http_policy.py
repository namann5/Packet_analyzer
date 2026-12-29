import asyncio
import json
import time
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocket

from dashboard import server


def test_mounted_credentials_rotate_and_revoke(tmp_path, monkeypatch):
    path = tmp_path / "credentials.json"
    monkeypatch.setenv("DASH_CREDENTIAL_FILE", str(path))
    monkeypatch.setenv("DASH_MODE", "production")
    monkeypatch.setenv("DASH_READER_PASSWORD", "old-env")
    client = TestClient(server.app)
    def write(secret, **changes):
        record = {"secret": secret, "expires_at": time.time()+60, **changes}
        replacement = path.with_suffix(".new")
        replacement.write_text(json.dumps({"reader": record, "operator": {"secret": "fixture-op", "expires_at": time.time()+60}}))
        replacement.replace(path)
    def status(password):
        return client.get("/api/stats", auth=("reader", password)).status_code
    assert status("old-env") == 401
    write("current")
    assert status("current") == 200 and status("fixture-op") == 401
    write("next")
    assert status("current") == 401 and status("next") == 200
    write("next", expires_at=time.time()-1)
    assert status("next") == 401
    write("next", revoked=True)
    assert status("next") == 401
    path.write_text("{")
    assert status("old-env") == 401


def test_active_reader_revocation(tmp_path, monkeypatch):
    path = tmp_path / "credentials.json"
    path.write_text(json.dumps({"reader": {"secret": "a", "expires_at": time.time()+60}}))
    monkeypatch.setenv("DASH_CREDENTIAL_FILE", str(path))
    monkeypatch.setenv("DASH_MODE", "production")
    async def check():
        send = AsyncMock()
        ws = WebSocket({"type":"websocket", "headers":[(b"authorization",b"Basic cmVhZGVyOmE=")]},
                       AsyncMock(return_value={"type":"websocket.connect"}), send)
        manager = server.ConnectionManager()
        assert await manager.connect(ws)
        assert await manager.send(ws, {"seq":1})
        path.unlink()
        assert not await manager.send(ws, {"seq":2})
        assert send.call_args.args[0]["code"] == 1008
        assert ws not in manager._clients
    asyncio.run(check())


def test_idle_websocket_closed_on_next_periodic_push(tmp_path, monkeypatch):
    path = tmp_path / "credentials.json"
    path.write_text(json.dumps({"reader": {"secret": "a", "expires_at": time.time()+60}}))
    monkeypatch.setenv("DASH_CREDENTIAL_FILE", str(path))
    monkeypatch.setenv("DASH_MODE", "production")
    manager = server.ConnectionManager()
    monkeypatch.setattr(server, "manager", manager)
    monkeypatch.setattr(server, "WS_PUSH_INTERVAL", .01)

    async def check():
        closed = asyncio.Event()
        messages = []

        async def send(message):
            messages.append(message)
            if message["type"] == "websocket.close":
                closed.set()

        ws = WebSocket({"type": "websocket", "headers": [(b"authorization", b"Basic cmVhZGVyOmE=")]},
                       AsyncMock(return_value={"type": "websocket.connect"}), send)
        assert await manager.connect(ws)
        assert await manager.send(ws, {"initial": True})
        path.unlink()
        broadcaster = asyncio.create_task(server.ws_broadcaster())
        try:
            await asyncio.wait_for(closed.wait(), 2)
            assert [m["type"] for m in messages] == ["websocket.accept", "websocket.send", "websocket.close"]
            assert messages[-1]["code"] == 1008
            assert ws not in manager._clients
        finally:
            broadcaster.cancel()
            await asyncio.gather(broadcaster, return_exceptions=True)

    asyncio.run(check())


def test_body_and_rate_limits_precede_mutations(monkeypatch):
    monkeypatch.setenv("DASH_MODE", "local")
    monkeypatch.setenv("DASH_HOST", "127.0.0.1")
    app = FastAPI()
    applied = []
    @app.post("/record")
    def record():
        applied.append(1)
        return {}
    app.add_middleware(server.DashboardHTTPPolicy, rate=2, max_body=4)
    with TestClient(app, client=("127.0.0.1", 8080)) as client:
        assert client.post("/record", content=b"12345").status_code == 413
        assert client.post("/record", content=b"1234").status_code == 200
        assert client.post("/record").status_code == 429
    assert applied == [1]
