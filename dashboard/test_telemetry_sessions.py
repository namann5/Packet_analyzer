import asyncio
from contextlib import closing
import hmac
import json
import secrets
import sqlite3

from dashboard import db_manager, server


def test_overlapping_signed_streams_preserve_sessions_and_event_order(tmp_path, monkeypatch):
    monkeypatch.setattr(db_manager, "DB_PATH", tmp_path/"streams.sqlite")
    monkeypatch.setenv("DASH_MODE", "production")
    key = secrets.token_hex(32)
    monkeypatch.setenv("DPI_IPC_KEY", key)
    monkeypatch.setattr(server, "state", type(server.state)())
    db_manager.init_db()

    async def connect(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        nonce = secrets.token_hex(32).encode()
        writer.write(nonce+b"\n")
        challenge, proof = (await reader.readline()).strip().split()
        assert proof == hmac.digest(key.encode(), b"listener-v1:"+nonce+b":"+challenge, "sha256").hex().encode()
        return reader, writer, challenge

    async def replay():
        async with await asyncio.start_server(server.handle_engine_connection, "127.0.0.1", 0) as listener:
            port = listener.sockets[0].getsockname()[1]
            peers = [await connect(port) for _ in range(2)]
            for seq in range(32):
                for stream, (_, writer, challenge) in enumerate(peers):
                    event = {"event":"security_alert","alert_type":"QA","fixture_id":stream*100+seq}
                    line = json.dumps(event).encode()+b"\n"
                    tag = hmac.digest(key.encode(), challenge+b":"+str(seq).encode()+b":"+line, "sha256")
                    writer.write(tag.hex().encode()+b" "+line)
                    await writer.drain()
            for reader, writer, _ in peers:
                writer.write_eof()
                assert await asyncio.wait_for(reader.read(), 10) == b""
                writer.close()
                await writer.wait_closed()

    asyncio.run(replay())
    with closing(db_manager.get_db_connection()) as db:
        streams = {}
        for row in db.execute("SELECT session_id,details_json FROM security_events ORDER BY id"):
            streams.setdefault(row["session_id"], []).append(json.loads(row["details_json"])["fixture_id"])
        assert sorted(streams.values()) == [list(range(32)), list(range(100,132))]
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_sqlite_full_rolls_back_and_reopens(tmp_path, monkeypatch):
    monkeypatch.setattr(db_manager, "DB_PATH", tmp_path/"full.sqlite")
    db_manager.init_db()
    with closing(db_manager.get_db_connection()) as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        assert db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] == pages
        try:
            db.execute("INSERT INTO rule_suggestions(kind,value,reason) VALUES('domain','example.test',?)",
                       ("x"*100000,))
        except sqlite3.OperationalError as exc:
            assert exc.sqlite_errorcode == sqlite3.SQLITE_FULL
        else:
            raise AssertionError("expected the fixture page limit to reject the insert")
    assert not db_manager.get_rule_suggestions()
    assert db_manager.add_rule_suggestion("domain","example.test","recovered")["status"] == "pending"
def test_receipt_is_atomic_and_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr(db_manager, "DB_PATH", tmp_path / "receipts.sqlite")
    db_manager.init_db()
    state = server.DashboardState()
    event = {"event": "app_classified", "delivery_id": "a" * 32 + ":1",
             "app": "fixture", "bytes": 90, "blocked": True}
    with closing(db_manager.get_db_connection()) as db:
        db.execute("CREATE TRIGGER fixture_failure BEFORE INSERT ON blocked_flows BEGIN SELECT RAISE(ABORT,'fixture'); END")
        try:
            state.ingest(event)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("Expected the fixture write failure")
        assert db.execute("SELECT count(*) FROM telemetry_receipts").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM flows").fetchone()[0] == 0
        db.execute("DROP TRIGGER fixture_failure")

        async def retry():
            return await asyncio.gather(*(state.ingest_async(event, 1) for _ in range(8)))
        outcomes = asyncio.run(retry())
        assert outcomes.count(True) == 1 and outcomes.count(False) == 7
        for table in ("flows", "blocked_flows", "telemetry_receipts"):
            assert db.execute("SELECT count(*) FROM " + table).fetchone()[0] == 1
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

def test_durable_batch_rolls_back_earlier_rows_and_accepts_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(db_manager, "DB_PATH", tmp_path / "batch.sqlite")
    db_manager.init_db()
    first = {"event": "stats", "delivery_id": "a" * 32 + ":1", "durable": True}
    second = {"event": "app_classified", "delivery_id": "a" * 32 + ":2", "durable": True, "app": "qa"}
    with closing(db_manager.get_db_connection()) as db:
        db.execute("CREATE TRIGGER fail_flow BEFORE INSERT ON flows BEGIN SELECT RAISE(ABORT,'fixture'); END")
        try:
            server.DashboardState._persist_batch([first, second], 1)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("The second row should have failed")
        for table in ("telemetry_receipts", "telemetry_snapshots", "flows"):
            assert db.execute("SELECT count(*) FROM " + table).fetchone()[0] == 0
        db.execute("DROP TRIGGER fail_flow")
        assert server.DashboardState._persist_batch([first, second], 1) == [True, True]
        assert server.DashboardState._persist_batch([first, second], 1) == [False, False]
        assert db.execute("SELECT count(*) FROM flows").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM telemetry_snapshots").fetchone()[0] == 1
