"""Crash a native producer across durable IPC boundaries and compare SQLite identities."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
from unittest.mock import patch

from dashboard import db_manager, server


async def verify(binary, root, fault):
    database = root / "receiver.sqlite"
    spool = root / "outbox.sqlite"
    failures = []
    injected = asyncio.Event()
    handlers = set()
    proc = None

    def records():
        with closing(sqlite3.connect(database)) as db:
            return [json.loads(r[0]) for r in db.execute("SELECT details_json FROM security_events ORDER BY id")]

    async def handle(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        def interrupt():
            proc.kill()
            writer.transport.abort()
            injected.set()
        original_write = writer.write
        def write(data):
            if fault == "after_commit" and not injected.is_set() and len(data) == 65:
                failures.extend(records())
                interrupt()
            else:
                original_write(data)
        original_read = reader.readline
        async def readline():
            if fault == "during_frame" and not injected.is_set():
                await reader.readexactly(8)
                interrupt()
                return b""
            return await original_read()
        try:
            with patch.object(writer, "write", write), patch.object(reader, "readline", readline):
                await server.handle_engine_connection(reader, writer)
        finally:
            handlers.discard(task)

    with patch.object(db_manager, "DB_PATH", database), patch.dict(os.environ, {
        "DASH_MODE": "production", "DPI_IPC_KEY": secrets.token_hex(32),
        "DPI_IPC_OUTBOX": str(spool), "DPI_IPC_OUTBOX_MIB": "4", "DPI_IPC_OUTBOX_RECEIPTS": "3",
    }):
        db_manager.init_db()
        listener = await asyncio.start_server(handle, "127.0.0.1", 0, start_serving=False)
        port = listener.sockets[0].getsockname()[1]
        async def launch():
            return await asyncio.create_subprocess_exec(binary, str(port), stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        async with listener:
            try:
                proc = await launch()
                proc.stdin.write(b"400 24\n")
                await proc.stdin.drain()
                assert (await asyncio.wait_for(proc.stdout.readline(), 15)).strip() == b"1"*24
                if fault == "before_send":
                    proc.kill()
                else:
                    await listener.start_serving()
                    await asyncio.wait_for(injected.wait(), 10)
                assert await asyncio.wait_for(proc.wait(), 5) != 0
                if handlers:
                    await asyncio.wait_for(asyncio.gather(*tuple(handlers)), 5)
                with closing(sqlite3.connect(spool)) as db:
                    expected = [json.loads(r[0]) for r in db.execute("SELECT frame FROM pending ORDER BY id")]
                    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                assert [r["fixture_id"] for r in expected] == list(range(400,424))
                if fault == "after_commit":
                    assert failures and records() == failures == expected[:len(failures)]
                else:
                    assert records() == []
                if fault == "before_send":
                    await listener.start_serving()
                proc = await launch()
                ack = []
                async with asyncio.timeout(20):
                    while len(ack) < len(expected):
                        line = await proc.stderr.readline()
                        if not line:
                            raise RuntimeError("Replacement producer exited early")
                        if line.startswith(b"{"):
                            ack.append(json.loads(line))
                proc.stdin.close()
                assert await asyncio.wait_for(proc.wait(), 5) == 0
                assert expected == ack == records()
                assert len({r["delivery_id"] for r in ack}) == 24
                with closing(sqlite3.connect(spool)) as db:
                    assert db.execute("SELECT count(*) FROM pending").fetchone() == (0,)
                    assert [r[0] for r in db.execute("SELECT delivery_id FROM retired ORDER BY seq")] == [r["delivery_id"] for r in expected[-3:]]
                with closing(sqlite3.connect(database)) as db:
                    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                print(json.dumps(dict(fault=fault, accepted=24, acknowledged=24, stored=24, pending=0)))
            finally:
                if proc and proc.returncode is None:
                    proc.kill()
                    await proc.wait()
                if handlers:
                    await asyncio.wait_for(asyncio.gather(*tuple(handlers)), 5)


if __name__ == "__main__":
    for fault in ("before_send", "during_frame", "after_commit"):
        with tempfile.TemporaryDirectory() as temp:
            asyncio.run(verify(Path(sys.argv[1]).resolve(), Path(temp), fault))
