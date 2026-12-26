"""Verify retry after a committed event loses its receipt on isolated loopback."""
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


async def verify(sender, directory):
    database = directory / "fixture.sqlite"
    lost = []
    connections = []
    corrupted = []
    handlers = set()

    def persisted():
        with closing(sqlite3.connect(database)) as db:
            return [json.loads(row[0]) for row in db.execute(
                "SELECT details_json FROM security_events ORDER BY id")]

    async def handle(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        connections.append(writer)
        original = writer.write

        def write(data):
            # The listener sends its identity proof first, then 65-byte receipts.
            if not lost and len(data) == 65:
                lost.extend(persisted())
                writer.transport.abort()
                return
            if not corrupted and len(data) == 65:
                corrupted.append(data)
                original(bytes([data[0] ^ 1]) + data[1:])
                return
            original(data)

        try:
            with patch.object(writer, "write", write):
                await server.handle_engine_connection(reader, writer)
        finally:
            handlers.discard(task)

    with patch.object(db_manager, "DB_PATH", database), patch.dict(os.environ, {
            "DASH_MODE": "production", "DPI_IPC_KEY": secrets.token_hex(32)}):
        db_manager.init_db()
        listener = await asyncio.start_server(handle, "127.0.0.1", 0)
        async with listener:
            port = listener.sockets[0].getsockname()[1]
            process = await asyncio.create_subprocess_exec(sender, str(port), stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                process.stdin.write(b"601 2\n")
                await process.stdin.drain()
                assert (await asyncio.wait_for(process.stdout.readline(), 10)).strip() == b"11"
                async with asyncio.timeout(15):
                    while len(persisted()) < 2:
                        await asyncio.sleep(.02)
                    # Witness output is emitted after the native sender verifies each receipt.
                    acknowledged = []
                    while len(acknowledged) < 2:
                        line = await process.stderr.readline()
                        if not line:
                            raise RuntimeError("Sender stopped before confirming both receipts")
                        if line.startswith(b"{"):
                            acknowledged.append(json.loads(line))
                process.stdin.close()
                assert await asyncio.wait_for(process.wait(), 5) == 0
                if handlers:
                    await asyncio.wait_for(asyncio.gather(*tuple(handlers)), 5)
                rows = persisted()
                assert [r["fixture_id"] for r in lost] == [601]
                assert [r["fixture_id"] for r in rows] == [601, 602]
                assert len(corrupted) == 1 and len(connections) >= 3 and acknowledged == rows
                assert lost[0]["delivery_id"] == rows[0]["delivery_id"]
                with closing(sqlite3.connect(database)) as db:
                    assert db.execute("SELECT count(*) FROM telemetry_receipts").fetchone() == (2,)
                    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                print(json.dumps(dict(accepted=2, committed_before_disconnect=1, acknowledged=2,
                                      unique_stored=2, connections=len(connections), integrity="ok")))
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(verify(Path(sys.argv[1]).resolve(), Path(temp)))
