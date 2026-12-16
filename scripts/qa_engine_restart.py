"""Verify signed native telemetry survives engine restarts against an isolated SQLite store."""
import asyncio
from contextlib import closing
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
from unittest.mock import patch

from dashboard import db_manager, server


async def verify(engine, capture, directory):
    database = directory / "restart.db"
    session_counts = []
    with patch.object(db_manager, "DB_PATH", database), patch.dict(os.environ, {
        "DPI_IPC_KEY": secrets.token_hex(32), "DASH_MODE": "production"
    }):
        db_manager.init_db()
        listener = await asyncio.start_server(server.handle_engine_connection, "127.0.0.1", 0)
        port = listener.sockets[0].getsockname()[1]
        async with listener:
            for _ in range(2):
                with closing(sqlite3.connect(database)) as db:
                    last_id = db.execute("SELECT MAX(id) FROM capture_sessions").fetchone()[0] or 0
                process = await asyncio.create_subprocess_exec(
                    engine, capture, directory / "out.pcap", "--block-app", "YouTube",
                    "--ipc-port", str(port), stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE)
                _, errors = await asyncio.wait_for(process.communicate(), 60)
                assert process.returncode == 0, errors[-1000:]
                async with asyncio.timeout(10):
                    while True:
                        with closing(sqlite3.connect(database)) as db:
                            row = db.execute("""SELECT s.id, COUNT(f.id) FROM capture_sessions s
                                JOIN flows f ON f.session_id=s.id WHERE s.id>? AND s.ended_at IS NOT NULL
                                GROUP BY s.id""", (last_id,)).fetchone()
                        if row:
                            session_counts.append(row)
                            break
                        await asyncio.sleep(.02)
        print("Completed authenticated native sessions and persisted flows:", session_counts)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(verify(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(temp)))
