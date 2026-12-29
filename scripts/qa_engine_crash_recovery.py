"""Kill an isolated replay after the receiver commits its first flow and verify restart."""
import argparse
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from unittest.mock import patch

from dashboard import db_manager, server


async def verify(engine, capture, root):
    database = root / "crash.sqlite"
    def query(sql, values=()):
        with closing(sqlite3.connect(database)) as db:
            return db.execute(sql, values).fetchone()[0]

    async def first_flow(minimum):
        async with asyncio.timeout(30):
            while True:
                session = await asyncio.to_thread(query, "SELECT MAX(session_id) FROM flows WHERE session_id>?", (minimum,))
                if session is not None:
                    return session
                await asyncio.sleep(.02)

    with patch.object(db_manager, "DB_PATH", database), patch.dict(os.environ, {
        "DPI_IPC_KEY": secrets.token_hex(32), "DASH_MODE": "production"
    }):
        db_manager.init_db()
        handlers = set()
        async def handle(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                await server.handle_engine_connection(reader, writer)
            finally:
                handlers.discard(task)
        listener = await asyncio.start_server(handle, "127.0.0.1", 0)
        async with listener:
            port = listener.sockets[0].getsockname()[1]
            async def start(name):
                return await asyncio.create_subprocess_exec(engine, capture, root/name, "--ipc-port", str(port),
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            proc = await start("first.pcap")
            try:
                first_session = await first_flow(0)
                assert proc.returncode is None
                proc.kill()
                await asyncio.wait_for(proc.wait(), 10)
                exit_code = proc.returncode
                assert exit_code != 0
                restart = time.monotonic()
                proc = await start("second.pcap")
                second_session = await first_flow(first_session)
                recovery = time.monotonic() - restart
                assert await asyncio.wait_for(proc.wait(), 60) == 0
                if handlers:
                    await asyncio.wait_for(asyncio.gather(*tuple(handlers)), 60)
                assert query("PRAGMA integrity_check") == "ok"
                assert query("SELECT ended_at IS NOT NULL FROM capture_sessions WHERE id=?", (first_session,)) == 1
                print(json.dumps(dict(killed_status=exit_code, first_session=first_session, resumed_session=second_session,
                    recovery_seconds=recovery, flows=query("SELECT COUNT(*) FROM flows"), integrity="ok")))
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("capture", type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(verify(args.engine.resolve(),args.capture.resolve(),Path(tmp)))
