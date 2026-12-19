"""Measure a stats read during an authorized rule write blocked on an isolated SQLite writer."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from unittest.mock import patch

import httpx
from dashboard import db_manager, server


async def measure(root):
    with patch.object(db_manager, "DB_PATH", root/"test.sqlite"), patch.dict(os.environ, {
        "DASH_MODE":"production", "DASH_API_TOKEN":"qa-operator", "DASH_READER_PASSWORD":"qa-reader"
    }):
        db_manager.init_db()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app),
                                     base_url="http://localhost", auth=("reader","qa-reader")) as client:
            for trial in range(5):
                ready = threading.Event()
                def lock():
                    with closing(sqlite3.connect(db_manager.DB_PATH)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        ready.set()
                        time.sleep(.4)
                        conn.rollback()
                thread = threading.Thread(target=lock)
                thread.start()
                await asyncio.to_thread(ready.wait, 3)
                assert ready.is_set()
                start = time.perf_counter()
                write = asyncio.create_task(client.post("/api/rules", params={
                    "kind":"ip","value":f"192.0.2.{trial+1}"}, headers={"x-api-token":"qa-operator"}))
                await asyncio.sleep(.02)
                lag = time.perf_counter()-start-.02
                response = await client.get("/api/stats")
                elapsed = time.perf_counter()-start
                response.raise_for_status()
                (await write).raise_for_status()
                thread.join()
                print(json.dumps(dict(trial=trial, loop_lag_ms=lag*1000, stats_from_start_ms=elapsed*1000)))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(measure(Path(tmp)))
