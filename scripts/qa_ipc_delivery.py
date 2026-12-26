"""Compare native enqueue and socket-write witnesses with independently persisted fixture IDs."""
import asyncio
from collections import Counter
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


async def measure(binary, root):
    db_path = root/"delivery.sqlite"
    witness = root/"transmitted.jsonl"
    handlers = set()
    writers = set()
    async def handle(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        writers.add(writer)
        try:
            await server.handle_engine_connection(reader, writer)
        finally:
            handlers.discard(task)
            writers.discard(writer)
    def received():
        with closing(sqlite3.connect(db_path)) as db:
            return [json.loads(row[0])["fixture_id"] for row in
                    db.execute("SELECT details_json FROM security_events ORDER BY id")]
    with patch.object(db_manager, "DB_PATH", db_path), patch.dict(os.environ, {
        "DASH_MODE":"production", "DPI_IPC_KEY":secrets.token_hex(32)
    }), witness.open("wb") as trace:
        db_manager.init_db()
        listener = await asyncio.start_server(handle,"127.0.0.1",0)
        port = listener.sockets[0].getsockname()[1]
        child = await asyncio.create_subprocess_exec(binary,str(port),stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,stderr=trace)
        accepted = []
        offered = []
        marker_received = False
        async def batch(first, count):
            child.stdin.write(f"{first} {count}\n".encode())
            await child.stdin.drain()
            mask = (await asyncio.wait_for(child.stdout.readline(),10)).strip()
            assert len(mask)==count and set(mask)<=set(b"01"), mask[:40]
            offered.extend(range(first,first+count))
            accepted.extend(first+i for i, flag in enumerate(mask) if flag==ord("1"))
        async def wait_for_id(last):
            async with asyncio.timeout(20):
                while last not in await asyncio.to_thread(received):
                    await asyncio.sleep(.03)
        try:
            await batch(0,32)
            await wait_for_id(31)
            listener.close()
            for writer in tuple(writers):
                writer.transport.abort()
            await listener.wait_closed()
            if handlers:
                await asyncio.gather(*tuple(handlers))
            await batch(32,100)
            listener = await asyncio.start_server(handle,"127.0.0.1",port)
            probe = 132
            async with asyncio.timeout(15):
                while True:
                    await batch(probe,1)
                    await asyncio.sleep(.1)
                    if probe in await asyncio.to_thread(received):
                        break
                    probe += 1
            await batch(1000,16000)
            # A FIFO marker proves the sender has handled all preceding accepted IDs.
            async with asyncio.timeout(120):
                marker = 20000
                while True:
                    await batch(marker,1)
                    if accepted[-1]==marker:
                        break
                    marker += 1
                    await asyncio.sleep(.05)
                while marker not in await asyncio.to_thread(received):
                    await asyncio.sleep(.5)
                marker_received = True
        except TimeoutError:
            print("Delivery deadline expired", flush=True)
        finally:
            child.stdin.close()
            listener.close()
            try:
                await asyncio.wait_for(child.wait(),10)
            except TimeoutError:
                child.kill()
                await child.wait()
            if handlers:
                _, pending = await asyncio.wait(tuple(handlers), timeout=15)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending,return_exceptions=True)
            await listener.wait_closed()
    sent = [json.loads(s)["fixture_id"] for s in witness.read_text().splitlines() if s.startswith("{")]
    stored = received()
    multiplicities = Counter(stored)
    print(json.dumps(dict(marker_received=marker_received,offered=len(offered), accepted=len(accepted), acknowledged=len(sent),
        stored=len(stored), queue_rejections=len(offered)-len(accepted),
        accepted_without_ack=len(set(accepted)-set(sent)), ack_without_storage=len(set(sent)-set(stored)),
        storage_without_ack=len(set(stored)-set(sent)), duplicates=sum(v-1 for v in multiplicities.values()),
        received_order_matches_witness=stored==[v for v in sent if v in multiplicities])))
    assert accepted == sent == stored, "Enqueued, acknowledged and stored identities must match in order"
    assert len(stored) == len(set(stored)) and stored[:32] == list(range(32))
    assert marker_received, "accepted tail marker was not persisted within 120 seconds"


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(measure(Path(sys.argv[1]).resolve(),Path(temp)))
