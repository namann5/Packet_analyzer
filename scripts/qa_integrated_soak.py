"""Exercise signed engine IPC, SQLite, HTTP and WebSockets on loopback."""
import argparse
import asyncio
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import sys
import tempfile
import time

import httpx


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def run(engine, capture, minutes, directory):
    import psutil
    import websockets
    http_port, ipc_port = port(), port()
    database = directory / "soak.sqlite"
    password = secrets.token_hex(24)
    env = dict(os.environ, DASH_MODE="production", DASH_DEMO_MODE="0",
               DPI_IPC_KEY=secrets.token_hex(32), DASH_READER_PASSWORD=password)
    # Set the test database and port before application startup.
    bootstrap = ("import sys,uvicorn; from pathlib import Path; from dashboard import db_manager;"
                 "db_manager.DB_PATH=Path(sys.argv[1]); from dashboard import server;"
                 "server.ENGINE_PORT=int(sys.argv[2]);"
                 "uvicorn.run(server.app,host='127.0.0.1',port=int(sys.argv[3]),log_level='warning')")
    url = f"http://127.0.0.1:{http_port}/api/stats"
    auth = {"Authorization": "Basic " + base64.b64encode(f"reader:{password}".encode()).decode()}
    spool = directory / "outbox.sqlite"
    env.update(DPI_IPC_OUTBOX=str(spool), DPI_IPC_OUTBOX_MIB="4")
    accepted_total = rejected_total = 0
    start = time.monotonic()
    window_start = previous_sample = start
    cycles = snapshots = 0
    total_packets = total_forwarded = total_blocked = 0
    restarted = False
    child = dashboard = None
    try:
        async with httpx.AsyncClient(headers=auth, trust_env=False, timeout=5) as client:
            while previous_sample-window_start < minutes*60:
                if dashboard is None:
                    dashboard = await asyncio.create_subprocess_exec(sys.executable, "-c", bootstrap,
                        str(database), str(ipc_port), str(http_port), env=env,
                        stdout=asyncio.subprocess.DEVNULL)
                    async with asyncio.timeout(20):
                        while True:
                            try:
                                (await client.get(url)).raise_for_status()
                                break
                            except httpx.ConnectError:
                                if dashboard.returncode is not None:
                                    raise RuntimeError("dashboard exited during startup")
                                await asyncio.sleep(.1)
                async with websockets.connect(f"ws://127.0.0.1:{http_port}/ws",
                                              extra_headers=auth, max_queue=1) as ws:
                    child = await asyncio.create_subprocess_exec(str(engine), str(capture),
                        str(directory/"out.pcap"), "--ipc-port", str(ipc_port),
                        "--block-app", "YouTube", env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                    output, errors = await asyncio.wait_for(child.communicate(), 90)
                    assert child.returncode == 0, output[-800:]
                    def counter(label):
                        return int(re.search(re.escape(label) + rb":\s*(\d+)", output)[1])
                    packets, forwarded, blocked = map(counter, (b"Total Packets", b"Forwarded", b"Dropped/Blocked"))
                    assert packets > 0 and packets == forwarded + blocked
                    total_packets += packets
                    total_forwarded += forwarded
                    total_blocked += blocked
                    child = None
                    data = json.loads(await asyncio.wait_for(ws.recv(), 10))
                    assert isinstance(data, dict)
                    snapshots += 1
                before = time.perf_counter()
                (await client.get(url)).raise_for_status()
                latency = 1000*(time.perf_counter()-before)
                with closing(sqlite3.connect(database)) as db:
                    sessions, flows = (db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]
                                       for table in ("capture_sessions", "flows"))
                counts = re.search(rb"accepted=(\d+) rejected=(\d+) completed_deliveries=(\d+)", errors)
                assert counts, errors[-800:]
                causes = re.search(rb"staging_rejected=(\d+) storage_rejected=(\d+)", errors)
                assert causes, errors[-800:]
                stage_rejections, storage_rejections = map(int, causes.groups())
                assert stage_rejections + storage_rejections == int(counts[2])
                accepted_total += int(counts[1])
                rejected_total += int(counts[2])
                with closing(sqlite3.connect(database)) as db:
                    db.execute("ATTACH DATABASE ? AS spool", (str(spool),))
                    pending = db.execute("SELECT COUNT(*) FROM spool.pending").fetchone()[0]
                    saved = db.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0]
                    overlap = db.execute("SELECT COUNT(*) FROM spool.pending WHERE json_extract(frame,'$.delivery_id') IN (SELECT delivery_id FROM telemetry_receipts)").fetchone()[0]
                    assert accepted_total == pending + saved - overlap, (accepted_total, pending, saved, overlap)
                    integrity = db.execute("PRAGMA quick_check").fetchone()[0]
                    assert integrity == "ok"
                proc = psutil.Process(dashboard.pid)
                usage = proc.cpu_times()
                cycles += 1
                now = time.monotonic()
                gap = now-previous_sample
                if gap > 90:  # The engine invocation itself has a 90-second deadline.
                    window_start = now
                    restarted = False
                previous_sample = now
                print(json.dumps(dict(accepted=accepted_total, rejected=rejected_total, stored=saved, pending=pending, awaiting_retirement=overlap, integrity=integrity, seconds=now-start, sample_gap=gap, continuous_seconds=now-window_start, engine_runs=cycles,
                      stage_rejections=stage_rejections, storage_rejections=storage_rejections,
                      ws_snapshots=snapshots, sessions=sessions, flows=flows, db_bytes=database.stat().st_size,
                      dashboard_pid=dashboard.pid, dashboard_rss=proc.memory_info().rss,
                      dashboard_handles=proc.num_handles() if os.name=="nt" else proc.num_fds(),
                      dashboard_cpu_seconds=usage.user+usage.system, api_ms=latency, packets=total_packets,
                      forwarded=total_forwarded, blocked=total_blocked)), flush=True)
                if not restarted and minutes*30 <= now-window_start < minutes*60:
                    dashboard.terminate()
                    await dashboard.wait()
                    dashboard = None
                    restarted = True
                await asyncio.sleep(1)
            # Append a marker after the last replay and require its authenticated receipt.
            # FIFO order makes this an explicit deadline for every prior pending row.
            sender = engine.with_name("qa_ipc_sender" + engine.suffix)
            child = await asyncio.create_subprocess_exec(str(sender), str(ipc_port), env=env,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            marker = 2000000000
            async with asyncio.timeout(600):
                # A full database may temporarily refuse admission. Keep counting these offers.
                while True:
                    child.stdin.write(f"{marker} 1\n".encode())
                    await child.stdin.drain()
                    mask = (await child.stdout.readline()).strip()
                    if mask == b"1":
                        accepted_total += 1
                        break
                    assert mask == b"0", mask
                    rejected_total += 1
                    # Consume a confirmation so a full stderr pipe cannot stall the drainer.
                    assert await child.stderr.readline()
                while True:
                    line = await child.stderr.readline()
                    assert line, "drainer exited before marker receipt"
                    if line.startswith(b"{") and json.loads(line).get("fixture_id") == marker:
                        break
                child.stdin.close()
                await child.communicate()
                assert child.returncode == 0
            with closing(sqlite3.connect(database)) as db:
                db.execute("ATTACH DATABASE ? AS spool", (str(spool),))
                pending = db.execute("SELECT COUNT(*) FROM spool.pending").fetchone()[0]
                saved = db.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0]
                assert saved == accepted_total and pending == 0, (saved, accepted_total, pending)
                assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            print(json.dumps(dict(event="drained", accepted=accepted_total, stored=saved,
                                  rejected=rejected_total, pending=pending, integrity="ok")), flush=True)
            if rejected_total:
                raise RuntimeError(f"Endurance rejected {rejected_total} telemetry offers")
    finally:
        for process in (child, dashboard):
            if process and process.returncode is None:
                process.terminate()
                await process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--minutes", type=float, default=60)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(run(args.engine.resolve(), args.capture.resolve(), args.minutes, Path(temp)))
