"""Restart the isolated dashboard mid-replay and verify new signed telemetry while the same engine runs."""
import asyncio
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import tempfile
import time

import httpx
import websockets

from scripts.qa_integrated_soak import port


async def verify(engine, root):
    source = (Path(__file__).resolve().parents[1]/"test_dpi.pcap").read_bytes()
    capture = root/"input.pcap"
    with capture.open("wb") as stream:
        stream.write(source[:24])
        chunk = source[24:]*100
        for _ in range(130):
            stream.write(chunk)
    ipc, http = port(), port()
    password = secrets.token_hex(32)
    env = dict(os.environ, DASH_MODE="production", DASH_DEMO_MODE="0", DPI_IPC_KEY=secrets.token_hex(32),
               DASH_READER_PASSWORD=password, DASH_API_TOKEN=secrets.token_hex(32))
    database = root/"test.sqlite"
    boot = ("import sys,uvicorn;from pathlib import Path;from dashboard import db_manager;"
            "db_manager.DB_PATH=Path(sys.argv[1]);from dashboard import server;"
            "server.ENGINE_PORT=int(sys.argv[2]);uvicorn.run(server.app,host='127.0.0.1',port=int(sys.argv[3]))")
    base = f"http://127.0.0.1:{http}"
    auth = {"Authorization":"Basic "+base64.b64encode(f"reader:{password}".encode()).decode()}
    dashboard = child = None
    try:
        async with httpx.AsyncClient(base_url=base, headers=auth, trust_env=False) as client:
            async def start():
                nonlocal dashboard
                dashboard = await asyncio.create_subprocess_exec(sys.executable, "-c", boot, str(database),
                    str(ipc), str(http), env=env, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                async with asyncio.timeout(20):
                    while True:
                        try:
                            (await client.get("/api/stats")).raise_for_status()
                            return
                        except httpx.ConnectError:
                            if dashboard.returncode is not None:
                                raise RuntimeError("dashboard exited before readiness")
                            await asyncio.sleep(.05)
            async def wait_flow(after):
                async with asyncio.timeout(30):
                    while child.returncode is None:
                        with closing(sqlite3.connect(database)) as db:
                            row = db.execute("SELECT MAX(session_id) FROM flows WHERE session_id>?",(after,)).fetchone()
                        if row[0]:
                            return row[0]
                        await asyncio.sleep(.05)
                    raise RuntimeError("engine stopped before delivering telemetry")
            await start()
            with (root/"engine.log").open("wb") as log:
                child = await asyncio.create_subprocess_exec(str(engine), str(capture), str(root/"out.pcap"),
                    "--ipc-port",str(ipc),"--block-app","YouTube",env=env,stdout=log,stderr=log)
                session = await wait_flow(0)
                # Leave a real WebSocket unread while the native engine is sending.
                async with websockets.connect(base.replace("http:", "ws:")+"/ws",extra_headers=auth,max_queue=1):
                    r = await client.post("/api/rules",params=dict(kind="ip",value="192.0.2.77"),
                                          headers={"x-api-token":env["DASH_API_TOKEN"]})
                    r.raise_for_status()
                    lost_at = time.monotonic()
                    dashboard.terminate()
                    await dashboard.wait()
                    # Restart independently of the stalled client closing its old socket.
                    await start()
                    new_session = await wait_flow(session)
                    recovery = time.monotonic()-lost_at
                assert any(r["value"]=="192.0.2.77" for r in (await client.get("/api/rules")).json())
                assert await asyncio.wait_for(child.wait(),180)==0
            output = (root/"engine.log").read_bytes()
            packets, forward, blocked = (int(re.search(label+rb":\s*(\d+)",output)[1])
                                         for label in (b"Total Packets", b"Forwarded", b"Dropped/Blocked"))
            assert packets==77*13000==forward+blocked
            with closing(sqlite3.connect(database)) as db:
                flows = db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
                assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
            print(json.dumps(dict(engine_pid=child.pid, packets=packets, forwarded=forward, blocked=blocked,
                                  before_session=session, after_session=new_session, recovery_seconds=recovery,
                                  received_flow_rows=flows)))
    finally:
        for process in (child,dashboard):
            if process and process.returncode is None:
                process.kill()
                await process.wait()


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(verify(Path(sys.argv[1]).resolve(),Path(tmp)))
