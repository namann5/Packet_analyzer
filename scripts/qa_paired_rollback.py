"""Exercise the baseline and candidate engine/dashboard pairs against one temporary SQLite file."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import closing

import httpx
from scripts.qa_integrated_soak import port


def run(baseline, candidate, revision, root, candidate_archive=None):
    old = root/"old"
    archive = root/"dashboard.zip"
    subprocess.run(["git", "archive", "--format=zip", "-o", archive, revision, "dashboard", "db",
                    "ai_agent.py"], check=True)
    with zipfile.ZipFile(archive) as files:
        files.extractall(old)
    tree = Path(__file__).resolve().parents[1]
    current = tree
    if candidate_archive:
        current = root/"candidate"
        with zipfile.ZipFile(candidate_archive) as files:
            assert files.testzip() is None
            assert all(not name.lower().endswith((".db", ".sqlite", ".pcap", ".key"))
                       for name in files.namelist())
            files.extractall(current)
        candidate = current/"bin"/"dpi_engine.exe"
    password, operator, ipc_key = (secrets.token_hex(32) for _ in range(3))
    database = root/"qa.sqlite"
    env = dict(os.environ, DASH_MODE="production", DASH_DEMO_MODE="0", DASH_READER_PASSWORD=password,
               DASH_API_TOKEN=operator, DPI_IPC_KEY=ipc_key)
    boot = ("import sys,uvicorn; from pathlib import Path; from dashboard import db_manager;"
            "db_manager.DB_PATH=Path(sys.argv[1]);from dashboard import server;"
            "server.ENGINE_PORT=int(sys.argv[2]);uvicorn.run(server.app,host='127.0.0.1',port=int(sys.argv[3]))")
    expected_rules = []
    prev_flows = 0
    for stage, directory, engine in (("baseline", old, baseline), ("upgrade", current, candidate),
                                     ("rollback", old, baseline)):
        http, ipc = port(), port()
        server = subprocess.Popen([sys.executable, "-c", boot, database, str(ipc), str(http)], cwd=directory,
                                  env=dict(env, PYTHONPATH=str(directory)), stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{http}", auth=("reader", password),
                              trust_env=False, timeout=5) as client:
                deadline = time.monotonic()+20
                while time.monotonic()<deadline:
                    try:
                        client.get("/api/stats").raise_for_status()
                        break
                    except httpx.ConnectError:
                        if server.poll() is not None:
                            raise RuntimeError(stage+" dashboard exited during startup")
                        time.sleep(.1)
                assert sorted(r["value"] for r in client.get("/api/rules").json()) == expected_rules
                if stage != "rollback":
                    value = "192.0.2."+str(len(expected_rules)+1)
                    client.post("/api/rules", params=dict(kind="ip", value=value),
                                headers={"x-api-token":operator}).raise_for_status()
                    expected_rules.append(value)
                subprocess.run([engine, tree/"test_dpi.pcap", root/"out.pcap", "--ipc-port", str(ipc)],
                               cwd=root, env=env, stdout=subprocess.DEVNULL, check=True, timeout=30)
                with closing(sqlite3.connect(database)) as db:
                    deadline = time.monotonic()+5
                    while time.monotonic()<deadline:
                        flows = db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
                        if flows>prev_flows:
                            break
                        time.sleep(.05)
                    assert flows>prev_flows and db.execute("PRAGMA integrity_check").fetchone()==("ok",)
                    assert not db.execute("PRAGMA foreign_key_check").fetchall()
                    prev_flows = flows
                print(json.dumps(dict(stage=stage, rules=len(expected_rules), flows=flows, integrity="ok")))
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--revision", default="c1184cf")
    parser.add_argument("--candidate-archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.baseline.resolve(), args.candidate.resolve(), args.revision, Path(tmp), args.candidate_archive)
