"""Pace native staged offers and reconcile durable acknowledgments on loopback."""
import argparse
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import statistics
import sys
import tempfile
import time

import httpx
import psutil

from scripts.qa_integrated_soak import port
from scripts.qa_dashboard_workload import pct


def disk_bytes(directory, pattern="outbox.sqlite*"):
    total = 0
    for path in directory.glob(pattern):
        try:
            total += path.stat().st_size
        except FileNotFoundError:
            pass  # A journal can disappear between directory scan and stat.
    return total


async def stage(binary, directory, rate, seconds, sample_log=None):
    database, spool = directory/"db.sqlite", directory/"outbox.sqlite"
    ipc, http = port(), port()
    password = secrets.token_hex(20)
    env = dict(os.environ, DASH_MODE="production", DASH_DEMO_MODE="0", DASH_READER_PASSWORD=password,
               DPI_IPC_KEY=secrets.token_hex(32), DPI_IPC_OUTBOX=str(spool), DPI_IPC_OUTBOX_MIB="4")
    bootstrap = ("from pathlib import Path;import sys,uvicorn;from dashboard import db_manager,server;"
                 "db_manager.DB_PATH=Path(sys.argv[1]);server.ENGINE_PORT=int(sys.argv[2]);"
                 "uvicorn.run(server.app,host='127.0.0.1',port=int(sys.argv[3]),log_level='error',access_log=False)")
    dashboard = await asyncio.create_subprocess_exec(sys.executable, "-c", bootstrap, str(database),
        str(ipc), str(http), env=env, stdout=asyncio.subprocess.DEVNULL)
    sender = None
    async with httpx.AsyncClient(auth=("reader", password), trust_env=False) as client:
        url = f"http://127.0.0.1:{http}/api/stats"
        try:
            async with asyncio.timeout(20):
                while True:
                    try:
                        (await client.get(url)).raise_for_status()
                        break
                    except httpx.ConnectError:
                        await asyncio.sleep(.1)
            with (directory/"witness.log").open("wb") as witness:
                sender = await asyncio.create_subprocess_exec(binary, str(ipc), "--staged",
                    env={**env, "DPI_QA_BATCH_PROFILE": "1"},
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=witness)
                processes = [psutil.Process(p.pid) for p in (dashboard, sender)]
                for p in processes:
                    p.cpu_percent()
                offered = staged = peak = 0
                samples = []
                latency = []
                start = time.perf_counter()
                for tick in range(seconds*10):
                    await asyncio.sleep(max(0, start+tick/10-time.perf_counter()))
                    count = (tick+1)*rate//10-offered
                    sender.stdin.write(f"{offered} {count}\n".encode())
                    await sender.stdin.drain()
                    mask, depth, durable, rejected, ack = (await asyncio.wait_for(sender.stdout.readline(), 10)).split()
                    assert len(mask) == count
                    offered += count
                    staged += mask.count(b"1")
                    peak = max(peak, int(depth))
                    if tick%10 == 9:
                        before = time.perf_counter()
                        (await client.get(url)).raise_for_status()
                        latency.append(1000*(time.perf_counter()-before))
                        samples.append(dict(elapsed=time.perf_counter()-start, offered=offered, staged=staged,
                            durable=int(durable), rejected=int(rejected), acknowledged=int(ack), depth=int(depth),
                            disk=disk_bytes(directory), database=disk_bytes(directory, "db.sqlite*"),
                            journal=disk_bytes(directory, "*-journal"), api_ms=latency[-1],
                            backlog=offered-int(ack)-int(rejected),
                            cpu=[p.cpu_percent() for p in processes], rss=[p.memory_info().rss for p in processes]))
                        if sample_log is not None:
                            print(json.dumps(samples[-1]), file=sample_log, flush=True)
                end = time.perf_counter()
                sender.stdin.close()
                assert await asyncio.wait_for(sender.wait(), 45) == 0
            # The per-event witness can be several GiB after an hour. The sender
            # emits its counters on shutdown, after all per-event confirmations.
            with (directory/"witness.log").open("rb") as witness:
                witness.seek(max(0, witness.seek(0, os.SEEK_END) - 4096))
                text = witness.read().decode("utf-8", errors="replace")
            accepted, rejected, completed = map(int, re.search(
                r"accepted=(\d+) rejected=(\d+) completed_deliveries=(\d+)", text).groups())
            batches, receipt_ms, retirement_ms = re.search(
                r"\[profile\] batches=(\d+) receipt_ms=([\d.eE+-]+) retirement_ms=([\d.eE+-]+)", text).groups()
            assert offered == accepted + rejected and accepted <= staged
            queue_rejected, storage_rejected = map(int, re.search(
                r"staging_rejected=(\d+) storage_rejected=(\d+)", text).groups())
            assert queue_rejected == offered - staged
            assert storage_rejected == staged - accepted
            assert 0 <= completed <= accepted
            initial_pending = accepted-completed
            if initial_pending:
                # A synchronous marker sits behind all pending rows and provides a FIFO drain barrier.
                sender = await asyncio.create_subprocess_exec(binary, str(ipc), env=env,
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                async def drain():
                    while True:
                        sender.stdin.write(b"2000000000 1\n")
                        await sender.stdin.drain()
                        if (await sender.stdout.readline()).strip() == b"1":
                            break
                        assert await sender.stderr.readline()
                    while True:
                        line = await sender.stderr.readline()
                        assert line
                        if line.startswith(b"{") and json.loads(line)["fixture_id"] == 2000000000:
                            break
                    sender.stdin.close()
                    await sender.communicate()
                await asyncio.wait_for(drain(), 180)
            recovery = time.perf_counter()-end
            with closing(sqlite3.connect(database)) as conn, closing(sqlite3.connect(spool)) as out:
                assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                assert out.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                assert out.execute("SELECT COUNT(*) FROM pending").fetchone()[0] == 0
                stored = conn.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0]
                assert stored == accepted+bool(initial_pending)
                assert conn.execute("SELECT COUNT(DISTINCT json_extract(details_json,'$.fixture_id')) FROM security_events").fetchone()[0] == stored
            first = samples[:60]
            last = samples[-60:]
            growth = statistics.median(s["backlog"] for s in last) - statistics.median(s["backlog"] for s in first)
            span = statistics.mean(s["elapsed"] for s in last) - statistics.mean(s["elapsed"] for s in first)
            # Allow one producer tick of phase jitter between the two windows.
            stable = seconds >= 900 and rejected == 0 and end-start <= seconds+1 and growth <= rate/10
            result = dict(rate=rate, offered=offered, staged=staged, accepted=accepted,
                rejected=rejected, staging_rejected=queue_rejected, storage_rejected=storage_rejected,
                ack_at_exit=completed, acknowledged_after_drain=accepted, saved_excluding_marker=stored-int(bool(initial_pending)),
                peak_depth=peak, offer_seconds=end-start, recovery_seconds=recovery,
                backlog_window_growth=growth, backlog_slope_per_second=growth/span if span else None,
                successful_batches=int(batches), receipt_ms_total=float(receipt_ms),
                retirement_ms_total=float(retirement_ms),
                stable=stable, api_p95_ms=pct(latency,.95), samples=samples)
            print(json.dumps(result), flush=True)
            return stable
        finally:
            for process in (sender, dashboard):
                if process and process.returncode is None:
                    process.terminate()
                    await process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--rates", type=int, nargs="+", default=[400, 1200, 2400, 4800, 9600])
    parser.add_argument("--qualify-hour", action="store_true",
                        help="Run 15-minute trials then an hour at the highest stable rate")
    parser.add_argument("--sample-directory", type=Path,
                        help="Keep per-second evidence even when a later assertion fails")
    args = parser.parse_args()
    def trial(rate, duration):
        with tempfile.TemporaryDirectory() as temp:
            if args.sample_directory:
                args.sample_directory.mkdir(exist_ok=True, parents=True)
                with (args.sample_directory / f"{rate}-{duration}.jsonl").open("x", encoding="utf8") as log:
                    return asyncio.run(stage(args.binary.resolve(), Path(temp), rate, duration, log))
            return asyncio.run(stage(args.binary.resolve(), Path(temp), rate, duration))

    if args.qualify_hour:
        stable_rates = [rate for rate in sorted(set(args.rates)) if trial(rate, 900)]
        if not stable_rates:
            for rate in (2000, 1000):
                if rate < min(args.rates) and trial(rate, 900):
                    stable_rates.append(rate)
                    break
        if not stable_rates or not trial(max(stable_rates), 3600):
            sys.exit("No verified stable one-hour operating rate")
    else:
        for rate in args.rates:
            trial(rate, args.seconds)
