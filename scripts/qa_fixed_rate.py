"""Fixed-rate, authenticated HTTP clients with one WebSocket each, split across processes."""
import argparse
import asyncio
import json
from contextlib import redirect_stdout
import sys
import multiprocessing as mp
from pathlib import Path
import ssl
import tempfile
import time

import httpx
import websockets

from scripts.qa_dashboard_workload import pct
from scripts.qa_request_timing import serve


async def load(pipe, base, shard, shards):
    context = ssl.create_default_context()
    auth = httpx.BasicAuth("reader", "qa-reader")
    headers = {"Authorization": "Basic cmVhZGVyOnFhLXJlYWRlcg=="}
    for count in (10, 50, 100, 200):
        clients = {}
        sockets = []
        try:
            for i in range(shard, count, shards):
                clients[i] = httpx.AsyncClient(base_url=base, auth=auth, trust_env=False,
                                               verify=context, timeout=5)
                ws = await websockets.connect(base.replace("http:", "ws:")+"/ws", extra_headers=headers)
                sockets.append(ws)
                assert "total_packets" in json.loads(await asyncio.wait_for(ws.recv(), 5))
            pipe.send(len(sockets))
            start = pipe.recv()
            results = []

            async def worker(i, client):
                for tick in range(8):
                    due = start + tick + i/count
                    await asyncio.sleep(max(0, due-time.perf_counter()))
                    before = time.perf_counter()
                    route = ("/api/stats", "/api/events")[(i+tick)%2]
                    try:
                        response = await client.get(route)
                        response.raise_for_status()
                        data = response.json()
                        ok = isinstance(data, list) if route == "/api/events" else "total_packets" in data
                        app = float(response.headers["x-qa-app-ms"])
                    except (httpx.HTTPError, ValueError, KeyError):
                        ok, app = False, 0
                    end = time.perf_counter()
                    results.append(((end-before)*1000, (before-due)*1000, (end-due)*1000, app, ok))

            await asyncio.gather(*(worker(i, c) for i, c in clients.items()))
            pipe.send(results)
        finally:
            await asyncio.gather(*(ws.close() for ws in sockets), *(c.aclose() for c in clients.values()))


def run(*args):
    asyncio.run(load(*args))


def receive(pipe):
    if not pipe.poll(45):
        raise TimeoutError("load process stalled")
    return pipe.recv()


def start_server(*args):
    with redirect_stdout(sys.stderr):
        serve(*args)


def trial(directory, repetition, shards=4):
    rx, tx = mp.Pipe(False)
    stop = mp.Event()
    server = mp.Process(target=start_server, args=(Path.cwd(), directory, tx, stop))
    server.start()
    workers = []
    passed = True
    try:
        base = f"http://127.0.0.1:{receive(rx)}"
        pipes = []
        for shard in range(shards):
            parent, child = mp.Pipe()
            worker = mp.Process(target=run, args=(child, base, shard, shards))
            worker.start()
            workers.append(worker)
            pipes.append(parent)
        with httpx.Client(base_url=base, auth=("reader", "qa-reader"), trust_env=False) as observer:
            for count in (10, 50, 100, 200):
                assert sum(receive(p) for p in pipes) == count
                observer.get("/qa-observations").raise_for_status()
                start = time.perf_counter()+.25
                for pipe in pipes:
                    pipe.send(start)
                samples = [row for p in pipes for row in receive(p)]
                assert len(samples) == count*8
                metrics = observer.get("/qa-observations").raise_for_status().json()
                for key, values in zip(("http", "lag", "scheduled", "app"), zip(*samples)):
                    for percentile in (50, 95, 99):
                        metrics[f"{key}_p{percentile}_ms"] = pct(values, percentile/100)
                errors = sum(not r[-1] for r in samples)
                passed &= (errors == 0 and metrics["db_errors"] == 0 and
                           metrics["http_p95_ms"] < 50 and metrics["http_p99_ms"] < 200)
                print(json.dumps(dict(rep=repetition, shards=shards, clients=count, offered_rps=count,
                                      requests=len(samples), errors=errors,
                                      **metrics)), flush=True)
    finally:
        stop.set()
        for process in workers+[server]:
            process.join(8)
            if process.is_alive():
                process.terminate()
                process.join()
    return passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shards", nargs="+", type=int, choices=(1, 4), default=[4])
    args = parser.parse_args()
    passed = True
    for repetition in range(1, 6):
        for shards in args.shards[::1 if repetition % 2 else -1]:
            with tempfile.TemporaryDirectory() as temp:
                passed &= trial(temp, repetition, shards)
    if not passed:
        sys.exit("One or more HTTP latency or error gates failed; see all trial records")
