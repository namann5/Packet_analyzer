"""Measure matched per-request app and outside-app durations in the existing load fixture."""
import argparse
from collections import defaultdict
import json
import multiprocessing
from pathlib import Path
import sys
import tempfile
import time
import asyncio
import httpx
import uvicorn

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
from scripts import qa_dashboard_workload as workload


class TimedApplication:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start = time.perf_counter()

        async def timed_send(message):
            if message["type"] == "http.response.start":
                elapsed_ms = 1000 * (time.perf_counter() - start)
                message["headers"] = list(message["headers"]) + [(b"x-qa-app-ms", str(elapsed_ms).encode())]
            await send(message)
        return await self.app(scope, receive, timed_send)


def serve(tree, directory, pipe, stop):
    config = uvicorn.Config
    def timed_config(app, **kwargs):
        return config(TimedApplication(app), **kwargs)
    uvicorn.Config = timed_config
    workload.serve(tree, directory, pipe, stop)


async def run(port, pid, independent_clients):
    original = httpx.AsyncClient.get
    samples = defaultdict(list)
    slots = []
    assigned = {}
    if independent_clients:
        slots = [httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}",
                 auth=httpx.BasicAuth("reader", "qa-reader"), trust_env=False, timeout=5)
                 for _ in range(200)]
    async def timed_get(client, path, **kwargs):
        if slots and path in ("/api/stats", "/api/events"):
            task = asyncio.current_task()
            if task not in assigned:
                assigned[task] = slots[len(assigned)]
            client = assigned[task]
        elif path == "/qa-observations":
            assigned.clear()
        response = await original(client, path, **kwargs)
        if path == "/qa-observations":
            if samples:
                for route, times in samples.items():
                    for label, offset in (("total_ms",0),("asgi_to_headers_ms",1),("outside_ms",2)):
                        values = [s[offset] for s in times]
                        print(json.dumps(dict(route=route, samples=len(times), metric=label,
                                   p50=workload.pct(values,.5),p95=workload.pct(values,.95),
                                   p99=workload.pct(values,.99))), flush=True)
                samples.clear()
        elif "x-qa-app-ms" in response.headers:
            full = response.elapsed.total_seconds()*1000
            app = float(response.headers["x-qa-app-ms"])
            samples[path].append((full,app,full-app))
        return response
    httpx.AsyncClient.get = timed_get
    try:
        await workload.benchmark(port,pid,8)
    finally:
        httpx.AsyncClient.get = original
        await asyncio.gather(*(slot.aclose() for slot in slots))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tree", type=Path)
    parser.add_argument("--independent-clients", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        rx,tx=multiprocessing.Pipe(False)
        stop=multiprocessing.Event()
        tree=args.tree.resolve()
        worker=multiprocessing.Process(target=serve,args=(tree,directory,tx,stop))
        worker.start()
        try:
            if not rx.poll(20):
                raise TimeoutError("dashboard startup")
            asyncio.run(run(rx.recv(),worker.pid,args.independent_clients))
        finally:
            stop.set()
            worker.join(8)
            if worker.is_alive():
                worker.terminate()
                worker.join()
