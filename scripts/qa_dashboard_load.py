"""Loopback HTTP benchmark with synthetic data. Use --soak-seconds 1800 for endurance."""
import argparse
import asyncio
import json
import math
import multiprocessing as mp
import tempfile
from time import perf_counter

import httpx
import psutil
from scripts.qa_dashboard_cpu import serve


async def run(port, pid, soak):
    process = psutil.Process(pid)
    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False,
                                 limits=httpx.Limits(max_connections=200), timeout=30) as client:
        for clients, seconds in [(10, 4), (50, 4), (100, 4), (200, 4), (10, soak)]:
            if not seconds:
                continue
            times = []
            errors = 0
            peak = process.memory_info().rss
            start = perf_counter()
            process.cpu_percent()

            async def worker(i):
                nonlocal errors, peak
                while perf_counter() - start < seconds:
                    before = perf_counter()
                    try:
                        response = await client.get(("/api/stats", "/api/events")[i % 2])
                        response.raise_for_status()
                        response.json()
                    except (httpx.HTTPError, ValueError):
                        errors += 1
                    times.append(1000 * (perf_counter() - before))
                    i += 1
                    if len(times) % 100 == 0:
                        peak = max(peak, process.memory_info().rss)

            await asyncio.gather(*(worker(i) for i in range(clients)))
            elapsed = perf_counter() - start
            times.sort()
            print(json.dumps(dict(clients=clients, seconds=elapsed, requests=len(times), errors=errors,
                                  rps=len(times)/elapsed, mean_ms=sum(times)/len(times),
                                  p95_ms=times[math.ceil(.95*len(times))-1],
                                  p99_ms=times[math.ceil(.99*len(times))-1],
                                  cpu_core_pct=process.cpu_percent(), sampled_peak_mib=peak/2**20,
                                  final_rss_mib=process.memory_info().rss/2**20)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--soak-seconds", type=int, default=0)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        receive, send = mp.Pipe(False)
        stop = mp.Event()
        child = mp.Process(target=serve, args=(directory, send, stop))
        child.start()
        send.close()
        try:
            if not receive.poll(20):
                raise TimeoutError("Dashboard startup")
            asyncio.run(run(receive.recv(), child.pid, args.soak_seconds))
        finally:
            stop.set()
            child.join(10)
            if child.is_alive():
                child.terminate()
                child.join()
