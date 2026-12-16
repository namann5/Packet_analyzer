"""Run from the repository root with python -m scripts.qa_dashboard_cpu (requires psutil)."""

import asyncio
import json
import multiprocessing as mp
import socket
import tempfile
import time
from pathlib import Path

import httpx
import psutil


def serve(directory, ready, stop):
    import uvicorn
    from dashboard import db_manager, server

    server.DATA_DIR = Path(directory)
    db_manager.DB_PATH = server.DB_PATH = server.DATA_DIR / "qa.db"
    db_manager.init_db()
    server.ENGINE_PORT = 0
    with db_manager.get_db_connection() as db:
        db.executemany(
            "INSERT INTO security_events(session_id,type,src_ip,severity,details_json) "
            "VALUES(1,'QA','192.0.2.1','INFO','{}')", [()] * 100
        )
    db.close()
    config = uvicorn.Config(server.app, access_log=False, log_level="warning")
    service = uvicorn.Server(config)

    async def run(sock):
        task = asyncio.create_task(service.serve(sockets=[sock]))
        while not service.started and not task.done():
            await asyncio.sleep(.01)
        if service.started:
            ready.send(sock.getsockname()[1])
            while not stop.is_set() and not task.done():
                await asyncio.sleep(.1)
            service.should_exit = True
        await task

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server._cors_origins.append(f"http://127.0.0.1:{sock.getsockname()[1]}")
        asyncio.run(run(sock))


async def measure(port, pid):
    server_process = psutil.Process(pid)
    logical = psutil.cpu_count()
    host_ram = psutil.virtual_memory().total

    async def record_memory(operation):
        initial = server_process.memory_info()
        samples = [initial.rss]
        async def poll():
            while True:
                await asyncio.sleep(.025)
                samples.append(server_process.memory_info().rss)

        sampler = asyncio.create_task(poll())
        try:
            await operation
        finally:
            sampler.cancel()
            await asyncio.gather(sampler, return_exceptions=True)
        final = server_process.memory_info()
        samples.append(final.rss)
        mib = 1024 ** 2
        return dict(rss_start_mib=round(initial.rss / mib, 2),
                    rss_peak_sampled_mib=round(max(samples) / mib, 2),
                    rss_end_mib=round(final.rss / mib, 2),
                    private_end_mib=round(final.private / mib, 2) if hasattr(final, "private") else None,
                    lifetime_peak_mib=round(final.peak_wset / mib, 2) if hasattr(final, "peak_wset") else None,
                    end_pct_host_ram=round(100 * final.rss / host_ram, 3),
                    samples=len(samples))

    def cpu_seconds():
        sample = server_process.cpu_times()
        return sample.user + sample.system

    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
        for path in ("/api/stats", "/api/events"):
            (await client.get(path)).raise_for_status()
        for path in (None, "/api/stats", "/api/events"):
            start = time.perf_counter()
            before = cpu_seconds()
            if path is None:
                memory = await record_memory(asyncio.sleep(5))
                count = 0
            else:
                async def worker():
                    for _ in range(10):
                        (await client.get(path)).raise_for_status()

                memory = await record_memory(asyncio.gather(*(worker() for _ in range(30))))
                count = 300
            used = cpu_seconds() - before
            elapsed = time.perf_counter() - start
            pct = 100 * used / elapsed
            print(json.dumps(dict(workload=path or "idle", responses=count,
                                  elapsed_s=round(elapsed, 4), cpu_s=used,
                                  core_pct=round(pct, 2), logical_cpus=logical,
                                  machine_capacity_pct=round(pct / logical, 2), **memory)), flush=True)
    recovery = await record_memory(asyncio.sleep(10))
    print(json.dumps(dict(workload="10s after client close", host_ram_bytes=host_ram, **recovery)), flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qa-dashboard-cpu-") as directory:
        receive, send = mp.Pipe(duplex=False)
        stop = mp.Event()
        child = mp.Process(target=serve, args=(directory, send, stop))
        child.start()
        send.close()
        try:
            if not receive.poll(20):
                raise TimeoutError("Dashboard startup timed out")
            asyncio.run(measure(receive.recv(), child.pid))
        finally:
            stop.set()
            child.join(5)
            if child.is_alive():
                child.terminate()
                child.join()
            receive.close()
