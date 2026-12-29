"""Closed-loop dashboard reads with WebSockets and paced durable telemetry on an isolated database."""
import argparse
from collections import defaultdict
from functools import wraps
import threading
import asyncio
from contextlib import asynccontextmanager, suppress
import json
import math
import multiprocessing
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time

import httpx
import psutil
import websockets


def pct(values, fraction):
    return sorted(values)[max(0, math.ceil(len(values)*fraction)-1)] if values else None


def profile_server(server, db):
    """Instrument only the isolated QA server. Durations overlap and must not be summed."""
    import fastapi.routing
    from concurrent.futures import ThreadPoolExecutor

    samples = defaultdict(list)
    lock = threading.Lock()

    def record(name, start):
        duration = 1000*(time.perf_counter()-start)
        with lock:
            samples[name].append(duration)

    def trace(target, attr, label):
        original = getattr(target, attr)

        @wraps(original)
        def sync(*args, **kwargs):
            start = time.perf_counter()
            try:
                return original(*args, **kwargs)
            finally:
                record(label, start)

        @wraps(original)
        async def asynchronous(*args, **kwargs):
            start = time.perf_counter()
            try:
                return await original(*args, **kwargs)
            finally:
                record(label, start)

        setattr(target, attr, asynchronous if asyncio.iscoroutinefunction(original) else sync)

    trace(db, "get_db_connection", "connect")
    trace(db, "get_recent_events", "events_read_including_connect")
    trace(server, "_reader_authenticated", "reader_auth")
    trace(server.manager, "broadcast", "websocket_fanout")
    trace(fastapi.routing, "serialize_response", "response_validation_serialization")
    submit = ThreadPoolExecutor.submit

    def timed_submit(pool, fn, /, *args, **kwargs):
        start = time.perf_counter()

        def work():
            record("executor_wait", start)
            return fn(*args, **kwargs)
        return submit(pool, work)

    ThreadPoolExecutor.submit = timed_submit

    def read():
        with lock:
            data = dict(samples)
            samples.clear()
        return {name: dict(count=len(times), p95_ms=pct(times, .95), p99_ms=pct(times, .99))
                for name, times in data.items()}

    return read


def serve(tree, directory, pipe, stop):
    sys.path.insert(0,str(tree))
    import uvicorn
    from dashboard import db_manager, server
    os.environ.update(DASH_MODE="production", DASH_READER_PASSWORD="qa-reader", DASH_DEMO_MODE="0")
    db_manager.DB_PATH = Path(directory)/"workload.sqlite"
    server.ENGINE_PORT = 0
    marks = {"lag":[], "writes":[], "db_errors":0}
    profile = profile_server(server, db_manager) if os.getenv("QA_PROFILE") == "1" else None
    original = server.app.router.lifespan_context
    async def ticker():
        while True:
            start = time.perf_counter()
            await asyncio.sleep(.02)
            marks["lag"].append(max(0,(time.perf_counter()-start-.02)*1000))
    async def ingest():
        i=0
        while True:
            start=time.perf_counter()
            event={"event":"app_classified","app":"QA","bytes":64,"five_tuple":{"src_port":1000+i%100}}
            try:
                if hasattr(server.state,"ingest_async"):
                    await server.state.ingest_async(event,1)
                else:
                    server.state.ingest(event)
                marks["writes"].append((time.perf_counter()-start)*1000)
            except sqlite3.Error:
                marks["db_errors"]+=1
            i+=1
            await asyncio.sleep(max(0,.05-(time.perf_counter()-start)))
    @asynccontextmanager
    async def lifespan(app):
        async with original(app):
            tasks=[asyncio.create_task(f()) for f in (ticker,ingest)]
            try:
                yield
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
    server.app.router.lifespan_context=lifespan
    @server.app.get("/qa-observations")
    async def observe():
        result=dict(loop_p99_ms=pct(marks["lag"],.99),write_p99_ms=pct(marks["writes"],.99),
                    commits=len(marks["writes"]),db_errors=marks["db_errors"])
        if profile:
            result["profile"] = profile()
        marks.update(lag=[],writes=[],db_errors=0)
        return result
    launcher=uvicorn.Server(uvicorn.Config(server.app,log_level="error",access_log=False))
    async def run(sock):
        task=asyncio.create_task(launcher.serve(sockets=[sock]))
        while not task.done() and not launcher.started:
            await asyncio.sleep(.02)
        if launcher.started:
            pipe.send(sock.getsockname()[1])
            while not stop.is_set():
                await asyncio.sleep(.05)
            launcher.should_exit=True
        await task
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        asyncio.run(run(sock))


async def benchmark(port,pid,seconds):
    base=f"http://127.0.0.1:{port}"
    process=psutil.Process(pid)
    auth=httpx.BasicAuth("reader","qa-reader")
    headers={"Authorization":"Basic cmVhZGVyOnFhLXJlYWRlcg=="}
    async with httpx.AsyncClient(base_url=base,auth=auth,trust_env=False,
                                 limits=httpx.Limits(max_connections=250,max_keepalive_connections=250),
                                 timeout=5) as client:
        for count,spike in [(10,False),(50,False),(100,False),(200,False),(200,True)]:
            async def connect():
                ws=await websockets.connect(base.replace("http:","ws:")+"/ws", extra_headers=headers)
                assert "total_packets" in json.loads(await asyncio.wait_for(ws.recv(),5))
                return ws
            sockets=[]
            try:
                for begin in range(0,count,10):
                    sockets.extend(await asyncio.gather(*(connect() for _ in range(min(10,count-begin)))))
                (await client.get("/qa-observations")).raise_for_status()
                times=[]
                errors=0
                peak=process.memory_info().rss
                process.cpu_percent()
                start=time.perf_counter()
                async def worker(i):
                    nonlocal errors,peak
                    if not spike:
                        await asyncio.sleep(i/count)
                    iteration=0
                    while time.perf_counter()-start<seconds:
                        before=time.perf_counter()
                        try:
                            res=await client.get(("/api/stats","/api/events")[(i+iteration)%2])
                            res.raise_for_status()
                            res.json()
                        except (httpx.HTTPError,ValueError):
                            errors+=1
                        took=time.perf_counter()-before
                        times.append(took*1000)
                        if len(times)%50==0:
                            peak=max(peak,process.memory_info().rss)
                        iteration+=1
                        if not spike:
                            await asyncio.sleep(max(0,1-took))
                await asyncio.gather(*(worker(i) for i in range(count)))
                elapsed=time.perf_counter()-start
                data=(await client.get("/qa-observations")).json()
                print(json.dumps(dict(clients=count,websockets=len(sockets),spike=spike,requests=len(times),
                      errors=errors,rps=len(times)/elapsed,p50=pct(times,.5),p95=pct(times,.95),p99=pct(times,.99),
                      cpu=process.cpu_percent(),rss_mib=peak/2**20,**data)),flush=True)
            finally:
                await asyncio.gather(*(ws.close() for ws in sockets))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree",type=Path,default=Path.cwd())
    parser.add_argument("--seconds",type=int,default=8)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        receive,send=multiprocessing.Pipe(False)
        stop=multiprocessing.Event()
        child=multiprocessing.Process(target=serve,args=(args.tree.resolve(),tmp,send,stop))
        child.start()
        try:
            if not receive.poll(20):
                raise TimeoutError("server startup")
            asyncio.run(benchmark(receive.recv(),child.pid,args.seconds))
        finally:
            stop.set()
            child.join(8)
            if child.is_alive():
                child.terminate()
                child.join()
