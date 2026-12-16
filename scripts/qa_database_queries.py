"""Benchmark dashboard reads. Run from the root: python -m scripts.qa_database_queries"""

from contextlib import closing
from functools import partial
import math
from pathlib import Path
import random
import sqlite3
import sys
from statistics import mean
import tempfile
from time import perf_counter_ns
from unittest.mock import patch

from dashboard import db_manager as db


def seed(size):
    db.init_db()
    with closing(db.get_db_connection()) as conn, conn:
        conn.execute("""
            WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i < ?)
            INSERT INTO flows(id,session_id,src_ip,dst_ip,app,bytes,packets,first_seen,blocked)
            SELECT i,1,'192.0.2.' || (i % 250),'198.51.100.1','DNS',128,1,
                   datetime(1700000000+i,'unixepoch'), i % 10 = 0 FROM seq
        """, (size,))
        conn.execute("""
            INSERT INTO security_events(session_id,type,src_ip,severity,details_json,created_at)
            SELECT 1,CASE WHEN id % 100 = 0 THEN 'RARE' ELSE 'COMMON' END,
                   src_ip,'INFO','{}',first_seen FROM flows
        """)
        conn.execute("""
            INSERT INTO blocked_flows(flow_id,reason,created_at)
            SELECT id,'DOMAIN',first_seen FROM flows WHERE blocked=1
        """)
        conn.execute("""
            INSERT INTO rules(kind,value,action,source,created_at)
            SELECT 'domain',id || '.example','block','manual',first_seen FROM flows WHERE id % 50=0
        """)


def query_plan(read):
    statements = []
    real_connect = db.get_db_connection

    def traced_connection():
        conn = real_connect()
        conn.set_trace_callback(statements.append)
        return conn

    with patch.object(db, 'get_db_connection', traced_connection):
        read()
    (query,) = [sql for sql in statements if sql.lstrip().upper().startswith('SELECT')]
    with closing(real_connect()) as conn:
        return ' / '.join(row['detail'] for row in conn.execute('EXPLAIN QUERY PLAN ' + query))


def measure(cases, repetitions=100):
    timings = {name: [] for name in cases}
    order = list(cases)
    rng = random.Random(42)
    for iteration in range(repetitions + 3):
        rng.shuffle(order)
        for name in order:
            read, count = cases[name]
            start = perf_counter_ns()
            rows = read()
            elapsed = (perf_counter_ns() - start) / 1e6
            if len(rows) != count:
                raise AssertionError(f'{name}: expected {count} rows, got {len(rows)}')
            if iteration >= 3:
                timings[name].append(elapsed)
    for name, (read, count) in cases.items():
        values = sorted(timings[name])
        p95, p99 = (values[math.ceil(p * repetitions) - 1] for p in (.95, .99))
        print(f'{name:18} rows={count:4} mean={mean(values):7.3f} p95={p95:7.3f} '
              f'p99={p99:7.3f} ms | {query_plan(read)}', flush=True)


def main():
    print('SQLite', sqlite3.sqlite_version)
    for size in ((10_000, 100_000, 1_000_000) if "--million" in sys.argv else (10_000, 100_000)):
        with tempfile.TemporaryDirectory() as directory, patch.object(db, 'DB_PATH', Path(directory) / 'qa.db'):
            seed(size)
            # Recreate the pre-optimization baseline even after schema rollout.
            with closing(db.get_db_connection()) as conn, conn:
                conn.execute("DROP INDEX IF EXISTS idx_blocked_created")
                conn.execute("DROP INDEX IF EXISTS idx_events_folded_type_time")
                conn.commit()
                conn.execute("VACUUM")
            print(f'{size} flows and events each')
            cases = {
                'recent flows': (db.get_recent_flows, 50),
                'deep flow page': (partial(db.get_recent_flows, offset=size-50), 50),
                'recent events': (db.get_recent_events, 50),
                'rare event type': (partial(db.get_recent_events, event_type='rare'), 50),
                'absent event type': (partial(db.get_recent_events, event_type='absent'), 0),
                'blocked flows': (db.get_blocked_flows, 50),
                'all rules': (db.get_rules, size // 50),
            }
            measure(cases)
            write_trial()
            print("Baseline fixture bytes", db.DB_PATH.stat().st_size)
            with closing(db.get_db_connection()) as conn, conn:
                conn.execute('CREATE INDEX qa_block_time ON blocked_flows(created_at)')
                conn.execute('CREATE INDEX qa_event_type_time ON security_events(UPPER(type),created_at)')
            print('Temporary index trial')
            print("Indexed fixture bytes", db.DB_PATH.stat().st_size)
            measure({name: cases[name] for name in ('blocked flows', 'rare event type', 'absent event type')})
            write_trial()


def write_trial():
    """Time a committed event per connection with one concurrent event reader."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    stop = Event()
    def reader():
        count = 0
        while not stop.is_set():
            db.get_recent_events()
            count += 1
        return count
    timings = []
    with ThreadPoolExecutor(max_workers=1) as pool:
        reads = pool.submit(reader)
        start = perf_counter_ns()
        try:
            for _ in range(100):
                before = perf_counter_ns()
                with closing(db.get_db_connection()) as conn, conn:
                    conn.execute("INSERT INTO security_events(session_id,type) VALUES(1,'QA')")
                timings.append((perf_counter_ns()-before)/1e6)
        finally:
            stop.set()
        elapsed = (perf_counter_ns()-start)/1e9
        print(f"100 committed events: {100/elapsed:.1f}/s, p95 {sorted(timings)[94]:.2f} ms, {reads.result()} concurrent reads")


if __name__ == '__main__':
    main()
