"""Benchmark offline end-to-end replay with balanced, seeded worker ordering."""
import argparse
import json
import random
import re
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import psutil


def measure(engine, capture, output, workers, expected):
    start = time.perf_counter()
    cpu = peak = 0
    with tempfile.TemporaryFile() as log:
        with subprocess.Popen([engine, capture, output, "--block-app", "YouTube",
                               "--lbs", "1", "--fps", str(workers)],
                              stdout=log, stderr=subprocess.STDOUT) as child:
            process = psutil.Process(child.pid)
            while child.poll() is None:
                try:
                    times = process.cpu_times()
                    cpu = times.user + times.system
                    peak = max(peak, process.memory_info().rss)
                except psutil.NoSuchProcess:
                    break
                time.sleep(.01)
            duration = time.perf_counter() - start
        log.seek(0)
        report = log.read().decode(errors="replace")
    if child.returncode:
        raise RuntimeError(report[-2000:])
    def count(label):
        return int(re.search(re.escape(label) + r":\s*(\d+)", report)[1])
    total, forwarded, blocked = map(count, ("Total Packets", "Forwarded", "Dropped/Blocked"))
    assert expected == total == forwarded + blocked
    result = dict(workers=workers, seconds=duration, pps=total/duration,
                mbps=count("Total Bytes")*8/duration/1e6, sampled_cpu_pct=100*cpu/duration,
                sampled_peak_mib=peak/2**20, forwarded=forwarded, blocked=blocked)
    if "PROFILE_QUEUE " in report:
        result["profile"] = [line.split() for line in report.splitlines() if line.startswith("PROFILE_")]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("--sizes", type=int, nargs="+", default=[77000, 1000000])
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--distribution", choices=["mixed", "single", "both"], default="both")
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4, 8, 16])
    args = parser.parse_args()
    sample = (Path(__file__).resolve().parents[1] / "test_dpi.pcap").read_bytes()
    records = []
    pos = 24
    while pos < len(sample):
        size = struct.unpack_from("<I", sample, pos+8)[0]
        records.append(sample[pos:pos+16+size])
        pos += 16+size
    assert pos == len(sample)
    rng = random.Random(7716)
    with tempfile.TemporaryDirectory() as temp:
        capture, output = (Path(temp)/name for name in ("input.pcap", "out.pcap"))
        for distribution, group in (("mixed", records), ("single", records[:1])):
            if args.distribution not in ("both", distribution):
                continue
            for size in args.sizes:
                block = b"".join(group)
                with capture.open("wb") as stream:
                    stream.write(sample[:24])
                    copies, tail = divmod(size, len(group))
                    chunk = block * 256
                    for _ in range(copies//256):
                        stream.write(chunk)
                    stream.write(block*(copies%256) + b"".join(group[:tail]))
                rows = []
                for rep in range(args.repeat+1):
                    workers = args.workers.copy()
                    rng.shuffle(workers)
                    for n in workers:
                        row = measure(args.engine.resolve(), capture, output, n, size)
                        print(json.dumps(dict(distribution=distribution, size=size, rep=rep, **row)), flush=True)
                        if rep:
                            rows.append(row)
                assert len({(r["forwarded"], r["blocked"]) for r in rows}) == 1
                for n in sorted(workers):
                    rates = [r["pps"] for r in rows if r["workers"] == n]
                    print(json.dumps(dict(distribution=distribution, size=size, workers=n,
                                          median_pps=statistics.median(rates),
                                          min_pps=min(rates), max_pps=max(rates))), flush=True)


if __name__ == "__main__":
    main()
