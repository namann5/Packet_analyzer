"""Offline benchmark: python -m scripts.qa_native_replay build-qa-release/dpi_engine.exe"""
import json
from pathlib import Path
import re
import subprocess
import struct
import sys
import tempfile
import time

import psutil


def main():
    engine = Path(sys.argv[1]).resolve()
    root = Path(__file__).resolve().parents[1]
    sample = (root / "test_dpi.pcap").read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        for copies in (1, 100, 1000):
            capture = directory / "input.pcap"
            capture.write_bytes(sample[:24] + sample[24:] * copies)
            for workers in (1, 4):
                args = [str(engine), str(capture), str(directory / "output.pcap"),
                        "--block-app", "YouTube", "--lbs", "1", "--fps", str(workers)]
                log = directory / "output.txt"
                start = time.perf_counter()
                rss = []
                cpu = 0
                with log.open("wb") as output, subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT) as child:
                    process = psutil.Process(child.pid)
                    while child.poll() is None:
                        try:
                            rss.append(process.memory_info().rss)
                            times = process.cpu_times()
                            cpu = times.user + times.system
                        except psutil.NoSuchProcess:
                            break
                        time.sleep(.01)
                    if child.wait() != 0:
                        raise RuntimeError(log.read_text(errors="replace")[-1000:])
                duration = time.perf_counter() - start
                report = log.read_text(encoding="utf-8", errors="replace")
                def count(label):
                    return int(re.search(re.escape(label) + r":\s*(\d+)", report)[1])
                total, forwarded, dropped = map(count, ("Total Packets", "Forwarded", "Dropped/Blocked"))
                print(json.dumps(dict(copies=copies, workers=workers, packets=total,
                                      forwarded=forwarded, blocked=dropped, seconds=duration,
                                      pps=total/duration, mbps=count("Total Bytes")*8/duration/1e6,
                                      sampled_peak_mib=max(rss)/2**20, cpu_core_pct=100*cpu/duration)), flush=True)
                assert total == 77 * copies and total == forwarded + dropped
                output_bytes = (directory / "output.pcap").read_bytes()
                offset = 24
                written = 0
                while offset < len(output_bytes):
                    _, _, captured, _ = struct.unpack_from("<IIII", output_bytes, offset)
                    offset += 16 + captured
                    written += 1
                assert offset == len(output_bytes) and written == forwarded


if __name__ == "__main__":
    main()
