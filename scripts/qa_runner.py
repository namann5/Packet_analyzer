"""Capture host contention and process-tree usage during serial coverage tests."""
import json
import subprocess
import sys
import time

import psutil


def run(command):
    start = time.monotonic()
    with subprocess.Popen(command) as child:
        root = psutil.Process(child.pid)
        with open("runner.jsonl", "w", encoding="utf8") as output:
            psutil.cpu_percent()
            while child.poll() is None:
                cpu = psutil.cpu_percent(interval=1)
                rss = 0
                try:
                    for process in [root, *root.children(recursive=True)]:
                        with process.oneshot():
                            rss += process.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    rss = None
                print(json.dumps(dict(seconds=time.monotonic()-start, host_cpu_percent=cpu,
                                      available_bytes=psutil.virtual_memory().available,
                                      tree_rss_bytes=rss)), file=output, flush=True)
        return child.returncode


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
