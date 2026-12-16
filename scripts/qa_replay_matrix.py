"""Repeat a fixed PCAP across worker counts and compare forwarded records."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


def forwarded_records(path):
    data = Path(path).read_bytes()
    offset = 24
    records = []
    while offset < len(data):
        header = data[offset:offset + 16]
        if len(header) != 16:
            raise AssertionError("truncated output record header")
        _, _, captured, _ = struct.unpack("<IIII", header)
        end = offset + 16 + captured
        if end > len(data):
            raise AssertionError("truncated output record")
        records.append(hashlib.sha256(data[offset:end]).hexdigest())
        offset = end
    return records


def main():
    engine, capture = map(lambda value: Path(value).resolve(), sys.argv[1:3])
    expected_input = int(sys.argv[3]) if len(sys.argv) > 3 else None
    baseline = None
    with tempfile.TemporaryDirectory(prefix="qa-replay-matrix-") as tmp:
        root = Path(tmp)
        for workers in (1, 2, 4, 8, 16):
            for repetition in range(10):
                output, log = root / "forwarded.pcap", root / "engine.log"
                command = [str(engine), str(capture), str(output), "--lbs", "1",
                           "--fps", str(workers), "--events-out", str(root / "events.jsonl")]
                command.extend(["--block-app", "YouTube", "--verbose"])
                with log.open("wb") as stream:
                    result = subprocess.run(command, stdout=stream, stderr=subprocess.PIPE, timeout=120)
                if result.returncode:
                    raise RuntimeError(log.read_text(errors="replace")[-2000:])
                text = log.read_text(errors="replace")
                total = int(re.search(r"Total Packets:\s*(\d+)", text)[1])
                forwarded = int(re.search(r"Forwarded:\s*(\d+)", text)[1])
                blocked = int(re.search(r"Dropped/Blocked:\s*(\d+)", text)[1])
                records = sorted(forwarded_records(output))
                assert total == forwarded + blocked
                assert forwarded == len(records)
                if expected_input is not None:
                    assert total == expected_input
                decisions = sorted(line for line in result.stderr.splitlines() if line.startswith(b"DECISION\t"))
                ids = [int(line.split(b"\t", 2)[1]) for line in decisions]
                assert sorted(ids) == list(range(len(ids)))
                assert sum(row.endswith(b"\tforwarded") for row in decisions) == forwarded
                assert sum(row.endswith(b"\tblocked") for row in decisions) == blocked
                if expected_input is not None:
                    assert len(ids) == expected_input
                decision_hash = hashlib.sha256(b"\n".join(decisions)).hexdigest()
                signature = (total, tuple(records), decision_hash)
                if baseline is None:
                    baseline = signature
                matched = signature == baseline
                print(json.dumps(dict(workers=workers, repetition=repetition + 1,
                                      total=total, forwarded=forwarded, blocked=blocked,
                                      output_sha256=hashlib.sha256("".join(records).encode()).hexdigest(),
                                      decision_sha256=decision_hash, matches_first=matched)), flush=True)
                if not matched:
                    raise SystemExit("worker/repetition changed the forwarded packet decision set")


if __name__ == "__main__":
    main()
