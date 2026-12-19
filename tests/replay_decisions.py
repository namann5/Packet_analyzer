"""Offline oracle for per-record enforcement, including records rejected before dispatch."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def datagram(src, dst, sport, dport):
    ether = bytes(12) + bytes.fromhex("0800")
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0, src, dst)
    checksum = sum(struct.unpack("!10H", ip))
    checksum = (checksum & 65535) + (checksum >> 16)
    ip = ip[:10] + struct.pack("!H", (~checksum) & 65535) + ip[12:]
    return ether + ip + struct.pack("!HHHH", sport, dport, 8, 0)


def verify(engine):
    src, dst, banned = (bytes([192, 0, 2, i]) for i in (1, 2, 3))
    first = datagram(src, dst, 5000, 1000)
    records = [
        (first, "forwarded"),
        (datagram(dst, src, 1000, 5000), "forwarded"),
        (first, "forwarded"),
        (b"short", "rejected"),
        (datagram(src, dst, 5000, 1001), "forwarded"),
        (datagram(banned, dst, 5000, 1000), "blocked"),
        (datagram(src, dst, 5000, 1002), "blocked"),
        (first, "blocked"),
        (datagram(dst, src, 1000, 5000), "forwarded"),
        (datagram(banned, dst, 5000, 1001), "blocked"),
        (datagram(banned, dst, 5000, 1002), "blocked"),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "input.pcap"
        with capture.open("wb") as stream:
            stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for index, (packet, _) in enumerate(records):
                usec = 0 if index == 2 else index
                stream.write(struct.pack("<4I", 1234, usec, len(packet), len(packet)) + packet)
        baseline = None
        for workers in (1, 2, 4, 8, 16):
            for _ in range(10):
                result = subprocess.run([engine, capture, root / "out.pcap", "--verbose",
                                         "--lbs", "1", "--fps", str(workers), "--port-scan-thresh",
                                         "2", "--block-ip", "192.0.2.3"], capture_output=True,
                                        check=True, timeout=30)
                rows = sorted((line.split("\t") for line in result.stderr.decode().splitlines()
                               if line.startswith("DECISION\t")), key=lambda row: int(row[1]))
                assert [int(row[1]) for row in rows] == list(range(len(records))), rows
                assert [row[-1] for row in rows] == [status for _, status in records], rows
                assert rows[5][7] == "IP" and bytes.fromhex(rows[5][5]) == b"192.0.2.3", rows[5]
                assert rows[6][4] == rows[7][4] == "anomaly"
                # The banned source now exceeds two distinct destination ports.
                # Anomaly enforcement takes precedence over its static IP rule.
                assert rows[9][7] == "IP" and rows[10][4:8] == ["anomaly", "-", "block", "ANOMALY"]
                if baseline is None:
                    baseline = rows
                assert rows == baseline, rows
        print(json.dumps({"runs": 50, "records_per_run": len(records), "baseline": baseline}))


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
