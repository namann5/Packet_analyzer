"""A complete record followed by a truncated one must fail offline replay."""
from pathlib import Path
import subprocess
import sys
import tempfile


def verify(engine):
    sample = (Path(__file__).resolve().parents[1] / "test_dpi.pcap").read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        capture = Path(tmp) / "input.pcap"
        for data, expected in ((sample, 0), (sample[:24], 0), (sample + b"x", 1),
                               (sample[:-1], 1), (sample[:23], 1)):
            capture.write_bytes(data)
            result = subprocess.run([engine, capture, Path(tmp)/"out.pcap"],
                                    capture_output=True, timeout=15)
            assert result.returncode == expected, (len(data), result.returncode, result.stderr)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
