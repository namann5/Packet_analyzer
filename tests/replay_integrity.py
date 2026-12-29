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
        capture.write_bytes(sample)
        alias = Path(tmp) / "alias.pcap"
        alias.hardlink_to(capture)
        for output in (capture, alias):
            result = subprocess.run([engine, capture, output], capture_output=True, timeout=15)
            assert result.returncode == 1 and b"overwrite" in result.stderr, result.stderr
            assert capture.read_bytes() == sample
        output = Path(tmp) / "untouched.pcap"
        failures = {
            "--ipc-port": ("0", "65536", "abc", "9" * 24),
            "--pcap-buffer": ("0", "2048", "1x"),
            "--duration": ("-1", "4294967296"),
            "--lbs": ("+", "0", "-1", "999999999999"),
            "--fps": ("", "-2", "1.5"),
            "--urlhaus-refresh": ("4294967296", "never"),
            "--urlhaus-max-size": ("0", "-2"),
            "--port-scan-thresh": ("0", "none"),
            "--syn-flood-thresh": ("0", "none"),
        }
        for option, values in failures.items():
            for args in ([option], [option, "--verbose"], *([option, value] for value in values)):
                result = subprocess.run([engine, capture, output, *args], capture_output=True, timeout=10)
                assert result.returncode == 1 and option.encode() in result.stderr, (args, result.stderr)
                assert not output.exists()


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
