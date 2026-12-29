"""Offline command-line failure, rule-store rollback and configuration tests."""
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
from contextlib import closing


def verify(build, directory):
    suffix = ".exe" if os.name == "nt" else ""
    cli = build / ("dpi_cli" + suffix)
    engine = build / ("dpi_engine" + suffix)
    source = Path(__file__).resolve().parents[1] / "test_dpi.pcap"
    out = directory / "out.pcap"
    store = directory / "rules.json"
    db = directory / "rules.db"

    def run(*args, success=True, contains=b""):
        proc = subprocess.run(args, cwd=directory, capture_output=True, timeout=30)
        output = proc.stdout + proc.stderr
        assert proc.returncode == (0 if success else 1), (args, proc.returncode, output[-500:])
        assert contains in output, (args, contains, output[-500:])
        return output

    viewer = build / ("packet_analyzer" + suffix)
    run(viewer, success=False, contains=b"Usage")
    run(viewer, directory/"missing.pcap", success=False)
    for limit in ("text", "1x", "-1", "9999999999999999999"):
        run(viewer, source, limit, success=False, contains=b"Invalid packet limit")
    run(viewer, source, "1", contains=b"Total packets read:  1")
    capture = directory/"bad.pcap"
    header = struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    packet = source.read_bytes()[40:94]
    record = struct.pack(">IIII", 100, 0, len(packet), len(packet))
    capture.write_bytes(header + record + packet)
    run(viewer, capture, contains=b"Parse errors:        0")
    for body in (b"", b"bad"*8, header+b"1", header+record+packet[:-1],
                 header+struct.pack(">IIII", 0, 0, 65536, 65536)):
        capture.write_bytes(body)
        run(viewer, capture, success=False)
    capture.write_bytes(header + struct.pack(">IIII", 100, 0, 1, 1) + b"x")
    run(viewer, capture, contains=b"Parse errors:        1")
    run(engine, "--help", contains=b"Usage")
    run(engine, success=False, contains=b"Usage")
    run(cli, "--help", contains=b"Usage")
    run(cli, success=False, contains=b"Usage")
    for option in ("--block-ip", "--rules", "--urlhaus-refresh", "--vpn-action", "--duration"):
        run(engine, source, out, option, "--verbose", success=False, contains=b"Missing value")
    for option, value in (
        ("--ipc-port", "65536"), ("--ipc-port", "bad"), ("--pcap-buffer", "2048"),
        ("--port-scan-thresh", "-1"), ("--syn-flood-thresh", "0"), ("--duration", "1s"),
        ("--lbs", "+"), ("--lbs", "-1"), ("--fps", "two"), ("--fps", "9"*32),
        ("--urlhaus-refresh", "9"*32), ("--urlhaus-max-size", "0"),
    ):
        run(engine, source, out, option, value, success=False, contains=b"Invalid")
    run(engine, source, out, "--unknown", success=False, contains=b"Unknown option")
    run(engine, source, out, "--rules", store, success=False, contains=b"Cannot open")
    assert not out.exists()
    add = (cli, "add-rule", "--type", "domain", "--value", "example.org", "--store", store)
    for invalid in ("[]", "{", '{"rules":[}', '{"rules":[]}junk', '{"rules":[{"id":1,}]}'):
        store.write_text(invalid)
        run(*add, success=False)
        run(cli, "clear", "--store", store, success=False)
        assert store.read_text() == invalid
    store.write_text('{"rules":[]}')
    note = 'owner "A"\nreview\\audit'
    run(*add, "--note", note)
    run(*add)
    before = store.read_bytes()
    assert len(json.loads(before)["rules"]) == 1
    for cmd in ("disable", "del-rule", "enable"):
        run(cli, cmd, "1bad", "--store", store, success=False, contains=b"Invalid rule id")
        run(cli, cmd, "42", "--store", store, success=False, contains=b"not found")
    run(cli, "add-rule", "--type", "unknown", "--value", "test", "--store", store, success=False)
    run(cli, "add-rule", "--store", store, success=False)
    run(cli, "export", directory, "--store", store, success=False)
    invalid = directory / "invalid.json"
    invalid.write_text('{"rules":[{"type":"other","value":"test"}]}')
    run(cli, "import", invalid, "--store", store, success=False)
    assert store.read_bytes() == before
    run(cli, "export", db, "--store", store)
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("SELECT value,note FROM rules").fetchall() == [("example.org", note)]
        conn.execute("""CREATE TRIGGER refuse BEFORE INSERT ON rules
                        BEGIN SELECT RAISE(ABORT, 'write refused'); END""")
        run(cli, "disable", "1", "--store", db, success=False, contains=b"write refused")
        assert conn.execute("SELECT enabled FROM rules").fetchall() == [(1,)]
        conn.execute("DROP TRIGGER refuse")
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    for kind, value in (("port", "443"), ("app", "YouTube"), ("ip", "192.0.2.1")):
        run(cli, "add-rule", "--type", kind, "--value", value, "--store", db)
    filtered = run(cli, "list-rules", "--type", "port", "--store", db, contains=b"443")
    assert b"example.org" not in filtered
    run(engine, source, out, "--rules", db, "--block-domain", "example.org", "--block-ip",
        "192.0.2.2", "--vpn-action", "flag-only", "--pcap-buffer", "1", "--duration", "5",
        "--urlhaus-refresh", "3600", "--urlhaus-max-size", "1000", "--syn-flood-thresh", "25",
        "--no-block-malicious", contains=b"Applied 4 persistent rules")
    assert out.stat().st_size >= 24
    for kind, value in (("port", "443oops"), ("port", "65536"), ("app", "NotAnApp")):
        invalid.write_text(json.dumps({"rules": [{"id": 1, "type": kind, "value": value}]}))
        run(engine, source, out, "--rules", invalid, success=False, contains=value.encode())
    run(cli, "clear", "--store", db)
    run(cli, "list-rules", "--store", db, contains=b"0 rule(s)")
    print("Configuration, invalid edits, SQLite rollback and rule application passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        verify(Path(sys.argv[1]).resolve(), Path(temp))
