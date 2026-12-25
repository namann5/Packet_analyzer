#!/usr/bin/env bash
# Linux only. Requires iproute2, python3, libpcap, and privileges to create network namespaces.
set -euo pipefail
engine=$(realpath "${1:?supply the live-enabled dpi_engine binary}")
python=${2:-$(command -v python3)}
evidence=$(mktemp -d)
rx=qa-rx-$(basename "$evidence")
tx=qa-tx-$(basename "$evidence")
ip netns add "$rx"
trap 'ip netns delete "$rx"' EXIT
ip netns add "$tx"
trap 'ip netns delete "$rx"; ip netns delete "$tx"' EXIT
ip link add rx0 netns "$rx" type veth peer name tx0 netns "$tx"
ip -n "$rx" address add 192.0.2.2/30 dev rx0
ip -n "$tx" address add 192.0.2.1/30 dev tx0
ip -n "$rx" link set rx0 up
ip -n "$tx" link set tx0 up
ip -n "$rx" link set lo up
ip netns exec "$rx" "$engine" --list-interfaces | grep -w rx0
export DASH_MODE=production DASH_DEMO_MODE=0
DPI_IPC_KEY=$("$python" -c 'import secrets; print(secrets.token_hex(32))')
DASH_READER_PASSWORD=$("$python" -c 'import secrets; print(secrets.token_hex(32))')
export DPI_IPC_KEY DASH_READER_PASSWORD
ip netns exec "$rx" "$python" -c 'import sys,uvicorn; from pathlib import Path; from dashboard import db_manager; db_manager.DB_PATH=Path(sys.argv[1]); from dashboard import server; uvicorn.run(server.app,host="127.0.0.1",port=8000)' "$evidence/dpi.sqlite" >"$evidence/dashboard.log" 2>&1 &
dashboard_pid=$!
trap 'kill "$dashboard_pid" 2>/dev/null || true; wait "$dashboard_pid" 2>/dev/null || true; ip netns delete "$rx"; ip netns delete "$tx"' EXIT
ip netns exec "$rx" "$python" - <<'PY'
import os,time,httpx
with httpx.Client(auth=("reader",os.environ["DASH_READER_PASSWORD"]),trust_env=False) as client:
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        try:
            client.get("http://127.0.0.1:8000/api/stats").raise_for_status()
            break
        except httpx.ConnectError:
            time.sleep(.1)
    else:
        raise RuntimeError("isolated dashboard never became ready")
PY
for mode in forward block; do
    args=()
    if [[ $mode == block ]]; then args=(--block-ip 192.0.2.1); fi
    ip netns exec "$rx" "$engine" -i rx0 --duration 5 --verbose --ipc-port 9000 -o "$evidence/$mode.pcap" "${args[@]}" >"$evidence/$mode.log" 2>"$evidence/$mode.decisions" &
    capture_pid=$!
    # A continuously offered fixture overlaps capture startup on slower hosts.
    ip netns exec "$tx" python3 - <<'PY'
import socket, time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    for i in range(80):
        sender.sendto(b"QA-live-" + i.to_bytes(2, "big"), ("192.0.2.2", 41000))
        query = bytes.fromhex("000101000001000000000000") + b"\x02qa\x07example\x04test\x00\x00\x01\x00\x01"
        sender.sendto(query, ("192.0.2.2", 53))
        time.sleep(.05)
PY
    wait "$capture_pid"
done
python3 - "$evidence" <<'PY'
from pathlib import Path
import re, sqlite3, struct, sys, time
root = Path(sys.argv[1])
for mode in ("forward", "block"):
    data = (root / (mode+".pcap")).read_bytes()
    pos = 24
    matched = []
    while pos < len(data):
        length = struct.unpack_from("<I", data, pos+8)[0]
        packet = data[pos+16:pos+16+length]
        assert len(packet)==length
        pos += 16+length
        if packet[42:50] == b"QA-live-":
            matched.append(int.from_bytes(packet[50:52], "big"))
    report = (root / (mode+".log")).read_bytes()
    metric = b"Forwarded" if mode=="forward" else b"Dropped/Blocked"
    assert int(re.search(re.escape(metric)+rb":\s*(\d+)",report)[1])>0
    stats = report.split(b"CAPTURE STATISTICS (pcap)", 1)[1]
    captured = {key:int(re.search(rb"\b"+re.escape(key.encode("ascii"))+rb":\s*(\d+)",stats)[1])
                for key in ("Received","Dropped","If-Dropped")}
    assert captured["Received"] >= len(matched)
    print(mode, "pcap counters", captured)
    assert len(matched)==len(set(matched)) and bool(matched)==(mode=="forward")
    if mode=="forward":
        decisions = (root / (mode+".decisions")).read_bytes().splitlines()
        assert any(b"\tDNS\t" in line and line.endswith(b"\tforwarded") for line in decisions)
    print(mode, "output fixture datagrams", len(matched))
with sqlite3.connect(root/"dpi.sqlite") as db:
    deadline=time.monotonic()+5
    while True:
        sessions=db.execute("SELECT COUNT(DISTINCT session_id) FROM flows").fetchone()[0]
        if sessions>=2 or time.monotonic()>=deadline:
            break
        time.sleep(.05)
    assert sessions>=2, sessions
print("Signed telemetry sessions:", sessions, "Capture evidence:", root)
PY
