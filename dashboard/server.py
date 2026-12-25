"""
Track C — Dashboard Backend
FastAPI server that:
  - Bridges to the C++ DPI engine via a localhost TCP socket (JSON events).
  - Serves REST endpoints for stats, connections, blocked list, events.
  - Pushes live updates to the browser over WebSocket /ws.
  - Exports HTML and PDF reports via /api/report.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hmac
import ipaddress
import secrets
from typing import Literal
import sqlite3
import re
import collections
import html
import json
import math
import os
import random
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

if __name__ == "__main__":
    import sys

    # Direct execution puts dashboard/ on sys.path; root-level ai_agent needs
    # the repository root as well.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from xml.sax.saxutils import escape as xml_escape

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from ai_agent import router as ai_router
import dashboard.db_manager as db_manager

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
INDEX_HTML_PATH = STATIC_DIR / "index.html"
DATA_DIR = BASE_DIR.parent / "data"
DB_PATH = DATA_DIR / "dpi.db"
SCHEMA_PATH = BASE_DIR.parent / "db" / "schema.sql"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Port the C++ engine will stream JSON events to (§4 integration contract).
ENGINE_HOST = "127.0.0.1"
ENGINE_PORT = 9000          # Dashboard listens here to accept engine pushes

# VPN enforcement policy: "block" vs "flag-only" (consistent across engine and dashboard)
VPN_ACTION = os.getenv("VPN_ACTION", "").lower().strip()
if not VPN_ACTION:
    dash_block = os.getenv("DASHBOARD_BLOCK_VPN", "").lower().strip()
    if dash_block in ("1", "true", "block", "yes"):
        VPN_ACTION = "block"
    else:
        VPN_ACTION = "flag-only"

# How often (seconds) to push stats to WebSocket clients.
WS_PUSH_INTERVAL = 1.0

# Ring-buffer sizes
MAX_CONNECTIONS = 200
MAX_EVENTS = 100

# Default packet size (bytes) fallback when contract-compliant app_classified events omit wire length
DEFAULT_PACKET_BYTES = 512

# Maximum frame/buffer size (64 KB) to protect against memory exhaustion from un-delimited streams
MAX_IPC_FRAME_SIZE = 64 * 1024


def initialize_db():
    if not DATA_DIR.exists():
        DATA_DIR.mkdir(parents=True, exist_ok=True)
    
    conn = sqlite3.connect(DB_PATH)
    with open(SCHEMA_PATH, 'r') as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
    print(f"[db] Database initialized at {DB_PATH}")


# ---------------------------------------------------------------------------
# In-memory state (updated by IPC bridge)
# ---------------------------------------------------------------------------

class DashboardState:
    """Thread-safe-ish state store updated by the IPC bridge coroutine."""

    def __init__(self) -> None:
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.throughput_bps: float = 0.0
        self._last_bytes: int = 0
        self._last_ts: float = time.time()
        self._event_counter: int = 0

        # app_name -> packet count
        self.app_breakdown: dict[str, int] = {}

        self.telemetry = {}
        self.blocked_total: int = 0
        self.blocked_reasons: dict[str, int] = {}

        self.scan_alerts: int = 0
        self.syn_flood_alerts: int = 0
        self.dns_tunnel_alerts: int = 0
        self.malicious_domain_blocks: int = 0
        self.vpn_detections: int = 0
        self.vpn_blocks: int = 0

        # Ring buffers
        self.connections: collections.deque[dict] = collections.deque(
            maxlen=MAX_CONNECTIONS
        )
        self.events: collections.deque[dict] = collections.deque(maxlen=MAX_EVENTS)

    # ------------------------------------------------------------------
    # Ingest an event from the C++ engine (§4.2 schema) or mock generator
    # ------------------------------------------------------------------

    def ingest(self, event: Any) -> bool | None:
        event = self._prepare(event)
        if event is None:
            return None
        if self._persist(event, 1) is False:
            return False
        return self._apply(event)

    async def ingest_async(self, event: Any, session_id: int) -> bool | None:
        event = self._prepare(event)
        if event is None:
            return None
        if event.get("durable") is True or event.get("event") in ("security_alert", "anomaly", "app_classified"):
            if await asyncio.to_thread(self._persist, event, session_id) is False:
                return False
        return self._apply(event)

    @staticmethod
    def _prepare(event: Any) -> dict | None:
        # Require dictionary before processing so malformed JSON does not raise AttributeError
        if not isinstance(event, dict):
            return

        if "delivery_id" in event and (
            not isinstance(event["delivery_id"], str)
            or re.fullmatch(r"[0-9a-f]{32}:[0-9]{1,20}", event["delivery_id"]) is None
        ):
            return None
        kind = event.get("event")
        counters = ("telemetry_rejected", "telemetry_completed", "telemetry_staging_depth", "total_packets", "total_bytes", "blocked_total", "scan_alerts",
                    "syn_flood_alerts", "dns_tunnel_alerts", "malicious_domain_blocks",
                    "vpn_detections", "vpn_blocks")
        if kind == "stats" or ("total_packets" in event and "total_bytes" in event):
            if any(type(event[k]) is not int or not 0 <= event[k] < 2**63
                   for k in counters if k in event):
                return
            rate = event.get("throughput_bps", 0)
            if type(rate) not in (int, float) or not 0 <= rate < 2**63:
                return
            for key in ("app_breakdown", "blocked_reasons"):
                values = event.get(key, {})
                if not isinstance(values, dict) or any(type(v) is not int or not 0 <= v < 2**63 for v in values.values()):
                    return
        if kind in ("app_classified", "anomaly", "security_alert"):
            ft = event.get("five_tuple", {})
            if not isinstance(ft, dict) or not isinstance(event.get("detail", {}), (str, dict)):
                return
            if any(type(ft[k]) is not int or not 0 <= ft[k] <= 65535 for k in ("src_port", "dst_port") if k in ft):
                return
        if kind == "app_classified":
            size = next((event[k] for k in ("bytes", "length", "packet_len", "size")
                         if event.get(k) is not None), DEFAULT_PACKET_BYTES)
            try:
                size = max(0, int(size))
            except (TypeError, ValueError, OverflowError):
                size = DEFAULT_PACKET_BYTES
            event = {**event, "bytes": size if size < 2**63 else DEFAULT_PACKET_BYTES}

        return event

    @staticmethod
    def _insert_event(cursor, event, db_session_id):
        if "delivery_id" in event:
            cursor.execute(
                "INSERT INTO telemetry_receipts(delivery_id) VALUES (?) ON CONFLICT(delivery_id) DO NOTHING",
                (event["delivery_id"],),
            )
            if not cursor.rowcount:
                return False
        kind = event.get("event")
        if kind in ("anomaly", "security_alert"):
            detail = event.get("detail", {})
            if isinstance(detail, str):
                src_ip = event.get("five_tuple", {}).get("src_ip", "")
            else:
                src_ip = detail.get("src_ip", event.get("five_tuple", {}).get("src_ip", ""))
            cursor.execute(
                "INSERT INTO security_events (session_id, type, src_ip, severity, details_json) VALUES (?, ?, ?, ?, ?)",
                (
                    db_session_id,
                    str(event.get("type") or event.get("alert_type") or "UNKNOWN"),
                    str(src_ip),
                    "INFO",
                    json.dumps(event),
                ),
            )
        elif kind == "app_classified":
            tuple_data = event.get("five_tuple", {})
            bval = event.get("bytes", DEFAULT_PACKET_BYTES)
            try:
                bval = int(bval)
            except Exception:
                bval = DEFAULT_PACKET_BYTES
            cursor.execute(
                "INSERT INTO flows (session_id, src_ip, dst_ip, src_port, dst_port, protocol, app, bytes, packets, blocked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    db_session_id,
                    str(tuple_data.get("src_ip", "")),
                    str(tuple_data.get("dst_ip", "")),
                    int(tuple_data.get("src_port", 0) or 0),
                    int(tuple_data.get("dst_port", 0) or 0),
                    str(tuple_data.get("proto", "")),
                    str(event.get("app", "")),
                    bval,
                    1,
                    int(bool(event.get("blocked", False))),
                ),
            )
            flow_id = cursor.lastrowid
            if event.get("blocked"):
                cursor.execute(
                    "INSERT INTO blocked_flows (flow_id, reason) VALUES (?, ?)",
                    (flow_id, str(event.get("reason", "OTHER"))),
                )
        elif event.get("durable") is True:
            cursor.execute("INSERT INTO telemetry_snapshots(delivery_id,payload) VALUES (?,?)",
                           (event["delivery_id"], json.dumps(event)))
        return True

    @staticmethod
    def _persist_batch(events, session_id):
        conn = db_manager.get_db_connection()
        try:
            with conn:
                cursor = conn.cursor()
                return [DashboardState._insert_event(cursor, event, session_id) for event in events]
        finally:
            conn.close()

    @staticmethod
    def _persist(event, db_session_id):
        if event.get("durable") is True and not event.get("delivery_id"):
            return False
        if event.get("durable") is True or event.get("event") in ("anomaly", "security_alert", "app_classified"):
            return DashboardState._persist_batch([event], db_session_id)[0]
        return True

    def _apply(self, event: dict) -> bool:
        kind = event.get("event")
        # Keep all ring buffer and counter mutations on the calling event loop.
        # Consume engine's aggregate byte statistics if provided (§4.3)
        if kind == "stats" or ("total_packets" in event and "total_bytes" in event):
            self.telemetry = {key: event[key] for key in ("telemetry_rejected", "telemetry_completed", "telemetry_staging_depth") if key in event}
            if "total_packets" in event:
                self.total_packets = int(event["total_packets"])
            if "total_bytes" in event:
                self.total_bytes = int(event["total_bytes"])
            if "throughput_bps" in event:
                self.throughput_bps = float(event["throughput_bps"])
            if "app_breakdown" in event and isinstance(event["app_breakdown"], dict):
                self.app_breakdown.update(event["app_breakdown"])
            if "blocked_total" in event:
                self.blocked_total = int(event["blocked_total"])
            if "blocked_reasons" in event and isinstance(event["blocked_reasons"], dict):
                self.blocked_reasons.update(event["blocked_reasons"])
            if "scan_alerts" in event:
                self.scan_alerts = int(event["scan_alerts"])
            if "syn_flood_alerts" in event:
                self.syn_flood_alerts = int(event["syn_flood_alerts"])
            if "dns_tunnel_alerts" in event:
                self.dns_tunnel_alerts = int(event["dns_tunnel_alerts"])
            if "malicious_domain_blocks" in event:
                self.malicious_domain_blocks = int(event["malicious_domain_blocks"])
            if "vpn_detections" in event:
                self.vpn_detections = int(event["vpn_detections"])
            if "vpn_blocks" in event:
                self.vpn_blocks = int(event["vpn_blocks"])
            return True

        if kind == "app_classified":
            self.total_packets += 1
            pkt_bytes = next(
                (event.get(key) for key in ("bytes", "length", "packet_len", "size")
                 if event.get(key) is not None),
                DEFAULT_PACKET_BYTES,
            )
            try:
                pkt_bytes = max(0, int(pkt_bytes))
            except (TypeError, ValueError, OverflowError):
                pkt_bytes = DEFAULT_PACKET_BYTES
            self.total_bytes += pkt_bytes

            app = str(event.get("app") or "Unknown")
            self.app_breakdown[app] = self.app_breakdown.get(app, 0) + 1

            if event.get("blocked"):
                self.blocked_total += 1
                reason = str(event.get("reason") or "OTHER")
                self.blocked_reasons[reason] = (
                    self.blocked_reasons.get(reason, 0) + 1
                )

            self.connections.appendleft(event)

        elif kind == "anomaly":
            self._event_counter += 1
            if "id" not in event:
                event["id"] = self._event_counter

            atype = str(event.get("type", "")).upper()
            self.events.appendleft(event)
            if atype == "PORT_SCAN":
                self.scan_alerts += 1
            elif atype == "SYN_FLOOD":
                self.syn_flood_alerts += 1
            elif atype == "DNS_TUNNEL":
                self.dns_tunnel_alerts += 1

        elif kind == "security_alert":
            self._event_counter += 1
            if "id" not in event:
                event["id"] = self._event_counter

            alert_type = str(event.get("alert_type") or event.get("reason") or "")
            self.events.appendleft(event)

            if alert_type == "VPN_DETECTED":
                self.vpn_detections += 1
                if event.get("blocked"):
                    self.vpn_blocks += 1
            elif alert_type == "MALICIOUS":
                self.malicious_domain_blocks += 1
            elif alert_type == "PORT_SCAN":
                self.scan_alerts += 1
            elif alert_type == "SYN_FLOOD":
                self.syn_flood_alerts += 1
            elif alert_type == "DNS_TUNNEL":
                self.dns_tunnel_alerts += 1

            # IMPORTANT: Do NOT increment self.blocked_total or self.blocked_reasons here!
            # The blocked_total and blocked_reasons metrics are updated exclusively by the
            # app_classified or stats frames. This strictly prevents double-counting.

        return kind in ("app_classified", "anomaly", "security_alert")

    def stats_snapshot(self) -> dict:
        """Calculates throughput against current wall-clock time so rate drops to 0
        when traffic ceases, and returns the aggregated metrics.
        """
        now = time.time()
        elapsed = now - self._last_ts
        if elapsed >= 1.0:
            self.throughput_bps = (self.total_bytes - self._last_bytes) * 8 / elapsed
            self._last_bytes = self.total_bytes
            self._last_ts = now

        return {
            "ts": int(now),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "throughput_bps": round(self.throughput_bps, 2),
            "app_breakdown": dict(self.app_breakdown),
            **self.telemetry,
            "blocked_total": self.blocked_total,
            "blocked_reasons": dict(self.blocked_reasons),
            "scan_alerts": self.scan_alerts,
            "syn_flood_alerts": self.syn_flood_alerts,
            "dns_tunnel_alerts": self.dns_tunnel_alerts,
            "malicious_domain_blocks": self.malicious_domain_blocks,
            "vpn_detections": self.vpn_detections,
            "vpn_blocks": self.vpn_blocks,
            "vpn_action": VPN_ACTION,
        }


state = DashboardState()


# ---------------------------------------------------------------------------
# Mock data generator (used only when C++ engine is NOT connected)
# ---------------------------------------------------------------------------

_APPS = ["Google", "YouTube", "DNS", "Netflix", "Facebook", "Unknown",
         "GitHub", "Zoom", "Cloudflare", "Spotify"]
_REASONS = ["DOMAIN", "IP", "APP", "MALICIOUS", "VPN_DETECTED"]
_ANOMALIES = ["PORT_SCAN", "SYN_FLOOD", "DNS_TUNNEL"]


def _mock_event() -> dict:
    app = random.choice(_APPS)
    blocked = random.random() < 0.15
    reason = random.choice(_REASONS) if blocked else None
    return {
        "event": "app_classified",
        "ts": time.time(),
        "five_tuple": {
            "src_ip": f"10.0.0.{random.randint(1, 254)}",
            "src_port": random.randint(1024, 65535),
            "dst_ip": f"142.250.{random.randint(0, 255)}.{random.randint(0, 255)}",
            "dst_port": 443,
            "proto": "TCP",
        },
        "app": app,
        "blocked": blocked,
        "reason": reason,
        "bytes": random.randint(64, 8192),
    }


def _maybe_anomaly_event() -> dict | None:
    if random.random() < 0.05:   # 5 % chance per tick
        atype = random.choice(_ANOMALIES)
        return {
            "event": "anomaly",
            "ts": time.time(),
            "type": atype,
            "detail": {
                "src_ip": f"10.0.0.{random.randint(1, 254)}",
                "info": "simulated",
            },
        }
    return None


def _maybe_security_alert() -> dict | None:
    if random.random() < 0.06:   # 6 % chance per tick
        if random.random() < 0.5:
            domain = random.choice([
                "bad-malware-domain.com",
                "c2-server.evilcorp.biz",
                "urlhaus-test-malware.org",
            ])
            return {
                "event": "security_alert",
                "ts": time.time(),
                "alert_type": "MALICIOUS",
                "five_tuple": {
                    "src_ip": f"10.0.0.{random.randint(1, 254)}",
                    "src_port": random.randint(1024, 65535),
                    "dst_ip": f"198.51.100.{random.randint(1, 254)}",
                    "dst_port": 443,
                    "proto": "TCP",
                },
                "app_or_domain": domain,
                "blocked": True,
                "reason": "MALICIOUS",
                "detail": f"Matched URLhaus blocklist: {domain}",
            }
        vpn_app = random.choice(["WireGuard", "OpenVPN"])
        vpn_blocked = VPN_ACTION == "block"
        return {
            "event": "security_alert",
            "ts": time.time(),
            "alert_type": "VPN_DETECTED",
            "five_tuple": {
                "src_ip": f"10.0.0.{random.randint(1, 254)}",
                "src_port": random.randint(1024, 65535),
                "dst_ip": f"185.159.{random.randint(1, 254)}.{random.randint(1, 254)}",
                "dst_port": 51820 if vpn_app == "WireGuard" else 1194,
                "proto": "UDP",
            },
            "app_or_domain": vpn_app,
            "blocked": vpn_blocked,
            "reason": "VPN_DETECTED" if vpn_blocked else "",
            "detail": f"{vpn_app} tunnel detected (policy: {VPN_ACTION})",
        }
    return None


# ---------------------------------------------------------------------------
# IPC bridge (Dashboard accepts connections from C++ engine; falls back to mock)
# ---------------------------------------------------------------------------

_active_engine_conns: set[asyncio.StreamWriter] = set()
_ipc_server: asyncio.AbstractServer | None = None
_supervised_processes: set[Any] = set()
_start_time: float = time.monotonic()


def register_child_process(proc: Any) -> None:
    """Register a supervised child process for cleanup on server shutdown."""
    _supervised_processes.add(proc)


async def shutdown_ipc_and_children() -> None:
    """Close active engine connections, the IPC listening socket, and child processes."""
    global _ipc_server
    # Close active engine connections BEFORE awaiting _ipc_server.wait_closed()
    # because Python 3.12+ wait_closed() blocks until accepted sockets close.
    for writer in list(_active_engine_conns):
        _active_engine_conns.discard(writer)
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except Exception:
            pass

    if _ipc_server is not None:
        _ipc_server.close()
        try:
            await asyncio.wait_for(_ipc_server.wait_closed(), timeout=2.0)
        except Exception:
            pass
        _ipc_server = None

    for proc in list(_supervised_processes):
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    await asyncio.to_thread(proc.wait, timeout=2.0)
                except Exception:
                    proc.kill()
                    await asyncio.to_thread(proc.wait, timeout=1.0)
            if proc.poll() is not None:
                _supervised_processes.discard(proc)
            else:
                print(f"[shutdown] warning: child process {getattr(proc, 'pid', proc)} still running")
        except Exception as exc:
            print(f"[shutdown] warning: failed to terminate child process {getattr(proc, 'pid', proc)}: {exc}")


async def _close_engine_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except ConnectionError:
        # The peer can disappear between the last read and transport shutdown.
        pass


async def handle_engine_connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Handles an incoming connection from the C++ DPI engine."""
    key = os.getenv("DPI_IPC_KEY", "").encode()
    protected = os.getenv("DASH_MODE", "").lower() == "production" or os.getenv(
        "DASH_HOST", "127.0.0.1") not in {"127.0.0.1", "::1", "localhost"}
    if not key:
        if protected:
            await _close_engine_writer(writer)
            return
        await _consume_engine_frames(reader.read, writer)
        return
    challenge = secrets.token_hex(32).encode()
    sequence = 0

    last_tag = b""

    async def acknowledge(batch=False):
        receipt = hmac.digest(key, (b"batch-receipt-v1:" if batch else b"receipt-v1:") + last_tag, "sha256").hex().encode()
        writer.write(receipt + b"\n")
        await asyncio.wait_for(writer.drain(), timeout=3)

    async def verified_frame(_size):
        nonlocal sequence, last_tag
        raw = await reader.readline()
        if not raw:
            return b""
        tag, sep, line = raw.partition(b" ")
        if not sep or len(tag) != 64 or len(line) > MAX_IPC_FRAME_SIZE or not line.endswith(b"\n"):
            raise ValueError("Invalid telemetry frame")
        message = challenge + b":" + str(sequence).encode() + b":" + line
        expected = hmac.new(key, message, "sha256").hexdigest().encode()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Invalid telemetry signature")
        last_tag = tag
        sequence += 1
        return line

    try:
        hello = await asyncio.wait_for(reader.readexactly(65), timeout=3)
        nonce = hello[:64]
        if hello[-1:] != b"\n" or any(ch not in b"0123456789abcdef" for ch in nonce):
            return
        proof = hmac.new(key, b"listener-v1:" + nonce + b":" + challenge, "sha256").hexdigest().encode()
        writer.write(challenge + b" " + proof + b"\n")
        await writer.drain()
        first = await asyncio.wait_for(verified_frame(0), timeout=3)
        if first:
            await _consume_engine_frames(verified_frame, writer, first, acknowledge)
    except (ValueError, OSError, TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        await _close_engine_writer(writer)


async def _consume_engine_frames(read, writer, first=b"", acknowledge=None) -> None:
    peer = writer.get_extra_info("peername")
    print(f"[ipc] C++ engine connected from {peer}")
    _active_engine_conns.add(writer)
    session_id = None
    packets = dropped = 0
    buf = b""
    try:
        session_id = await asyncio.to_thread(db_manager.create_capture_session, source="ipc", interface=str(peer))
        while True:
            chunk = first or await read(4096)
            first = b""
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_IPC_FRAME_SIZE:
                print(
                    f"[ipc] Warning: frame size limit exceeded ({len(buf)} > "
                    f"{MAX_IPC_FRAME_SIZE} bytes) from {peer}; closing connection."
                )
                break
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if line:
                    try:
                        event = json.loads(line)
                        if isinstance(event, dict):
                            if "delivery_batch" in event:
                                items = event["delivery_batch"]
                                if not acknowledge or not isinstance(items, list) or not 1 <= len(items) <= 64:
                                    return
                                events = [state._prepare(item) for item in items]
                                if any(not item or item.get("durable") is not True or not item.get("delivery_id") for item in events):
                                    return
                                inserted = await asyncio.to_thread(state._persist_batch, events, session_id)
                                outcomes = [state._apply(item) if fresh else False for item, fresh in zip(events, inserted)]
                                await acknowledge(batch=True)
                            else:
                                accepted = await state.ingest_async(event, session_id)
                                if acknowledge and event.get("delivery_ack") is True:
                                    if accepted is None or not event.get("delivery_id"):
                                        return
                                    await acknowledge()
                                events, outcomes = [event], [accepted]
                            for event, accepted in zip(events, outcomes):
                                if accepted and event.get("event") == "stats":
                                    packets = event.get("total_packets", packets)
                                    dropped = event.get("blocked_total", dropped)
                                elif accepted and event.get("event") == "app_classified":
                                    packets += 1
                                    dropped += bool(event.get("blocked"))
                                if accepted and manager._clients and event.get("event") in (
                                    "anomaly",
                                    "app_classified",
                                    "security_alert",
                                ):
                                    await manager.broadcast(event)
                    except (ValueError, UnicodeDecodeError, RecursionError):
                        pass
    except (OSError, asyncio.IncompleteReadError):
        pass
    except sqlite3.Error as exc:
        print(f"[ipc] capture storage unavailable: {type(exc).__name__}")
    finally:
        _active_engine_conns.discard(writer)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        if session_id is not None:
            try:
                await asyncio.to_thread(db_manager.end_capture_session, session_id, packets=packets, dropped=dropped)
            except Exception as exc:
                print(f"[ipc] warning: failed to end capture session: {exc}")
        print(f"[ipc] C++ engine disconnected from {peer}.")


async def ipc_bridge() -> None:
    """Dashboard-side TCP listener to accept engine connections (§4 topology).
    If port 9000 is occupied by an engine server, retries connecting as a client with backoff.
    """
    global _ipc_server
    try:
        server = await asyncio.start_server(
            handle_engine_connection, ENGINE_HOST, ENGINE_PORT, limit=MAX_IPC_FRAME_SIZE + 65
        )
        _ipc_server = server
        print(f"[ipc] Dashboard listening for C++ engine on {ENGINE_HOST}:{ENGINE_PORT}")
        try:
            async with server:
                await server.serve_forever()
        finally:
            if _ipc_server is server:
                _ipc_server = None
            server.close()
            try:
                await server.wait_closed()
            except Exception:
                pass
    except OSError:
        if os.getenv("DPI_IPC_KEY") or os.getenv("DASH_MODE", "").lower() == "production":
            raise
        # Fallback if an engine is already running as a server on ENGINE_PORT
        print(f"[ipc] Port {ENGINE_PORT} in use; attempting outbound client connection...")
        while True:
            try:
                reader, writer = await asyncio.open_connection(ENGINE_HOST, ENGINE_PORT)
                await handle_engine_connection(reader, writer)
            except OSError:
                await asyncio.sleep(2.0)


async def mock_feeder() -> None:
    """Generates mock data only while disconnected from live engines (Violation 4)."""
    while True:
        await asyncio.sleep(1.0)
        if not _active_engine_conns:
            for _ in range(10):
                evt = _mock_event()
                state.ingest(evt)
                if manager._clients:
                    await manager.broadcast(evt)
            anomaly = _maybe_anomaly_event()
            if anomaly:
                state.ingest(anomaly)
                if manager._clients:
                    await manager.broadcast(anomaly)
            sec_alert = _maybe_security_alert()
            if sec_alert:
                state.ingest(sec_alert)
                if manager._clients:
                    await manager.broadcast(sec_alert)


# ---------------------------------------------------------------------------
# WebSocket connection manager
# ---------------------------------------------------------------------------

class ConnectionManager:
    def __init__(self, max_clients: int = 256, send_timeout: float = 2.0) -> None:
        self._clients: set[WebSocket] = set()
        self._max_clients = max_clients
        self._send_timeout = send_timeout
        self._accepting = 0

    async def connect(self, ws: WebSocket) -> bool:
        if len(self._clients) + self._accepting >= self._max_clients:
            await ws.close(code=1013)
            return False
        self._accepting += 1
        try:
            await ws.accept()
            self._clients.add(ws)
            return True
        finally:
            self._accepting -= 1

    def disconnect(self, ws: WebSocket) -> None:
        # Idempotent removal prevents ValueError on concurrent disconnect
        self._clients.discard(ws)

    async def send(self, ws: WebSocket, data: dict) -> bool:
        try:
            if isinstance(ws, WebSocket) and _protected_dashboard(ws) and not _reader_authenticated(ws):
                self.disconnect(ws)
                await asyncio.wait_for(ws.close(code=1008), self._send_timeout)
                return False
            await asyncio.wait_for(ws.send_json(data), self._send_timeout)
            return True
        except Exception:
            self.disconnect(ws)
            try:
                await asyncio.wait_for(ws.close(code=1013), self._send_timeout)
            except Exception:
                pass
            return False

    async def broadcast(self, data: dict) -> None:
        await asyncio.gather(*(self.send(ws, data) for ws in tuple(self._clients)))


manager = ConnectionManager()


async def ws_broadcaster() -> None:
    """Push aggregated stats to all connected WebSocket clients every second."""
    while True:
        await asyncio.sleep(WS_PUSH_INTERVAL)
        if manager._clients:
            await manager.broadcast(state.stats_snapshot())


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _start_time
    _start_time = time.monotonic()
    db_manager.init_db()
    # Start background tasks
    bridge_task = asyncio.create_task(ipc_bridge())
    mock_tasks = [asyncio.create_task(mock_feeder())] if os.getenv("DASH_DEMO_MODE") == "1" else []
    broadcast_task = asyncio.create_task(ws_broadcaster())
    try:
        yield
    finally:
        bridge_task.cancel()
        for task in mock_tasks:
            task.cancel()
        broadcast_task.cancel()
        # Close active engine connections and IPC server first so ipc_bridge's
        # server.wait_closed() does not deadlock waiting on open engine sockets.
        await shutdown_ipc_and_children()
        await asyncio.gather(
            bridge_task, *mock_tasks, broadcast_task, return_exceptions=True
        )


app = FastAPI(title="Packet Analyzer Dashboard", lifespan=lifespan)


@app.exception_handler(sqlite3.OperationalError)
async def database_unavailable(request: Request, exc: sqlite3.OperationalError):
    code = getattr(exc, "sqlite_errorcode", 0) & 255
    if code in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_READONLY,
                sqlite3.SQLITE_FULL, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR}:
        return Response("Capture storage unavailable", status_code=503)
    return Response("Database operation failed", status_code=500)

def _protected_dashboard(scope) -> bool:
    if os.getenv("DASH_MODE", "").lower() == "production":
        return True
    host = os.getenv("DASH_HOST", "127.0.0.1")
    if host not in {"127.0.0.1", "::1", "localhost"}:
        return True
    peer = scope.client
    if peer is None:
        return True
    try:
        return not ipaddress.ip_address(peer.host).is_loopback
    except ValueError:
        return True


def _credential(role: str) -> str:
    """Resolve a deployment-mounted credential at the point of authorization."""
    path = os.getenv("DASH_CREDENTIAL_FILE")
    if path is None:
        return os.getenv("DASH_READER_PASSWORD" if role == "reader" else "DASH_API_TOKEN", "")
    try:
        with open(path, "rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            return ""
        record = json.loads(raw)[role]
        value = record["secret"]
        expiry = record["expires_at"]
        if (not isinstance(value, str) or type(expiry) not in (int, float)
                or not math.isfinite(expiry) or expiry <= time.time() or record.get("revoked", False)):
            return ""
        return value
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return ""


def _reader_authenticated(scope) -> bool:
    password = _credential("reader")
    scheme, _, value = scope.headers.get("authorization", "").partition(" ")
    if not password or scheme.lower() != "basic":
        return False
    try:
        credentials = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return False
    return secrets.compare_digest(credentials, b"reader:" + password.encode())


class DashboardHTTPPolicy:
    headers = {
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "x-frame-options": "DENY",
        "content-security-policy": "frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
    }

    def __init__(self, app, rate=None, max_body=1 << 20):
        self.app = app
        self.rate = int(os.getenv("DASH_HTTP_RATE", "1200")) if rate is None else rate
        if self.rate < 1:
            raise ValueError("DASH_HTTP_RATE must be positive")
        self.max_body = max_body
        self.tokens = float(self.rate)
        self.updated = time.monotonic()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope)
        async def send_headers(message):
            if message["type"] == "http.response.start":
                from starlette.datastructures import MutableHeaders
                MutableHeaders(scope=message).update(self.headers)
            await send(message)

        now = time.monotonic()
        self.tokens = min(self.rate, self.tokens + (now-self.updated)*self.rate)
        self.updated = now
        if self.tokens < 1:
            return await Response(status_code=429, headers={"Retry-After": "1"})(scope, receive, send_headers)
        self.tokens -= 1
        if _protected_dashboard(request) and not _reader_authenticated(request):
            return await Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Packet Analyzer"'})(scope, receive, send_headers)
        length = request.headers.get("content-length")
        if length is not None and (not length.isascii() or not length.isdigit() or len(length) > 16):
            return await Response(status_code=400)(scope, receive, send_headers)
        if length and int(length) > self.max_body:
            return await Response(status_code=413)(scope, receive, send_headers)
        if request.method in {"POST", "PATCH", "PUT", "DELETE"} or "transfer-encoding" in request.headers or (length and int(length)):
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > self.max_body:
                    return await Response(status_code=413)(scope, receive, send_headers)
                body.extend(chunk)
                if not message.get("more_body"):
                    break
            original_receive = receive
            available = True
            async def replay():
                nonlocal available
                if available:
                    available = False
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await original_receive()
            receive = replay
        await self.app(scope, receive, send_headers)


app.add_middleware(DashboardHTTPPolicy)

_cors_origins = [o.strip() for o in os.getenv("DASH_CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:5173,http://localhost:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
app.include_router(ai_router)

# Serve frontend static files
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# REST endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
async def health_check() -> dict[str, Any]:
    """Liveness and IPC readiness probe."""
    uptime = max(0.0, round(time.monotonic() - _start_time, 2))
    engine_conns = len(_active_engine_conns)
    ipc_listening = _ipc_server is not None and _ipc_server.is_serving()
    return {
        "status": "ok",
        "uptime_seconds": uptime,
        "engine_connected": engine_conns > 0,
        "active_engine_connections": engine_conns,
        "ipc": {
            "host": ENGINE_HOST,
            "port": ENGINE_PORT,
            "listening": ipc_listening,
        },
    }


@app.get("/api/stats")
async def get_stats() -> dict:
    """Aggregated stats snapshot (§4.3 schema)."""
    return state.stats_snapshot()


@app.get("/api/connections")
async def get_connections(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> list[dict[str, Any]]:
    """Most recent classified connections (from database)."""
    return db_manager.get_recent_flows(limit=limit, offset=offset)


@app.get("/api/blocked")
async def get_blocked(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> list[dict[str, Any]]:
    """Only the blocked connections (from database)."""
    return db_manager.get_blocked_flows(limit=limit, offset=offset)


@app.get("/api/events")
async def get_events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    type: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
) -> list[dict[str, Any]]:
    """Recent anomaly/security events from the database with filters."""
    return db_manager.get_recent_events(limit=limit, offset=offset, event_type=type, src_ip=src_ip)


VALID_RULE_KINDS = {"ip", "domain", "app"}
VALID_RULE_ACTIONS = {"block", "allow"}
DISALLOWED_VALUE_RE = re.compile(r"[|&;$`<>'\"\\]")


def _require_rule_auth(request: Request) -> None:
    token = _credential("operator").strip()
    if not token:
        raise HTTPException(status_code=503, detail="Configure DASH_API_TOKEN to manage rules")
    provided = request.headers.get("x-api-token", "").strip()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        provided = provided or auth[7:].strip()
    if not secrets.compare_digest(provided.encode(), token.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")


def _validate_rule(kind: str, value: str, action: str = "block") -> tuple[str, str, str]:
    kind = (kind or "").strip().lower()
    value = (value or "").strip()
    action = (action or "").strip().lower()
    if kind not in VALID_RULE_KINDS:
        raise HTTPException(status_code=400, detail=f"Invalid rule kind: {kind}. Valid: {sorted(VALID_RULE_KINDS)}")
    if not value:
        raise HTTPException(status_code=400, detail="Rule value is required")
    if kind == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid IP address")
    if DISALLOWED_VALUE_RE.search(value):
        raise HTTPException(status_code=400, detail="Invalid value: contains disallowed characters")
    if action not in VALID_RULE_ACTIONS:
        raise HTTPException(status_code=400, detail=f"Invalid action: {action}. Valid: {sorted(VALID_RULE_ACTIONS)}")
    return kind, value, action


@app.post("/api/rules")
async def add_rule(request: Request, kind: str = Query(...), value: str = Query(...), action: str = Query("block"), source: str = Query("manual")) -> dict[str, Any]:
    """Add a new rule. Kind: ip|domain|app. Action: block|allow."""
    _require_rule_auth(request)
    kind, value, action = _validate_rule(kind, value, action)
    source = (source or "manual").strip() or "manual"
    if DISALLOWED_VALUE_RE.search(source):
        raise HTTPException(status_code=400, detail="Invalid source: contains disallowed characters")
    return await asyncio.to_thread(db_manager.add_rule, kind, value, action, source)


@app.delete("/api/rules/{rule_id}")
async def delete_rule(rule_id: int, request: Request) -> dict[str, Any]:
    """Delete (deactivate) a rule by ID."""
    _require_rule_auth(request)
    return {"deleted": await asyncio.to_thread(db_manager.delete_rule, rule_id)}


@app.get("/api/rules")
async def list_rules() -> list[dict[str, Any]]:
    """List rules from the database."""
    return await asyncio.to_thread(db_manager.get_rules)


@app.post("/api/rules/approve")
async def approve_rule(
    request: Request,
    suggestion_id: int | None = Query(None),
    kind: str | None = Query(None),
    value: str | None = Query(None),
    reason: str | None = Query(None),
) -> dict[str, Any]:
    """Approve a pending suggestion by ID, or approve a direct suggestion payload."""
    _require_rule_auth(request)
    if suggestion_id is not None:
        result = await asyncio.to_thread(db_manager.approve_rule_suggestion, int(suggestion_id))
        if not result.get("approved"):
            raise HTTPException(status_code=404, detail=f"Suggestion {suggestion_id} not found or not pending")
        return result

    if kind is None or value is None or reason is None:
        raise HTTPException(status_code=422, detail="Provide suggestion_id, or kind+value+reason")
    kind, value, _ = _validate_rule(kind, value, "block")
    reason = (reason or "").strip()
    if not reason:
        raise HTTPException(status_code=400, detail="Reason is required")
    if re.search(r"[;&$`]", reason):
        raise HTTPException(status_code=400, detail="Invalid reason: contains command-like characters")

    conn = db_manager.get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        rule_id = db_manager.ensure_active_rule(cur, kind, value, "block", "ai_approved")
        cur.execute(
            "UPDATE rule_suggestions SET status='approved', decided_at=CURRENT_TIMESTAMP WHERE kind=? AND value=? AND status='pending'",
            (kind, value),
        )
        conn.commit()
        return {"approved": True, "rule_id": rule_id, "kind": kind, "value": value, "reason": reason}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# AI Analyst Agent endpoints
# ---------------------------------------------------------------------------

@app.get("/api/ai/stats")
async def get_ai_stats() -> dict[str, Any]:
    return state.stats_snapshot()


def _ai_events(limit: int = 50) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 100))
    events = db_manager.get_recent_events(limit=limit)
    normalized = []
    for e in events:
        normalized.append(
            {
                "id": e.get("id"),
                "timestamp": e.get("timestamp") or e.get("created_at"),
                "type": e.get("type") or e.get("alert_type"),
                "src_ip": e.get("src_ip"),
                "severity": e.get("severity"),
                "detail": e.get("detail") or e.get("details_json"),
                "raw": e.get("raw"),
            }
        )
    return normalized


@app.get("/api/ai/events")
async def get_ai_events(limit: int = Query(50, ge=1, le=100)) -> list[dict[str, Any]]:
    return _ai_events(limit=limit)


@app.get("/api/ai/blocked")
async def get_ai_blocked(limit: int = Query(50, ge=1, le=500)) -> list[dict[str, Any]]:
    flows = db_manager.get_blocked_flows(limit=limit)
    return [
        {
            "id": f.get("id"),
            "src_ip": f.get("src_ip"),
            "dst_ip": f.get("dst_ip"),
            "dst_port": f.get("dst_port"),
            "protocol": f.get("protocol"),
            "app": f.get("app"),
            "sni": f.get("sni"),
            "reason": f.get("reason") or f.get("block_reason"),
            "timestamp": f.get("first_seen"),
        }
        for f in flows
    ]


@app.get("/api/ai/summary")
async def get_ai_summary() -> dict[str, Any]:
    stats = state.stats_snapshot()
    return {
        "stats": {
            "total_packets": stats.get("total_packets", 0),
            "total_bytes": stats.get("total_bytes", 0),
            "blocked_total": stats.get("blocked_total", 0),
            "scan_alerts": stats.get("scan_alerts", 0),
            "syn_flood_alerts": stats.get("syn_flood_alerts", 0),
            "dns_tunnel_alerts": stats.get("dns_tunnel_alerts", 0),
            "malicious_domain_blocks": stats.get("malicious_domain_blocks", 0),
            "vpn_detections": stats.get("vpn_detections", 0),
        },
        "blocked_connections": stats.get("blocked_total", 0),
        "recent_events": _ai_events(limit=10),
    }


@app.get("/api/ai/summary_v2")
async def get_ai_summary_v2() -> dict[str, Any]:
    stats = state.stats_snapshot()
    blocked = db_manager.get_blocked_flows(limit=20)
    return {
        "stats": stats,
        "recent_events": _ai_events(limit=20),
        "blocked_connections": blocked,
        "engine_status": "active" if _active_engine_conns else "inactive",
    }


@app.get("/api/ai/suggest_block")
async def suggest_block_rule(kind: str = Query(...), value: str = Query(...), reason: str = Query(...)) -> dict[str, Any]:
    """Create a pending rule suggestion. Never applies a rule."""
    kind, value, _ = _validate_rule(kind, value, "block")
    reason = (reason or "").strip()
    if not reason:
        raise HTTPException(status_code=400, detail="Reason is required")
    if re.search(r"[;&$`]", reason):
        raise HTTPException(status_code=400, detail="Invalid reason: contains command-like characters")
    suggestion = db_manager.add_rule_suggestion(kind, value, reason)
    return {
        "suggestion": suggestion,
        "requires_human_approval": True,
        "applied": False,
    }


@app.get("/api/ai/suggestions")
async def get_ai_suggestions() -> dict[str, Any]:
    pending = db_manager.get_rule_suggestions()
    return {"suggestions": pending, "count": len(pending)}


@app.get("/api/ai/health")
async def ai_health_check() -> dict[str, Any]:
    provider = os.getenv("LLM_PROVIDER", "groq").strip().lower()
    model = os.getenv("LLM_MODEL", "").strip()
    default_models = {
        "groq": os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
        "ollama": os.getenv("OLLAMA_MODEL", "llama3.1"),
    }
    effective_model = model or default_models.get(provider, "")
    reachable = False
    detail = "not checked"
    try:
        import ai_agent as _ai

        if hasattr(_ai, "check_llm_health"):
            health_fn = _ai.check_llm_health
            health = await health_fn() if asyncio.iscoroutinefunction(health_fn) else health_fn()
            reachable = bool(health.get("reachable"))
            detail = str(health.get("detail", detail))
            effective_model = str(health.get("model", effective_model)) or effective_model
            provider = str(health.get("provider", provider)) or provider
        else:
            detail = "health probe not implemented; fallback available"
    except Exception as exc:
        detail = f"health probe error: {type(exc).__name__}"

    return {
        "status": "healthy" if reachable else "degraded",
        "provider": provider,
        "model": effective_model,
        "llm_reachable": reachable,
        "fallback_active": not reachable,
        "detail": detail,
    }


# ---------------------------------------------------------------------------
# WebSocket live endpoint
# ---------------------------------------------------------------------------

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    if _protected_dashboard(ws) and not _reader_authenticated(ws):
        await ws.close(code=1008)
        return
    origin = ws.headers.get("origin")
    if origin and origin not in _cors_origins:
        await ws.close(code=1008)
        return
    if not await manager.connect(ws):
        return
    try:
        # Send an immediate snapshot so the client doesn't wait 1 s
        if not await manager.send(ws, state.stats_snapshot()):
            return
        while True:
            # Keep the socket alive; broadcaster handles pushes
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(ws)


# ---------------------------------------------------------------------------
# Report export
# ---------------------------------------------------------------------------

def _fmt_bytes(num: int | float) -> str:
    val = float(num or 0)
    if val >= 1e9:
        return f"{val / 1e9:.2f} GB"
    if val >= 1e6:
        return f"{val / 1e6:.2f} MB"
    if val >= 1e3:
        return f"{val / 1e3:.1f} KB"
    return f"{int(val)} B"


def _fmt_bps(bps: float) -> str:
    val = float(bps or 0)
    if val >= 1e6:
        return f"{val / 1e6:.2f} Mbps"
    if val >= 1e3:
        return f"{val / 1e3:.1f} Kbps"
    return f"{round(val)} bps"


def _summarize_alert_event(event: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return (timestamp_str, alert_type, action_label, detail_text) for reports."""
    ts_raw = event.get("ts")
    ts_str = "—"
    if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool) and math.isfinite(ts_raw) and ts_raw > 0:
        try:
            ts_str = time.strftime("%H:%M:%S", time.localtime(ts_raw))
        except (ValueError, OverflowError, OSError):
            ts_str = "—"

    alert_type = str(
        event.get("alert_type") or event.get("type") or event.get("reason") or "ALERT"
    ).upper()

    if event.get("blocked"):
        action = "BLOCKED"
    elif alert_type == "VPN_DETECTED":
        action = "FLAGGED"
    else:
        action = "ALERT"

    detail = event.get("detail")
    if isinstance(detail, dict):
        detail_text = " ".join(f"{k}={v}" for k, v in detail.items())
    elif detail:
        detail_text = str(detail)
    else:
        detail_text = str(event.get("app_or_domain") or "—")

    return ts_str, alert_type, action, detail_text


_ALERT_BADGE_COLORS = {
    "MALICIOUS": ("#ff9994", "rgba(248, 81, 73, 0.16)", "rgba(248, 81, 73, 0.45)"),
    "SYN_FLOOD": ("#ff9994", "rgba(248, 81, 73, 0.16)", "rgba(248, 81, 73, 0.45)"),
    "VPN_DETECTED": ("#ffdf85", "rgba(227, 179, 65, 0.16)", "rgba(227, 179, 65, 0.45)"),
    "PORT_SCAN": ("#ffb86c", "rgba(255, 159, 0, 0.16)", "rgba(255, 159, 0, 0.45)"),
    "DNS_TUNNEL": ("#76e3ea", "rgba(118, 227, 234, 0.16)", "rgba(118, 227, 234, 0.45)"),
}


def _render_html_report() -> str:
    snap = state.stats_snapshot()
    total_classified = max(1, sum(snap["app_breakdown"].values()))
    rows = "".join(
        (
            f"<tr>"
            f"<td>{html.escape(str(app))}</td>"
            f"<td class='mono r'>{count:,}</td>"
            f"<td class='mono r'>{(count / total_classified) * 100:.1f}%</td>"
            f"</tr>"
        )
        for app, count in sorted(
            snap["app_breakdown"].items(), key=lambda x: -x[1]
        )
    )
    total_blocked_reasons = max(1, sum(snap["blocked_reasons"].values()))
    blocked_rows = "".join(
        (
            f"<tr>"
            f"<td><span class='badge' style='color:#ff9994;background:rgba(248,81,73,0.16);border-color:rgba(248,81,73,0.45)'>{html.escape(str(reason))}</span></td>"
            f"<td class='mono r'>{count:,}</td>"
            f"<td class='mono r'>{(count / total_blocked_reasons) * 100:.1f}%</td>"
            f"</tr>"
        )
        for reason, count in sorted(
            snap["blocked_reasons"].items(), key=lambda x: -x[1]
        )
    )

    REPORT_RECENT_EVENT_LIMIT = 25

    alert_rows_list = []
    for ev in list(state.events)[:REPORT_RECENT_EVENT_LIMIT]:
        ts_str, atype, action, detail_text = _summarize_alert_event(ev)
        fg, bg, border = _ALERT_BADGE_COLORS.get(
            atype, ("#c9d1d9", "rgba(139,148,158,0.15)", "rgba(139,148,158,0.35)")
        )
        action_color = "#ff9994" if action == "BLOCKED" else "#ffdf85"
        alert_rows_list.append(
            f"<tr>"
            f"<td class='mono dim'>{html.escape(ts_str)}</td>"
            f"<td><span class='badge' style='color:{fg};background:{bg};border-color:{border}'>{html.escape(atype)}</span></td>"
            f"<td class='mono' style='color:{action_color};font-weight:600'>{html.escape(action)}</td>"
            f"<td class='mono'>{html.escape(detail_text)}</td>"
            f"</tr>"
        )
    alert_rows = "".join(alert_rows_list)

    total_alerts = (
        snap["scan_alerts"]
        + snap["syn_flood_alerts"]
        + snap["dns_tunnel_alerts"]
        + snap["malicious_domain_blocks"]
        + snap["vpn_detections"]
    )
    alert_banner_class = "banner-alert" if total_alerts > 0 else "banner-ok"
    alert_banner_text = (
        f"{total_alerts:,} total security alert(s) recorded across detectors"
        if total_alerts > 0
        else "No security alerts recorded — traffic nominal"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Packet Analyzer Pro — DPI Report</title>
  <style>
    :root {{
      --bg: #0e141d;
      --bg2: #131a26;
      --bg3: #1c2536;
      --border: #263345;
      --text: #e6edf3;
      --text-dim: #9aa5b4;
      --blue: #58a6ff;
      --green: #3fb950;
      --red: #ff9994;
      --orange: #ffdf85;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      margin: 0;
      padding: 28px 36px;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .report-header {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 18px 22px;
      background: #111722;
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 18px;
    }}
    h1 {{
      margin: 0;
      font-size: 1.25rem;
      color: #f0f6fc;
      letter-spacing: 0.02em;
    }}
    .meta {{
      font-size: 0.85rem;
      color: var(--text-dim);
      margin-top: 4px;
    }}
    .policy-pill {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.78rem;
      padding: 4px 10px;
      border-radius: 4px;
      border: 1px solid rgba(56, 139, 253, 0.4);
      background: rgba(56, 139, 253, 0.14);
      color: #93c5fd;
    }}
    .banner-alert, .banner-ok {{
      padding: 10px 16px;
      border-radius: 6px;
      font-size: 0.9rem;
      font-weight: 600;
      margin-bottom: 20px;
      border: 1px solid;
    }}
    .banner-alert {{
      background: rgba(248, 81, 73, 0.14);
      border-color: rgba(248, 81, 73, 0.45);
      color: #ffb4ae;
    }}
    .banner-ok {{
      background: rgba(63, 185, 80, 0.12);
      border-color: rgba(63, 185, 80, 0.35);
      color: #7ee787;
    }}
    h2 {{
      font-size: 0.95rem;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: #93c5fd;
      margin: 24px 0 12px;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border);
    }}
    .stat-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin-bottom: 22px;
    }}
    .stat {{
      padding: 12px 16px;
      background: var(--bg2);
      border-radius: 6px;
      border: 1px solid var(--border);
    }}
    .stat.alert-active {{
      border-color: rgba(248, 81, 73, 0.5);
      background: rgba(248, 81, 73, 0.08);
    }}
    .stat h3 {{
      margin: 0 0 6px;
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-dim);
    }}
    .stat p {{
      margin: 0;
      font-size: 1.35rem;
      font-weight: 700;
      color: #f0f6fc;
      font-family: 'JetBrains Mono', monospace;
    }}
    .stat .sub {{
      font-size: 0.75rem;
      color: var(--text-dim);
      margin-top: 2px;
      font-family: 'JetBrains Mono', monospace;
    }}
    table {{
      border-collapse: collapse;
      width: 100%;
      margin-bottom: 22px;
      background: var(--bg2);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
    }}
    th, td {{
      border-bottom: 1px solid #1a2433;
      padding: 9px 14px;
      text-align: left;
      font-size: 0.85rem;
    }}
    th {{
      background: #111722;
      color: var(--text-dim);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }}
    .mono {{ font-family: 'JetBrains Mono', monospace; }}
    .dim {{ color: var(--text-dim); }}
    .r {{ text-align: right; }}
    .empty {{
      text-align: center;
      color: var(--text-dim);
      padding: 20px;
      font-style: italic;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.74rem;
      font-weight: 700;
      border: 1px solid;
    }}
    @media print {{
      body {{ background: #fff; color: #111; padding: 16px; }}
      .report-header, .stat, table {{ background: #fff; border-color: #cbd5e1; }}
      th {{ background: #f1f5f9; color: #334155; }}
      h1, .stat p {{ color: #0f172a; }}
      h2 {{ color: #1d4ed8; }}
    }}
  </style>
</head>
<body>
  <div class="report-header">
    <div>
      <h1>Packet Analyzer Pro — DPI Report</h1>
      <div class="meta">Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}</div>
    </div>
    <div class="policy-pill">VPN Policy: {html.escape(VPN_ACTION.upper())}</div>
  </div>

  <div class="{alert_banner_class}">{html.escape(alert_banner_text)}</div>

  <h2>Stage 01–04 Telemetry Summary</h2>
  <div class="stat-grid">
    <div class="stat"><h3>Total Packets</h3><p>{snap['total_packets']:,}</p></div>
    <div class="stat"><h3>Total Bytes</h3><p>{_fmt_bytes(snap['total_bytes'])}</p><div class="sub">{snap['total_bytes']:,} B</div></div>
    <div class="stat"><h3>Throughput</h3><p>{_fmt_bps(snap['throughput_bps'])}</p><div class="sub">{snap['throughput_bps']:,.0f} bps</div></div>
    <div class="stat {'alert-active' if snap['blocked_total'] > 0 else ''}"><h3>Blocked Packets</h3><p>{snap['blocked_total']:,}</p></div>
    <div class="stat {'alert-active' if snap['malicious_domain_blocks'] > 0 else ''}"><h3>Malicious Blocks</h3><p>{snap['malicious_domain_blocks']}</p></div>
    <div class="stat {'alert-active' if snap['vpn_detections'] > 0 else ''}"><h3>VPN Detections</h3><p>{snap['vpn_detections']}</p><div class="sub">Blocked: {snap['vpn_blocks']}</div></div>
    <div class="stat {'alert-active' if snap['scan_alerts'] > 0 else ''}"><h3>Port Scan Alerts</h3><p>{snap['scan_alerts']}</p></div>
    <div class="stat {'alert-active' if snap['syn_flood_alerts'] > 0 else ''}"><h3>SYN Flood Alerts</h3><p>{snap['syn_flood_alerts']}</p></div>
    <div class="stat {'alert-active' if snap['dns_tunnel_alerts'] > 0 else ''}"><h3>DNS Tunnel Alerts</h3><p>{snap['dns_tunnel_alerts']}</p></div>
  </div>

  <h2>Recent Security Alerts</h2>
  <table>
    <thead>
      <tr><th>Time</th><th>Alert Type</th><th>Action</th><th>Details</th></tr>
    </thead>
    <tbody>
      {alert_rows if alert_rows else '<tr><td colspan="4" class="empty">No security alerts recorded during this session.</td></tr>'}
    </tbody>
  </table>

  <h2>Application Breakdown</h2>
  <table>
    <thead>
      <tr><th>Application</th><th class="r">Packets</th><th class="r">Share</th></tr>
    </thead>
    <tbody>
      {rows if rows else '<tr><td colspan="3" class="empty">No application traffic recorded yet.</td></tr>'}
    </tbody>
  </table>

  <h2>Blocked Traffic by Reason</h2>
  <table>
    <thead>
      <tr><th>Reason</th><th class="r">Count</th><th class="r">Share</th></tr>
    </thead>
    <tbody>
      {blocked_rows if blocked_rows else '<tr><td colspan="3" class="empty">No blocked traffic recorded.</td></tr>'}
    </tbody>
  </table>
</body>
</html>"""


@app.get("/api/report")
async def export_report(format: Literal["html", "pdf"] = "html"):
    """
    Export a snapshot report.
    ?format=html  → HTML file download
    ?format=pdf   → PDF file download (requires reportlab)
    """
    html_content = _render_html_report()

    if format == "pdf":
        try:
            from io import BytesIO

            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.platypus import (
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )

            snap = state.stats_snapshot()
            buf = BytesIO()
            doc = SimpleDocTemplate(
                buf,
                pagesize=A4,
                leftMargin=36,
                rightMargin=36,
                topMargin=36,
                bottomMargin=36,
            )
            styles = getSampleStyleSheet()
            title_style = ParagraphStyle(
                "EnterpriseTitle",
                parent=styles["Title"],
                textColor=colors.HexColor("#0f172a"),
                fontSize=18,
                spaceAfter=4,
            )
            heading_style = ParagraphStyle(
                "EnterpriseHeading",
                parent=styles["Heading2"],
                textColor=colors.HexColor("#1f6feb"),
                fontSize=12,
                spaceBefore=10,
                spaceAfter=6,
            )
            story = []

            story.append(Paragraph("Packet Analyzer Pro — DPI Report", title_style))
            story.append(
                Paragraph(
                    f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; "
                    f"VPN Policy: {xml_escape(VPN_ACTION.upper())}",
                    styles["Normal"],
                )
            )
            story.append(Spacer(1, 14))

            story.append(Paragraph("Stage 01–04 Telemetry Summary", heading_style))
            summary_rows = [
                ["Metric", "Value", "Metric", "Value"],
                [
                    "Total Packets",
                    f"{snap['total_packets']:,}",
                    "Port Scan Alerts",
                    str(snap["scan_alerts"]),
                ],
                [
                    "Total Bytes",
                    f"{_fmt_bytes(snap['total_bytes'])} ({snap['total_bytes']:,} B)",
                    "SYN Flood Alerts",
                    str(snap["syn_flood_alerts"]),
                ],
                [
                    "Throughput",
                    f"{_fmt_bps(snap['throughput_bps'])} ({snap['throughput_bps']:,.0f} bps)",
                    "DNS Tunnel Alerts",
                    str(snap["dns_tunnel_alerts"]),
                ],
                [
                    "Blocked Total",
                    f"{snap['blocked_total']:,}",
                    "Malicious Blocks",
                    str(snap["malicious_domain_blocks"]),
                ],
                [
                    "VPN Detections",
                    str(snap["vpn_detections"]),
                    "VPN Blocks",
                    str(snap["vpn_blocks"]),
                ],
            ]
            summary_table = Table(summary_rows, colWidths=[115, 145, 115, 145])
            summary_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#131a26")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                        ("PADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            story.append(summary_table)
            story.append(Spacer(1, 12))

            story.append(Paragraph("Recent Security Alerts", heading_style))
            recent_events = list(state.events)[:25]
            if recent_events:
                ev_table_rows = [["Time", "Type", "Action", "Detail"]]
                for ev in recent_events:
                    ts_str, atype, action, detail_text = _summarize_alert_event(ev)
                    ev_table_rows.append(
                        [
                            ts_str,
                            atype,
                            action,
                            Paragraph(xml_escape(detail_text[:120]), styles["Normal"]),
                        ]
                    )
                ev_table = Table(ev_table_rows, colWidths=[60, 95, 65, 300])
                ev_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#131a26")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("PADDING", (0, 0), (-1, -1), 5),
                        ]
                    )
                )
                story.append(ev_table)
            else:
                story.append(
                    Paragraph("No security alerts recorded during this session.", styles["Normal"])
                )
            story.append(Spacer(1, 12))

            story.append(Paragraph("Application Breakdown", heading_style))
            app_items = sorted(snap["app_breakdown"].items(), key=lambda x: -x[1])
            if app_items:
                total_app_pkts = max(1, sum(c for _, c in app_items))
                app_rows = [["Application", "Packets", "Share"]]
                for app_name, count in app_items:
                    app_rows.append(
                        [
                            str(app_name),
                            f"{count:,}",
                            f"{(count / total_app_pkts) * 100:.1f}%",
                        ]
                    )
                app_table = Table(app_rows, colWidths=[260, 130, 130])
                app_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#131a26")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 9),
                            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                            ("PADDING", (0, 0), (-1, -1), 5),
                        ]
                    )
                )
                story.append(app_table)
            else:
                story.append(
                    Paragraph("No application traffic recorded yet.", styles["Normal"])
                )
            story.append(Spacer(1, 12))

            story.append(Paragraph("Blocked Traffic by Reason", heading_style))
            blocked_items = sorted(snap["blocked_reasons"].items(), key=lambda x: -x[1])
            if blocked_items:
                total_blk = max(1, sum(c for _, c in blocked_items))
                blk_rows = [["Reason", "Count", "Share"]]
                for reason, count in blocked_items:
                    blk_rows.append(
                        [
                            str(reason),
                            f"{count:,}",
                            f"{(count / total_blk) * 100:.1f}%",
                        ]
                    )
                blk_table = Table(blk_rows, colWidths=[260, 130, 130])
                blk_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#131a26")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 9),
                            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                            ("PADDING", (0, 0), (-1, -1), 5),
                        ]
                    )
                )
                story.append(blk_table)
            else:
                story.append(
                    Paragraph("No blocked traffic recorded.", styles["Normal"])
                )

            doc.build(story)
            pdf_bytes = buf.getvalue()

            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={
                    "Content-Disposition": "attachment; filename=dpi_report.pdf"
                },
            )

        except ImportError:
            return Response(
                content="reportlab not installed. Run: pip install reportlab",
                status_code=500,
            )

    # Default: HTML
    return Response(
        content=html_content,
        media_type="text/html",
        headers={"Content-Disposition": "attachment; filename=dpi_report.html"},
    )


# ---------------------------------------------------------------------------
# Root — serve the dashboard
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def root():
    with open(INDEX_HTML_PATH, encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Local launcher: bind to loopback by default.
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    host = os.getenv("DASH_HOST", "127.0.0.1")
    port = int(os.getenv("DASH_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)
