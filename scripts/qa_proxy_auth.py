"""Exercise an isolated Caddy TLS frontend with Chromium and a pinned fixture cert."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import httpx
from playwright.sync_api import sync_playwright


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def verify(root, caddy, openssl):
    backend, ipc, tls = port(), port(), port()
    origin = f"https://127.0.0.1:{tls}"
    password = secrets.token_hex(32)
    env = dict(os.environ, DASH_MODE="production", DASH_DEMO_MODE="0",
               DASH_READER_PASSWORD=password, DPI_IPC_KEY=secrets.token_hex(32),
               DASH_API_TOKEN=secrets.token_hex(32), DASH_CORS_ORIGINS=origin)
    key, cert = root/"tls.key", root/"tls.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    pub = subprocess.check_output([openssl, "x509", "-in", cert, "-pubkey", "-noout"])
    der = subprocess.check_output([openssl, "pkey", "-pubin", "-outform", "der"], input=pub)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    config = root/"Caddyfile"
    config.write_text("{\n admin off\n auto_https disable_redirects\n persist_config off\n}\n" +
                      f'{origin} {{\n bind 127.0.0.1\n tls "{cert.as_posix()}" "{key.as_posix()}"\n'
                      f" reverse_proxy 127.0.0.1:{backend}\n}}\n")
    boot = ("import sys,uvicorn; from pathlib import Path; from dashboard import db_manager;"
            "db_manager.DB_PATH=Path(sys.argv[1]); from dashboard import server;"
            "server.ENGINE_PORT=int(sys.argv[2]);"
            "uvicorn.run(server.app,host='127.0.0.1',port=int(sys.argv[3]))")
    processes = []
    try:
        processes.append(subprocess.Popen([sys.executable, "-c", boot, root/"qa.db", str(ipc), str(backend)],
                                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        processes.append(subprocess.Popen([caddy, "run", "--config", config], cwd=root,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                          env=dict(os.environ, APPDATA=str(root), LOCALAPPDATA=str(root))))
        with httpx.Client(verify=ssl.create_default_context(cafile=str(cert)), trust_env=False) as client:
            deadline = time.monotonic()+15
            while time.monotonic()<deadline:
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("proxy or dashboard exited")
                try:
                    if client.get(origin+"/api/stats").status_code == 401:
                        break
                except httpx.ConnectError:
                    pass
                time.sleep(.1)
            else:
                raise RuntimeError("expected TLS dashboard authentication challenge")
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome", args=["--ignore-certificate-errors-spki-list="+pin])
            try:
                context = browser.new_context(http_credentials={"username":"reader","password":password,
                                                                "origin":origin})
                page = context.new_page()
                assert page.goto(origin+"/api/stats").status == 200
                total = page.evaluate("""url => new Promise((resolve,reject) => {
                    const ws = new WebSocket(url);
                    const timer = setTimeout(() => {ws.close();reject(Error('timeout'))}, 5000);
                    ws.onmessage=e=>{clearTimeout(timer);ws.close();resolve(JSON.parse(e.data).total_packets)};
                    ws.onerror=()=>{clearTimeout(timer);reject(Error('websocket failed'))};
                })""", origin.replace("https:", "wss:")+"/ws")
                assert isinstance(total, int)
            finally:
                browser.close()
        print(json.dumps(dict(anonymous_https=401, authenticated_browser=200, wss_snapshot=True)))
    finally:
        for proc in reversed(processes):
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caddy", type=Path)
    parser.add_argument("openssl", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        verify(Path(temp), args.caddy.resolve(), args.openssl.resolve())
