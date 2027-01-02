#!/usr/bin/env python3
"""Exercise the real foreground supervisor with isolated persistence and rule feed."""
import argparse
import base64
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import tempfile
import threading
import time

LOOP = "127.0.0.1"
HOST = "supervisor-qualification.test"


def fixture(root, http_port, control_port, backend_port, feed_port, enabled):
    config = root / "config"
    (config / "sites").mkdir(parents=True)
    for name in ("data", "run", "tmp", "feed", "logs"):
        (root / name).mkdir(mode=0o700)
    quote = lambda value: json.dumps(str(value))
    # RFC 8032 test-only public key, not a production key or signing identity.
    key = base64.b64encode(bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")).decode()
    (config / "main.toml").write_text(f"""
[server]
host = "{LOOP}"
port = {http_port}
trusted_proxies = []
[supervisor]
control_api_addr = "{LOOP}:{control_port}"
[fallback]
mode = "return_404"
[admin]
enabled = false
[metrics]
enabled = false
[tls]
enabled = false
[http3]
enabled = false
[dns]
enabled = false
[geoip]
enabled = false
update_enabled = false
[icmp_filter]
enabled = false
[logging]
level = "info"
access_log = false
access_log_dir = {quote(root / "logs")}
[defaults]
[ip_feeds]
enabled = false
[rule_feed]
enabled = true
url = "http://{LOOP}:{feed_port}/rules"
public_key = "{key}"
storage_dir = {quote(root / "feed")}
[yara_feed]
enabled = false
[persistence]
enabled = {str(enabled).lower()}
data_dir = {quote(root / "data")}
[honeypot_port]
enabled = false
[security]
ipc_session_key_env = "SYNVOID_IPC_KEY"
""")
    (config / "sites" / "fixture.toml").write_text(f"""
[site]
domains = ["{HOST}"]
[site.upstream]
default = "http://{LOOP}:{backend_port}"
[bot]
enabled = false
""")
    return config


def env_for(root):
    return {"PATH": os.defpath, "LANG": "C.UTF-8", "HOME": str(root),
            "TMPDIR": str(root / "tmp"), "XDG_RUNTIME_DIR": str(root / "run"),
            "XDG_DATA_HOME": str(root / "data-home"), "XDG_CONFIG_HOME": str(root / "config-home"),
            "XDG_STATE_HOME": str(root / "state-home"), "SYNVOID_IPC_KEY": secrets.token_hex(32),
            "RUST_LOG": "info", "RUST_BACKTRACE": "1"}


def stop(child):
    # A private session includes all workers; do not signal other supervisors.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        child.wait(12)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGKILL)
    child.wait(5)


def serve_case(binary, parent, enabled):
    root = parent / ("persist-on" if enabled else "persist-off")
    root.mkdir()
    marker = secrets.token_hex(16).encode()
    feed_seen = threading.Event()

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(marker)))
            self.end_headers()
            self.wfile.write(marker)

        def log_message(self, *_args):
            pass

    class Feed(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/rules":
                feed_seen.set()
            self.send_error(503, "Synthetic unavailable feed")

        def log_message(self, *_args):
            pass

    with contextlib.ExitStack() as stack:
        origin = stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), Origin))
        feed = stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), Feed))
        for server in (origin, feed):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        with socket.socket() as a, socket.socket() as b:
            for sock in (a, b):
                sock.bind((LOOP, 0))
            http_port, control_port = (sock.getsockname()[1] for sock in (a, b))
        config = fixture(root, http_port, control_port, origin.server_port, feed.server_port, enabled)
        env = env_for(root)
        command = [str(binary), "--config-path", str(config)]
        subprocess.run(command + ["--configtest"], cwd=root, env=env, timeout=30, check=True)
        log_path = root / "supervisor.log"
        with log_path.open("wb") as log:
            child = subprocess.Popen(command + ["--foreground"], cwd=root, env=env,
                                     stdout=log, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                deadline = time.monotonic() + 60
                served = False
                while time.monotonic() < deadline:
                    if child.poll() is not None:
                        raise RuntimeError(f"Supervisor exited {child.returncode}")
                    conn = http.client.HTTPConnection(LOOP, http_port, timeout=2)
                    try:
                        conn.request("GET", "/qualification", headers={"Host": HOST, "User-Agent": "Mozilla/5.0"})
                        response = conn.getresponse()
                        served = response.status == 200 and response.read(len(marker) + 1) == marker
                    except (OSError, http.client.HTTPException):
                        pass
                    finally:
                        conn.close()
                    if served and feed_seen.is_set():
                        break
                    time.sleep(0.3)
                if not served or not feed_seen.is_set() or child.poll() is not None:
                    raise RuntimeError("Foreground supervisor did not serve origin and reach local rule feed")
                if list((root / "tmp").glob("*panic.log")):
                    raise RuntimeError("Panic file created during startup")
                print(f"persistence={enabled}: real foreground origin HTTP + rule-feed fetch", flush=True)
            except Exception:
                print(log_path.read_text(errors="replace")[-16000:])
                raise
            finally:
                stop(child)
        if list((root / "tmp").glob("*panic.log")):
            raise RuntimeError("Panic file created during shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synvoid", type=Path, required=True)
    args = parser.parse_args()
    binary = args.synvoid.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="svq-") as temporary:
        for enabled in (False, True):
            serve_case(binary, Path(temporary), enabled)


if __name__ == "__main__":
    main()
