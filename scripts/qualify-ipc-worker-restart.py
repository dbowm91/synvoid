#!/usr/bin/env python3
"""Recover a real supervised signed worker in an isolated Linux loopback lab."""
import argparse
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
HOST = "ipc-restart.test"


def owned_workers(supervisor_pid, binary):
    # Identify only direct children in the session/process group created by us.
    result = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            pid, parent, group, session = int(entry.name), int(stat[1]), int(stat[2]), int(stat[3])
            if (parent, group, session) != (supervisor_pid,) * 3:
                continue
            if (entry / "exe").resolve(strict=True) != binary:
                continue
            args = (entry / "cmdline").read_bytes().split(b"\0")
            if b"--unified-server-worker" not in args:
                continue
            result[pid] = int(stat[19])  # /proc/PID/stat starttime (field 22)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return result


def stop(child):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        child.wait(12)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGKILL)
    child.wait(5)


def case(binary, parent, mode):
    root = parent / mode
    config = root / "config"
    (config / "sites").mkdir(parents=True)
    for name in ("run", "tmp", "logs", "data", "state", "cache", "config-home", "upload", "quarantine"):
        (root / name).mkdir(mode=0o700)
    marker = secrets.token_hex(16).encode()

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(marker)))
            self.end_headers()
            self.wfile.write(marker)

        def log_message(self, *_args):
            pass

    with contextlib.ExitStack() as stack:
        origin = stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        with socket.socket() as a, socket.socket() as b:
            for sock in (a, b):
                sock.bind((LOOP, 0))
            http_port, control_port = (sock.getsockname()[1] for sock in (a, b))

        quote = lambda value: json.dumps(str(value))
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
[defaults.upload]
sandbox_dir = {quote(root / "upload")}
quarantine_dir = {quote(root / "quarantine")}
[ip_feeds]
enabled = false
[rule_feed]
enabled = false
[yara_feed]
enabled = false
[persistence]
enabled = false
[honeypot_port]
enabled = false
[security]
ipc_enforce_signing = true
allow_insecure_ipc_key = false
ipc_session_key_env = "SYNVOID_IPC_KEY"
worker_sandbox = "{mode}"
""")
        (config / "sites" / "origin.toml").write_text(f"""
[site]
domains = ["{HOST}"]
[site.upstream]
default = "http://{LOOP}:{origin.server_port}"
[bot]
enabled = false
""")
        env = {"PATH": os.defpath, "LANG": "C.UTF-8", "HOME": str(root),
               "TMPDIR": str(root / "tmp"), "XDG_RUNTIME_DIR": str(root / "run"),
               "XDG_DATA_HOME": str(root / "data"), "XDG_STATE_HOME": str(root / "state"),
               "XDG_CACHE_HOME": str(root / "cache"), "XDG_CONFIG_HOME": str(root / "config-home"),
               # Linux PlatformPaths uses these exact deployment overrides.
               "XDG_DATA_DIRS": str(root / "data"), "XDG_LOG_DIR": str(root / "logs"),
               "XDG_CACHE_DIR": str(root / "cache"), "XDG_CONFIG_DIRS": str(root / "config-home"),
               "SYNVOID_IPC_KEY": secrets.token_hex(32), "RUST_LOG": "info"}
        command = [str(binary), "--config-path", str(config)]
        subprocess.run(command + ["--configtest"], cwd=root, env=env, timeout=30, check=True)
        log_path = root / "supervisor.log"
        with log_path.open("wb") as log:
            child = subprocess.Popen(command + ["--foreground"], cwd=root, env=env,
                                     stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                     start_new_session=True)

            def healthy_worker(exclude=None, expected_sandbox_entries=0):
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if child.poll() is not None:
                        raise RuntimeError(f"Supervisor exited {child.returncode}")
                    workers = owned_workers(child.pid, binary)
                    conn = http.client.HTTPConnection(LOOP, http_port, timeout=2)
                    served = False
                    try:
                        conn.request("GET", "/ipc-qualification",
                                     headers={"Host": HOST, "User-Agent": "Mozilla/5.0"})
                        response = conn.getresponse()
                        served = response.status == 200 and response.read(len(marker) + 1) == marker
                    except (OSError, http.client.HTTPException):
                        pass
                    finally:
                        conn.close()
                    # A sandboxed child may not delete its read-only key;
                    # the signed, PID-bound owner must retire it.
                    no_keys = not list((root / "tmp").glob("synvoid-ipc-key-*/key"))
                    sandbox_entries = log_path.read_text(errors="replace").count("Worker sandbox enforced:")
                    sandbox_ok = sandbox_entries == expected_sandbox_entries
                    if served and no_keys and sandbox_ok and len(workers) == 1:
                        worker = next(iter(workers.items()))
                        if worker != exclude:
                            return worker
                    time.sleep(0.3)
                raise RuntimeError("Worker did not serve exact origin marker with consumed signing handoff")

            try:
                entries = int(mode == "required")
                original = healthy_worker(expected_sandbox_entries=entries)
                print(f"sandbox={mode}: initial real worker served marker and retired key", flush=True)
                # pidfd is an exact process reference, not a global PID kill.
                fd = os.pidfd_open(original[0])
                try:
                    if owned_workers(child.pid, binary).get(original[0]) != original[1]:
                        raise RuntimeError("Owned worker identity changed before fault")
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                finally:
                    os.close(fd)
                replacement = healthy_worker(exclude=original, expected_sandbox_entries=2 * entries)
                assert replacement != original
                assert original[0] not in owned_workers(child.pid, binary)
                assert not list((root / "tmp").glob("*panic.log"))
                print(f"sandbox={mode}: real worker replacement served marker and retired key", flush=True)
            except Exception:
                print(log_path.read_text(errors="replace")[-16000:])
                raise
            finally:
                stop(child)
        if owned_workers(child.pid, binary):
            raise RuntimeError("Owned worker remained after supervisor shutdown")
        if list((root / "tmp").glob("synvoid-ipc-key-*/key")):
            raise RuntimeError("Unconsumed owner key remained after shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synvoid", type=Path, required=True)
    args = parser.parse_args()
    binary = args.synvoid.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="svipc-") as temporary:
        for mode in ("off", "required"):
            case(binary, Path(temporary), mode)


if __name__ == "__main__":
    main()
