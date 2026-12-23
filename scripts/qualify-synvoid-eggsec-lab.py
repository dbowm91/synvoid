#!/usr/bin/env python3
"""Loopback purple-team lab: SynVoid edge + healthy upstream + eggsec probes.

localhost / 127.0.0.1 only. Requires a built `synvoid` binary (default: target/ci/synvoid)
and `eggsec` on PATH or via --eggsec-bin.

Environment (not printed):
  SYNVOID_ADMIN_TOKEN, SYNVOID_IPC_KEY — required for supervisor IPC/admin auth.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LAB_UA = "Mozilla/5.0 (synvoid-eggsec-lab)"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class EchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        body = json.dumps({"ok": True, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start_echo(port: int) -> tuple[threading.Thread, http.server.HTTPServer]:
    server = http.server.HTTPServer(("127.0.0.1", port), EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread, server


def write_lab_config(cfg_dir: Path, http_port: int, admin_port: int, upstream_port: int) -> None:
    log_dir = cfg_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    main = f"""\
[server]
host = "127.0.0.1"
port = {http_port}
trusted_proxies = ["127.0.0.1"]

[admin]
enabled = true
port = {admin_port}
token_env_var = "SYNVOID_ADMIN_TOKEN"

[security]
ipc_enforce_signing = true
ipc_session_key_env = "SYNVOID_IPC_KEY"

[metrics]
enabled = true
port = 19090

[logging]
level = "info"
access_log = true
access_log_dir = "{log_dir}"
access_log_format = "json"

[fallback]
mode = "return_404"

[process_manager]
worker_threads = 2
"""
    (cfg_dir / "main.toml").write_text(main)
    sites = cfg_dir / "sites"
    sites.mkdir(parents=True, exist_ok=True)
    site = f"""\
[site]
domains = ["127.0.0.1", "localhost"]

[site.upstream]
default = "http://127.0.0.1:{upstream_port}/"
"""
    (sites / "lab.toml").write_text(site)


def wait_http(url: str, timeout: float = 30.0) -> bool:
    import urllib.request

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except OSError:
            time.sleep(0.25)
    return False


def run_eggsec(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--synvoid-bin",
        type=Path,
        default=Path("target/ci/synvoid"),
        help="Path to synvoid binary",
    )
    parser.add_argument("--eggsec-bin", type=Path, default=Path("eggsec"))
    parser.add_argument(
        "--scope",
        type=Path,
        default=None,
        help="eggsec scope file (default: eggsec repo examples/scope-localhost.toml)",
    )
    parser.add_argument("--skip-eggsec", action="store_true")
    parser.add_argument("--json-report", type=Path, default=None)
    args = parser.parse_args()

    synvoid_bin = args.synvoid_bin.resolve()
    if not synvoid_bin.is_file():
        print(f"synvoid binary missing: {synvoid_bin}", file=sys.stderr)
        return 2

    admin_token = os.environ.get("SYNVOID_ADMIN_TOKEN") or secrets.token_hex(16)
    ipc_key = os.environ.get("SYNVOID_IPC_KEY") or secrets.token_hex(16)
    os.environ["SYNVOID_ADMIN_TOKEN"] = admin_token
    os.environ["SYNVOID_IPC_KEY"] = ipc_key

    upstream_port = free_port()
    http_port = free_port()
    admin_port = free_port()

    cfg_dir = Path(tempfile.mkdtemp(prefix="synvoid-eggsec-lab-"))
    write_lab_config(cfg_dir, http_port, admin_port, upstream_port)

    _, echo_srv = start_echo(upstream_port)

    env = os.environ.copy()
    proc = subprocess.Popen(
        [
            str(synvoid_bin),
            "--foreground",
            "--config-path",
            str(cfg_dir),
            "-l",
            "info",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    report: dict = {
        "config_dir": str(cfg_dir),
        "http_base": f"http://127.0.0.1:{http_port}",
        "admin_base": f"http://127.0.0.1:{admin_port}",
        "upstream_port": upstream_port,
        "checks": {},
        "eggsec": {},
        "contract": {
            "waf_present": "Manual/structured findings — SynVoid is not in eggsec waf-detect vendor catalog; "
            "use blocked/challenge/tarpit outcomes + logs, not `waf: none detected` alone.",
        },
    }

    try:
        if not wait_http(f"http://127.0.0.1:{http_port}/", timeout=45):
            report["checks"]["synvoid_http"] = "timeout"
            print("SynVoid HTTP did not become ready", file=sys.stderr)
            return 1
        report["checks"]["synvoid_http"] = "ok"

        import urllib.request

        req = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/",
            headers={"User-Agent": LAB_UA},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            report["checks"]["proxy_200"] = resp.status == 200

        req_block = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/.env",
            headers={"User-Agent": LAB_UA},
        )
        import urllib.error

        try:
            urllib.request.urlopen(req_block, timeout=5)
            report["checks"]["waf_dotenv"] = "unexpected_2xx"
        except urllib.error.HTTPError as e:
            report["checks"]["waf_dotenv"] = e.code

        metrics_url = "http://127.0.0.1:19090/metrics"
        if wait_http(metrics_url, timeout=10):
            body = urllib.request.urlopen(metrics_url, timeout=5).read().decode()
            report["checks"]["prometheus_edge_series"] = "synvoid_edge_requests_total" in body

        if not args.skip_eggsec:
            eggsec = shutil.which(str(args.eggsec_bin)) or str(args.eggsec_bin.resolve())
            scope = args.scope
            if scope is None:
                eggsec_repo = Path("/agent/repos/eggsec/examples/scope-localhost.toml")
                scope = eggsec_repo if eggsec_repo.is_file() else None
            if scope is None or not Path(scope).is_file():
                report["eggsec"]["error"] = "scope file not found"
            else:
                target = f"http://127.0.0.1:{http_port}/"
                detect = run_eggsec(
                    [
                        eggsec,
                        "waf",
                        target,
                        "--detect-only",
                        "-c",
                        "2",
                        "--timeout",
                        "10",
                        "--scope",
                        str(scope),
                        "--strict-scope",
                        "--allow-private-resolution",
                        "--user-agent",
                        LAB_UA,
                    ]
                )
                report["eggsec"]["waf_detect_rc"] = detect.returncode
                report["eggsec"]["waf_detect_stdout"] = detect.stdout[-2000:]
                fuzz = run_eggsec(
                    [
                        eggsec,
                        "fuzz",
                        "http",
                        target,
                        "--scope",
                        str(scope),
                        "--strict-scope",
                        "--allow-private-resolution",
                        "--timeout",
                        "8",
                        "-c",
                        "2",
                        "--json",
                        "--user-agent",
                        LAB_UA,
                    ]
                )
                report["eggsec"]["fuzz_rc"] = fuzz.returncode
                if fuzz.stdout.strip():
                    try:
                        report["eggsec"]["fuzz_json"] = json.loads(fuzz.stdout)
                    except json.JSONDecodeError:
                        report["eggsec"]["fuzz_stdout"] = fuzz.stdout[-4000:]

        if args.json_report:
            args.json_report.write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        ok = report["checks"].get("synvoid_http") == "ok" and report["checks"].get("proxy_200")
        return 0 if ok else 1
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        echo_srv.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())