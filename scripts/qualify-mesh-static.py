#!/usr/bin/env python3
"""Functional two-node SynVoid mesh qualification; every socket is loopback."""
import argparse
import contextlib
import hashlib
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
import tomllib

LOOP = "127.0.0.1"
HOST = "mesh-fixture.test"
SERVICE = "qualification-static"

def run(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, timeout=30)

def identity(root, ca):
    root.mkdir()
    key = root / "node.pem"
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
    private = run("openssl", "pkey", "-in", key, "-outform", "DER")
    public = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    # Validate the RFC 8410 wrappers before extracting the raw key material.
    if private[:-32].hex() != "302e020100300506032b657004220420":
        raise ValueError("Unexpected Ed25519 PKCS#8 layout")
    if public[:-32].hex() != "302a300506032b6570032100":
        raise ValueError("Unexpected Ed25519 SPKI layout")
    seed = root / "node.seed"
    seed.write_bytes(private[-32:])
    seed.chmod(0o600)
    node = "node-" + hashlib.sha256(b"public-key-from:" + public[-32:]).hexdigest()[:16]
    cert = root / "node.crt"
    csr = root / "node.csr"
    ext = root / "extensions.cnf"
    ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{node},IP:{LOOP}\n")
    run("openssl", "req", "-new", "-key", key, "-subj", "/CN=" + node, "-out", csr)
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca / "ca.crt", "-CAkey", ca / "ca.key",
        "-set_serial", "0x" + secrets.token_hex(16), "-days", "1", "-extfile", ext, "-out", cert)
    return node, public[-32:].hex()

def fixture(root, ca, http_port, udp_port, control_port, own, peer, other_udp, backend_port, edge):
    config = root / "config"
    sites = config / "sites"
    sites.mkdir(parents=True)
    q = lambda value: json.dumps(str(value))
    upstream = f"http://{LOOP}:{backend_port}"
    main = f"""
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
[logging]
level = "debug"
[defaults]
[persistence]
enabled = false
[honeypot_port]
enabled = false
[tunnel.mesh]
enabled = true
bind_address = "{LOOP}"
port = {udp_port}
role = {1 if edge else 4}
network_id = "private-qualification"
[tunnel.mesh.node_identity]
private_key_path = {q(root / "node.seed")}
[tunnel.mesh.connection]
min_peer_connections = 0
[tunnel.mesh.tls]
mode = "strict"
cert_path = {q(root / "node.crt")}
key_path = {q(root / "node.pem")}
ca_path = {q(ca / "ca.crt")}
enforce_mutual_tls = true
strict_certificate_validation = true
auto_generate_certs = false
"""
    if edge:
        main += f"""
[[tunnel.mesh.seeds]]
address = "{LOOP}:{other_udp}"
node_id = "{peer[0]}"
public_key = "{peer[1]}"
network_id = "private-qualification"
"""
    # Bidirectional role grants are checked during the mesh handshake.
    name = "edge-grant-only" if edge else SERVICE
    main += f"""
[tunnel.mesh.local_upstreams.{name}]
upstream_url = "{upstream}"
[[tunnel.mesh.local_upstreams.{name}.peered_wafs]]
node_id = "{peer[0]}"
allowed = true
role = "{'origin' if edge else 'edge'}"
"""
    if edge:
        (sites / "edge.toml").write_text(f"""
[site]
domains = ["{HOST}"]
[site.upstream]
default = "{upstream}"
[proxy.backend]
type = "mesh"
upstream = "{SERVICE}"
[bot]
enabled = false
""")
    tomllib.loads(main)
    (config / "main.toml").write_text(main)
    return config

@contextlib.contextmanager
def process(command, node, env):
    with (node / "process.log").open("wb") as log:
        child = subprocess.Popen(command, cwd=node, env=env, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            yield child
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(5)
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(5)

def environment(node):
    runtime = node / "run"
    runtime.mkdir(mode=0o700)
    return {"PATH": os.defpath, "LANG": "C.UTF-8", "HOME": str(node), "RUST_BACKTRACE": "1",
            "RUST_LOG": "info,synvoid_mesh=debug,synvoid::supervisor=debug",
            "XDG_DATA_HOME": str(node / "data"), "XDG_CONFIG_HOME": str(node / "config-home"),
            "XDG_STATE_HOME": str(node / "state"), "XDG_RUNTIME_DIR": str(runtime),
            "SYNVOID_IPC_KEY": secrets.token_hex(32)}

def reserve(stack, typ):
    sock = stack.enter_context(socket.socket(socket.AF_INET, typ))
    sock.bind((LOOP, 0))
    return sock.getsockname()[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synvoid", type=Path)
    parser.add_argument("--fixtures-only", action="store_true", help="generate/verify config and certificates without running SynVoid")
    args = parser.parse_args()
    if args.synvoid is None and not args.fixtures_only:
        parser.error("--synvoid is required unless --fixtures-only is given")
    with tempfile.TemporaryDirectory(prefix="sv-mesh-") as folder, contextlib.ExitStack() as stack:
        root = Path(folder)
        ca, origin, edge = (root / name for name in ("ca", "origin", "edge"))
        ca.mkdir()
        run("openssl", "req", "-new", "-newkey", "ed25519", "-x509", "-noenc", "-days", "1",
            "-subj", "/CN=SynVoid loopback qualification", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-keyout", ca / "ca.key", "-out", ca / "ca.crt")
        origin_id, edge_id = identity(origin, ca), identity(edge, ca)
        for node, ident in ((origin, origin_id), (edge, edge_id)):
            for flag, name in (("-verify_hostname", ident[0]), ("-verify_ip", LOOP)):
                run("openssl", "verify", "-CAfile", ca / "ca.crt", flag, name, node / "node.crt")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/qualification":
                    self.send_error(404)
                    return
                body = marker
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        marker = secrets.token_hex(20).encode()
        backend = stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), Handler))
        # The edge's required direct fallback is a different HTTP listener, so
        # an accidental direct dispatch cannot yield the origin witness marker.
        fallback = stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), http.server.BaseHTTPRequestHandler))
        with contextlib.ExitStack() as ports:
            origin_http, edge_http, origin_control, edge_control = (
                reserve(ports, socket.SOCK_STREAM) for _ in range(4)
            )
            origin_udp, edge_udp = (reserve(ports, socket.SOCK_DGRAM) for _ in range(2))
        configs = (
            fixture(origin, ca, origin_http, origin_udp, origin_control, origin_id, edge_id, edge_udp, backend.server_port, False),
            fixture(edge, ca, edge_http, edge_udp, edge_control, edge_id, origin_id, origin_udp, fallback.server_port, True),
        )
        if args.fixtures_only:
            print("Loopback TOML and strict CA, IP and node certificate names verified")
            return
        for server in (backend, fallback):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        envs = environment(origin), environment(edge)
        binary = args.synvoid.resolve()
        commands = [[str(binary), "--config-path", str(config)] for config in configs]
        for command, node, env in zip(commands, (origin, edge), envs, strict=True):
            subprocess.run(command + ["--configtest"], cwd=node, env=env, timeout=30, check=True)

        def launch(node, command, env):
            return stack.enter_context(process(command + ["--foreground"], node, env))

        def poll(name, children, check):
            deadline = time.monotonic() + 60
            last = None
            while time.monotonic() < deadline:
                for role, child in children.items():
                    if (status := child.poll()) is not None:
                        raise RuntimeError(f"{name}: {role} SynVoid process exited with status {status}")
                try:
                    if check():
                        return
                except (OSError, http.client.HTTPException) as exc:
                    last = exc
                time.sleep(1.1)
            raise RuntimeError(f"{name} did not complete: {last}")

        last_http_status = None
        last_body_bytes = None

        def request(port, expected):
            nonlocal last_http_status, last_body_bytes
            # Mesh route discovery can use its full default five-second
            # collection window before it starts the backend request.
            conn = http.client.HTTPConnection(LOOP, port, timeout=15)
            try:
                conn.request("GET", "/qualification", headers={"Host": HOST, "User-Agent": "Mozilla/5.0"})
                response = conn.getresponse()
                last_http_status = response.status
                if response.status != 200:
                    return False
                body = response.read(len(expected) + 1)
                last_body_bytes = len(body)
                return body == expected
            finally:
                conn.close()

        try:
            server = launch(origin, commands[0], envs[0])
            def listening():
                with socket.create_connection((LOOP, origin_http), timeout=1):
                    return True
            poll("origin HTTP listener", {"origin": server}, listening)
            client = launch(edge, commands[1], envs[1])
            children = {"origin": server, "edge": client}

            def edge_mesh_ready():
                log = edge / "process.log"
                return "ready (mesh started)" in log.read_text(errors="replace")

            poll("edge mesh readiness", children, edge_mesh_ready)
            poll("edge -> strict QUIC/mTLS -> origin service", children, lambda: request(edge_http, marker))
            print("First HTTP request reached the expected private origin", flush=True)
            # Do not report a pass if the supervisor exits shortly after the first request.
            time.sleep(12)
            poll("repeat edge -> origin HTTP after startup", children, lambda: request(edge_http, marker))
            print("Two real SynVoid nodes served the expected private origin through strict loopback mesh")
        except Exception:
            print(f"Last client HTTP status in isolated fixture: {last_http_status}; "
                  f"body length: {last_body_bytes}; expected: {len(marker)}")
            for node in (origin, edge):
                logfile = node / "process.log"
                if logfile.exists():
                    print(f"{node.name} process log tail:\n{logfile.read_text(errors='replace')[-32000:]}")
            raise

if __name__ == "__main__":
    main()
