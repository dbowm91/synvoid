#!/usr/bin/env python3
"""Functional three-node SynVoid mesh qualification; every socket is loopback."""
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

def fixture(root, ca, http_port, udp_port, control_port, peers, backend_port, edge):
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
peer_message_timeout_secs = 5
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
        # Bootstrap stops after the first successful seed; additional origins
        # are configured peers, with identities still pinned in role grants.
        peer, other_udp = peers[0]
        main += f"""
[[tunnel.mesh.seeds]]
address = "{LOOP}:{other_udp}"
node_id = "{peer[0]}"
public_key = "{peer[1]}"
network_id = "private-qualification"
"""
        for _, other_udp in peers[1:]:
            main += f"""
[[tunnel.mesh.peers]]
address = "{LOOP}:{other_udp}"
"""
    # Bidirectional role grants are checked during the mesh handshake.
    name = "edge-grant-only" if edge else SERVICE
    main += f"""
[tunnel.mesh.local_upstreams.{name}]
upstream_url = "{upstream}"
"""
    for peer, _ in peers:
        main += f"""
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
        ca = root / "ca"
        nodes = tuple(root / name for name in ("origin-a", "origin-b", "edge"))
        edge = nodes[-1]
        ca.mkdir()
        run("openssl", "req", "-new", "-newkey", "ed25519", "-x509", "-noenc", "-days", "1",
            "-subj", "/CN=SynVoid loopback qualification", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-keyout", ca / "ca.key", "-out", ca / "ca.crt")
        ids = tuple(identity(node, ca) for node in nodes)
        for node, ident in zip(nodes, ids, strict=True):
            for flag, name in (("-verify_hostname", ident[0]), ("-verify_ip", LOOP)):
                run("openssl", "verify", "-CAfile", ca / "ca.crt", flag, name, node / "node.crt")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/qualification":
                    self.send_error(404)
                    return
                body = self.server.marker
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        markers = tuple(label.encode() + secrets.token_hex(20).encode() for label in ("a", "b"))
        backends = tuple(stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), Handler))
                         for _ in markers)
        for server, marker in zip(backends, markers, strict=True):
            server.marker = marker

        fallback_seen = threading.Event()

        class UnexpectedFallback(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                fallback_seen.set()
                self.send_error(502, "Unexpected direct dispatch")

        fallback = stack.enter_context(http.server.ThreadingHTTPServer((LOOP, 0), UnexpectedFallback))
        with contextlib.ExitStack() as ports:
            http_ports = tuple(reserve(ports, socket.SOCK_STREAM) for _ in nodes)
            control_ports = tuple(reserve(ports, socket.SOCK_STREAM) for _ in nodes)
            udp_ports = tuple(reserve(ports, socket.SOCK_DGRAM) for _ in nodes)
        configs = tuple(
            fixture(node, ca, http_ports[i], udp_ports[i], control_ports[i],
                    [(ids[2], udp_ports[2])] if i < 2 else list(zip(ids[:2], udp_ports[:2], strict=True)),
                    backends[i].server_port if i < 2 else fallback.server_port, i == 2)
            for i, node in enumerate(nodes)
        )
        if args.fixtures_only:
            print("Loopback TOML and strict CA, IP and node certificate names verified")
            return
        for server in (*backends, fallback):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        envs = tuple(environment(node) for node in nodes)
        binary = args.synvoid.resolve()
        commands = [[str(binary), "--config-path", str(config)] for config in configs]
        for command, node, env in zip(commands, nodes, envs, strict=True):
            subprocess.run(command + ["--configtest"], cwd=node, env=env, timeout=30, check=True)

        def launch(node, command, env):
            return stack.enter_context(process(command + ["--foreground"], node, env))

        def poll(name, children, check, timeout=60):
            deadline = time.monotonic() + timeout
            last = None
            while time.monotonic() < deadline:
                for role, child in children.items():
                    if (status := child.poll()) is not None:
                        raise RuntimeError(f"{name}: {role} SynVoid process exited with status {status}")
                try:
                    result = check()
                    if result and time.monotonic() <= deadline:
                        return result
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
                body = response.read(len(markers[0]) + 1)
                last_body_bytes = len(body)
                return body if body in expected else None
            finally:
                conn.close()

        try:
            children = {}
            for i, node in enumerate(nodes):
                children[node.name] = launch(node, commands[i], envs[i])

                def mesh_ready():
                    log = (node / "process.log").read_text(errors="replace")
                    if "ready (mesh started)" not in log:
                        return False
                    if node == edge:
                        return all(f"Established mesh peer connection: {ident[0]}" in log
                                   for ident in ids[:2])
                    return True

                poll(f"{node.name} mesh readiness", children, mesh_ready)

            first = poll("edge -> strict QUIC/mTLS -> origin service", children,
                         lambda: request(http_ports[2], markers))
            failed = markers.index(first)
            survivor = markers[1 - failed]
            print(f"First HTTP request reached {nodes[failed].name}", flush=True)
            dead = children.pop(nodes[failed].name)
            started = time.monotonic()
            os.killpg(dead.pid, signal.SIGKILL)
            dead.wait(5)

            poll("edge -> surviving mesh origin", children,
                 lambda: request(http_ports[2], (survivor,)), timeout=30)
            print(f"Recovered via {nodes[1-failed].name} in {time.monotonic()-started:.2f}s", flush=True)
            time.sleep(12)
            poll("repeat edge -> surviving mesh origin", children,
                 lambda: request(http_ports[2], (survivor,)), timeout=20)
            if fallback_seen.is_set():
                raise RuntimeError("The fixture received traffic on the forbidden direct fallback")
            print("Real SynVoid mesh failed over between two strict mTLS origins")
        except Exception:
            print(f"Last client HTTP status in isolated fixture: {last_http_status}; "
                  f"body length: {last_body_bytes}; expected: {len(markers[0])}")
            for node in nodes:
                logfile = node / "process.log"
                if logfile.exists():
                    print(f"{node.name} process log tail:\n{logfile.read_text(errors='replace')[-32000:]}")
            raise

if __name__ == "__main__":
    main()
