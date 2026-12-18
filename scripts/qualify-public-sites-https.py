#!/usr/bin/env python3
"""Qualify real SynVoid HTTPS routing and trust with no public listeners."""

import argparse
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

PERSONAL = "personal.example.test"
PROJECT = "project.example.test"


def create_fixture_ca(directory: Path, names: tuple[str, ...]) -> tuple[Path, Path, Path]:
    """Make a disposable CA and DNS SAN leaf; return (ca_pem, leaf_pem, leaf_key)."""
    if not names or any(not re.fullmatch(r"[a-z0-9.-]+\.test", name) for name in names):
        raise ValueError("certificate names must be reserved .test DNS names")
    directory = directory.resolve()
    directory.mkdir(mode=0o700)
    ca, cert, key = (directory / name for name in ("ca.pem", "leaf.pem", "leaf-key.pem"))
    ca_key, csr, ext = (directory / name for name in ("ca-key.pem", "leaf.csr", "leaf.ext"))
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=" + ",".join(f"DNS:{name}" for name in names) + "\n",
        encoding="ascii",
    )

    def openssl(*args):
        result = subprocess.run(
            ["openssl", *map(str, args)], cwd=directory, check=False,
            capture_output=True, timeout=20,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.decode(errors="replace")[-1000:])

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", 2,
            "-subj", "/CN=SynVoid loopback fixture CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", ca_key, "-out", ca)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", f"/CN={names[0]}", "-keyout", key, "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
            "-set_serial", 2, "-days", 2, "-extfile", ext, "-out", cert)
    ca_key.unlink()
    csr.unlink()
    ext.unlink()
    return ca, cert, key


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def fixtures(root, port, ca_paths):
    _, cert, key = ca_paths
    config = root / "config"
    sites = config / "sites"
    sites.mkdir(parents=True)
    fallback_port = free_port()
    while fallback_port == port:
        fallback_port = free_port()
    (config / "main.toml").write_text(f"""
[server]
host = "127.0.0.1"
port = {fallback_port}
trusted_proxies = []
[fallback]
mode = "return_404"
[admin]
enabled = false
[metrics]
enabled = false
[logging]
level = "info"
[defaults]
[persistence]
enabled = false
[http]
strict_protocol_validation = true
[[http.listeners]]
name = "qualification-https"
address = "127.0.0.1"
port = {port}
tls = true
http2 = true
[tls]
port = {port}
enabled = true
cert_path = {json.dumps(str(cert))}
key_path = {json.dumps(str(key))}
[honeypot_port]
enabled = false
""")
    expected = {PERSONAL: "synvoid-https-personal", PROJECT: "synvoid-https-project"}
    for index, (host, marker) in enumerate(expected.items()):
        web = root / f"www-{index}"
        web.mkdir()
        (web / "index.html").write_text(marker)
        (sites / f"{index}.toml").write_text(f"""
[site]
domains = ["{host}"]
listeners = ["qualification-https"]
[site.upstream]
default = "http://127.0.0.1:1"
[bot]
enabled = false
[static]
enabled = true
default_root = {json.dumps(str(web))}
enable_file_watching = false
enable_minification = false
preload_on_startup = false
[[static.locations]]
path = "/"
root = {json.dumps(str(web))}
index = "index.html"
""")
    return config, expected


def handshake(port, cafile, host, versions, expected):
    context = ssl.create_default_context(cafile=str(cafile))
    context.set_alpn_protocols(versions)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=host) as client:
            if client.selected_alpn_protocol() != expected:
                raise AssertionError(f"{host}: unexpected ALPN {client.selected_alpn_protocol()!r}")


def request(port, ca, name, protocol, *, host=None):
    command = [
        "curl", "-q", "--noproxy", "*", "--silent", "--show-error", "--max-time", "5",
        "--cacert", str(ca), "--resolve", f"{name}:{port}:127.0.0.1",
        "--http2" if protocol == "2" else "--http1.1",
        "--user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
        "--write-out", "\n%{http_code} %{http_version}",
    ]
    if host is not None:
        command += ["--header", f"Host: {host}"]
    result = subprocess.run(command + [f"https://{name}:{port}/"], check=False,
                            capture_output=True, timeout=7)
    if result.returncode != 0:
        raise OSError(result.stderr.decode(errors="replace"))
    body, summary = result.stdout.decode().rsplit("\n", 1)
    status, version = summary.split()
    if version != protocol:
        raise AssertionError(f"{name}: HTTP/{version} used, expected HTTP/{protocol}")
    return int(status), body


def reject_trust(port, ca, host):
    try:
        handshake(port, ca, host, ["http/1.1"], "http/1.1")
    except ssl.SSLCertVerificationError:
        return
    raise AssertionError(f"{host}: unexpected trust success")


def reject_hostname(port, ca):
    # Keep SNI valid so the failure witnesses hostname verification, not a
    # server refusing an SNI name for which it has no certificate.
    result = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", PERSONAL, "-verify_hostname", "other.example.test",
         "-verify_return_error", "-CAfile", str(ca)],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=8, check=False,
    )
    if result.returncode == 0 or b"hostname mismatch" not in result.stderr.lower():
        raise AssertionError("wrong DNS hostname did not produce a certificate mismatch")


def qualify(binary, repo):
    if "HTTP2" not in subprocess.check_output(["curl", "-V"], text=True).split():
        raise RuntimeError("curl with HTTP2 support is required")
    with tempfile.TemporaryDirectory(prefix="sv-https-") as temp:
        root = Path(temp)
        ca_paths = create_fixture_ca(root / "tls", (PERSONAL, PROJECT))
        ca, _, _ = ca_paths
        wrong_ca, _, _ = create_fixture_ca(root / "other-tls", ("other.example.test",))
        port = free_port()
        config, expected = fixtures(root, port, ca_paths)
        runtime = root / "run"
        runtime.mkdir(mode=0o700)
        env = {
            "PATH": os.defpath, "LANG": "C.UTF-8",
            "HOME": temp, "XDG_CONFIG_HOME": temp, "XDG_DATA_HOME": temp,
            "XDG_STATE_HOME": temp, "XDG_RUNTIME_DIR": str(runtime),
            "SYNVOID_IPC_KEY": secrets.token_hex(32),
        }
        base = [str(binary.resolve()), "--config-path", str(config)]
        subprocess.run(base + ["--configtest"], cwd=repo, env=env, check=True, timeout=20)
        log_path = root / "synvoid.log"
        with log_path.open("wb") as log:
            child = subprocess.Popen(base + ["--foreground"], cwd=repo, env=env,
                                     stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                deadline = time.monotonic() + 30
                while True:
                    try:
                        handshake(port, ca, PERSONAL, ["http/1.1"], "http/1.1")
                        break
                    except ssl.SSLCertVerificationError:
                        raise
                    except OSError:
                        if child.poll() is not None or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.1)
                handshake(port, ca, PROJECT, ["h2", "http/1.1"], "h2")
                reject_trust(port, wrong_ca, PERSONAL)
                reject_hostname(port, ca)
                for version in ("1.1", "2"):
                    for host, marker in expected.items():
                        status, body = request(port, ca, host, version)
                        if (status, body) != (200, marker):
                            raise AssertionError(f"{host} HTTP/{version}: got HTTP {status} with {len(body)} bytes; expected site marker")
                    status, body = request(port, ca, PERSONAL, version, host="unknown.example.test")
                    if status not in (404, 421) or any(marker in body for marker in expected.values()):
                        raise AssertionError(f"unknown Host HTTP/{version}: expected closed routing")
                print("Private CA: H1/H2 ALPN and vhosts, closed fallback, wrong CA and hostname rejected")
            except BaseException:
                with log_path.open("rb") as source:
                    source.seek(max(0, log_path.stat().st_size - 8192))
                    print(source.read().decode(errors="replace"), flush=True)
                raise
            finally:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synvoid", type=Path, required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    qualify(args.synvoid, args.repo.resolve())


if __name__ == "__main__":
    main()
