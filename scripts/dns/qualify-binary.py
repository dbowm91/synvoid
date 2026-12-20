#!/usr/bin/env python3
"""Qualify stand-alone authoritative DNS through the SynVoid executable."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time
import tomllib

HOST = "127.0.0.1"
ZONE = "synvoid-fixture.test."
WWW = "192.0.2.10"


def configure(root, http_port, dns_port, key_directory=None):
    data = f"""
[server]
host = "{HOST}"
port = {http_port}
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
[tls]
enabled = false
[tls.acme]
enabled = false
[dns]
enabled = true
mode = "standalone"
bind_address = "{HOST}"
port = {dns_port}
[dns.recursive]
enabled = false
[dns.dnssec]
enabled = true
domain = "{ZONE.removesuffix('.')}"
key_path = {json.dumps(str(key_directory or root / "dns-keys"))}
[[dns.zones.items]]
zone = "{ZONE.removesuffix('.')}"
"""
    records = [
        ("@", "SOA", f"ns.{ZONE} hostmaster.{ZONE} 1 3600 600 604800 300"),
        ("@", "NS", f"ns.{ZONE}"),
        ("ns", "A", "192.0.2.53"),
        ("www", "A", WWW),
        ("txtonly", "TXT", "fixture"),
    ] + [("big", "A", f"198.51.100.{n}") for n in range(1, 41)]
    for owner, kind, value in records:
        data += f"""
[[dns.zones.items.records]]
name = {json.dumps(owner)}
record_type = "{kind.lower()}"
value = {json.dumps(value)}
ttl = 300
"""
    tomllib.loads(data)
    config = root / "config"
    config.mkdir()
    (config / "main.toml").write_text(data)
    return config


def qualify(port, root, proc, client_prefix=()):
    def query(*args):
        return subprocess.run(
            [*client_prefix, "dig", "-r", f"@{HOST}", "-p", str(port), "+tries=1", "+time=1", *args],
            check=True, capture_output=True, text=True, timeout=4,
        ).stdout

    def require(condition, label, output):
        if not condition:
            raise RuntimeError(f"{label}:\n{output}")
        print(label, flush=True)

    deadline = time.monotonic() + 35
    while True:
        if proc.poll() is not None:
            raise RuntimeError(f"SynVoid exited with status {proc.returncode} before DNS readiness")
        try:
            output = query("+short", "+notcp", f"www.{ZONE}", "A")
        except subprocess.CalledProcessError as exc:
            output = exc.stdout + exc.stderr
        if output.strip() == WWW:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Authoritative UDP never became ready:\n{output}")
        time.sleep(0.25)
    print("Authoritative UDP A record matched", flush=True)
    tcp = query("+short", "+tcp", f"www.{ZONE}", "A")
    require(tcp.strip() == WWW, "Authoritative TCP A record matched", tcp)
    tcp = query("+short", "+tcp", f"big.{ZONE}", "A")
    require(set(tcp.split()) == {f"198.51.100.{n}" for n in range(1, 41)},
            "TCP delivered the complete large RRset", tcp)
    truncated = query("+bufsize=512", "+ignore", "+notcp", f"big.{ZONE}", "A")
    size = re.search(r"MSG SIZE\s+rcvd:\s+(\d+)", truncated)
    flags = re.search(r"^;; flags: ([^;]+);", truncated, re.M)
    require(bool(size and int(size[1]) <= 512 and flags and "tc" in flags[1].split()),
            "UDP truncation respected the 512-byte budget", truncated)
    absent = query("+notcp", f"missing.{ZONE}", "A")
    require("status: NXDOMAIN" in absent, "Absent owner returned NXDOMAIN", absent)
    empty = query("+notcp", f"txtonly.{ZONE}", "A")
    require("status: NOERROR" in empty and "ANSWER: 0," in empty, "Existing owner returned NODATA", empty)

    # Bootstrap a trust anchor from the disposable fixture's KSK, never from
    # a public DNS server. This proves wire signing/validation interoperability,
    # not provisioning or external chain-of-trust correctness.
    keys = query("+tcp", "+short", ZONE, "DNSKEY")
    ksks = [line.split() for line in keys.splitlines() if line.startswith("257 3 15 ")]
    require(len(ksks) == 1 and len(ksks[0]) >= 4, "Found one fixture Ed25519 KSK", keys)
    key = "".join(ksks[0][3:]).replace('"', "")
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", key):
        raise RuntimeError("Fixture DNSKEY did not have a base64 public key")
    anchor = root / "trust-anchor.conf"
    anchor.write_text(f'trust-anchors {{ {ZONE} static-key 257 3 15 "{key}"; }};\n')
    result = subprocess.run(
        [*client_prefix, "delv", "-a", str(anchor), f"+root={ZONE}", f"@{HOST}",
         "-p", str(port), f"www.{ZONE}", "A"],
        check=True, capture_output=True, text=True, timeout=8,
    )
    require("fully validated" in result.stdout and WWW in result.stdout,
            "delv fully validated the signed answer", result.stdout + result.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("synvoid", type=Path)
    binary = parser.parse_args().synvoid.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="sv-dns-") as folder:
        root = Path(folder)
        runtime = root / "run"
        runtime.mkdir(mode=0o700)
        env = dict(os.environ, HOME=str(root), XDG_DATA_HOME=str(root / "data"),
                   XDG_RUNTIME_DIR=str(runtime), XDG_CONFIG_HOME=str(root / "home-config"))
        # In the dedicated network namespace, no unrelated listeners can race these ports.
        with socket.socket() as http, socket.socket() as dns, socket.socket(type=socket.SOCK_DGRAM) as udp:
            http.bind((HOST, 0))
            dns.bind((HOST, 0))
            udp.bind(dns.getsockname())
            http_port = http.getsockname()[1]
            dns_port = dns.getsockname()[1]
        cfg = configure(root, http_port, dns_port)
        cmd = [str(binary), "--config-path", str(cfg)]
        subprocess.run(cmd + ["--configtest"], cwd=root, env=env, check=True, timeout=20)
        log = root / "process.log"
        with log.open("wb") as handle:
            proc = subprocess.Popen(cmd + ["--foreground"], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=handle, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                qualify(dns_port, root, proc)
                if proc.poll() is not None:
                    raise RuntimeError(f"SynVoid exited unexpectedly: {proc.returncode}")
            except Exception:
                print(log.read_text(errors="replace")[-24000:], flush=True)
                raise
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                except ProcessLookupError:
                    proc.wait(timeout=5)


if __name__ == "__main__":
    main()
