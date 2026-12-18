#!/usr/bin/env python3
"""Run two real binaries against a gated OpenAI Responses fixture on loopback."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
import runpy
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time

EDGE_HOST = "inference.example.test"
STATIC_HOST = "status.example.test"
STATIC_PATH = "/"
MODEL = "q008-responses"
MOCK_KEY = "q008-provider-key"
PATH = "/v1/responses"
CASE_TIMEOUT = 8
SETTLE_TIMEOUT = 12
BACKOFF_TIMEOUT = 75


class Scenario:
    def __init__(self, mode):
        self.mode = mode
        self.gate = threading.Event()
        self.done = threading.Event()
        self.calls = 0
        self.terminal_sent = False


class Mock(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def fixed(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/v1/models":
            self.fixed(404, {})
            return
        self.fixed(200, {"object": "list", "data": [{"id": MODEL, "object": "model", "owned_by": "fixture", "created": 0}]})

    def event(self, event, obj):
        payload = f"event: {event}\ndata: {json.dumps(obj)}\n\n".encode()
        self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
        self.wfile.flush()

    def do_POST(self):
        with self.server.lock:
            self.server.total_posts += 1
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path != PATH or self.headers.get("Authorization") != f"Bearer {MOCK_KEY}":
            self.fixed(403, {"error": "unexpected fixture request"})
            return
        encoded = json.dumps(body)
        with self.server.lock:
            case = next((case for marker, case in self.server.cases.items() if marker in encoded), None)
        if case is None or body.get("model") != MODEL or body.get("stream") is not True:
            self.fixed(422, {"error": "unknown fixture scenario"})
            return
        with self.server.lock:
            case.calls += 1
        self.close_connection = True
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.event("response.output_text.delta", {"type": "response.output_text.delta", "delta": "first"})
            if not case.gate.wait(CASE_TIMEOUT + 2) or case.mode in ("abort", "idle"):
                # Deliberate transport failure: no HTTP last chunk, no SSE completion.
                return
            if case.mode == "cancel":
                # After the client closes, give the relays a chance to notice a
                # live body. Never send a provider success in this scenario.
                for _ in range(50):
                    self.event("response.output_text.delta", {"type": "response.output_text.delta", "delta": "late"})
                    time.sleep(0.05)
                return
            time.sleep(0.10)
            self.event("response.output_text.delta", {"type": "response.output_text.delta", "delta": "last"})
            self.event("response.completed", {
                "type": "response.completed",
                "response": {"id": "synthetic", "status": "completed",
                             "usage": {"input_tokens": 1, "output_tokens": 2, "total_tokens": 3}},
            })
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            case.terminal_sent = True
        except OSError:
            pass
        finally:
            case.done.set()


def choose_ports():
    with contextlib.ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(2)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


def headers(host, token=None):
    result = {"Host": host, "Content-Type": "application/json", "Accept": "text/event-stream",
              "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"}
    if token is not None:
        result["Authorization"] = f"Bearer {token}"
    return result


class LoopbackHTTPSConnection(http.client.HTTPSConnection):
    """Connect only to loopback while retaining the fixture hostname for SNI/verification."""

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def connect_fixture(port, host, timeout, tls_context=None):
    if tls_context is not None:
        return LoopbackHTTPSConnection(host, port, timeout=timeout, context=tls_context)
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)


def request_fixed(port, path, host, method="GET", *, tls_context=None):
    # The static checks share one per-IP rate bucket. Space the probes;
    # do not relax the site's limits or retry after a rejected probe.
    if host == STATIC_HOST:
        time.sleep(1.1)
    connection = connect_fixture(port, host, 1, tls_context)
    try:
        connection.request(method, path, headers=headers(host))
        with connection.getresponse() as response:
            return response.status, response.read()
    finally:
        connection.close()


def wait_for(fn, label, timeout=SETTLE_TIMEOUT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if fn():
                return
        except (OSError, http.client.HTTPException, sqlite3.Error):
            pass
        time.sleep(0.05)
    raise AssertionError(f"deadline reached: {label}")


def clean_db(path):
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        return (db.execute("SELECT count(*) FROM reservations WHERE status='active'").fetchone()[0],
                db.execute("SELECT count(*) FROM requests WHERE status='pending'").fetchone()[0])


def upstream_backoff_elapsed(path):
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        # One synthetic provider account. Respect its real transport-failure
        # cooldown without replaying any request or changing Eggpool policy.
        # Allow for whole-second storage versus the live monotonic deadline.
        return not db.execute(
            "SELECT 1 FROM account_backoffs WHERE reason = 'connection_failure' "
            "AND julianday(backoff_until) > julianday('now', '-2 seconds') LIMIT 1"
        ).fetchone()


def read_events(response):
    """Read incrementally without readline()/peek() hiding a broken HTTP chunk."""
    buffer = b""
    data = []
    data_size = 0
    while chunk := response.read1(16384):
        lines = (buffer + chunk).split(b"\n")
        buffer = lines.pop()
        for line in lines:
            line = line.rstrip(b"\r")
            if not line and data:
                yield json.loads(b"\n".join(data))
                data.clear()
                data_size = 0
            elif line.startswith(b"data:"):
                field = line[5:].lstrip()
                data_size += len(field)
                data.append(field)
        if len(buffer) + data_size > 1048576:
            raise ValueError("fixture SSE event exceeded its size limit")


def exercise(mock, port, db, mode, *, token, edge, idle_timeout, sequence, tls_context=None, accounting=None):
    lane = "via-synvoid" if edge else "direct"
    marker = f"paced-fixture-{lane}-{mode}-{sequence}"
    case = Scenario(mode)
    with mock.lock:
        mock.cases[marker] = case
    host = EDGE_HOST if edge else f"127.0.0.1:{port}"
    connection = connect_fixture(port, host, CASE_TIMEOUT, tls_context)
    outcome = "no-terminal"
    billing_before = accounting.max_id() if accounting else None
    try:
        wait_for(lambda: upstream_backoff_elapsed(db), f"{lane}/{mode} provider cooldown", timeout=BACKOFF_TIMEOUT)
        start = time.monotonic()
        payload = {"model": MODEL, "input": marker, "stream": True}
        if accounting is not None:
            payload["max_output_tokens"] = 16
        connection.request("POST", PATH, json.dumps(payload), headers=headers(host, token))
        with connection.getresponse() as response:
            assert response.status == 200, f"{lane}/{mode}: HTTP {response.status}"
            if tls_context is not None:
                assert response.version == 11, "paced TLS check requires HTTP/1.1"
            assert response.headers.get_content_type() == "text/event-stream", (lane, mode, response.headers.get_content_type())
            events = read_events(response)
            while True:
                first = next(events, None)
                assert first is not None, f"{lane}/{mode}: no first delta"
                if first.get("type") == "response.output_text.delta":
                    break
                assert first.get("type") != "response.completed", f"{lane}/{mode}: completion before a delta"
            first_ms = round((time.monotonic() - start) * 1000, 1)
            assert first["delta"] == "first" and not case.terminal_sent
            wait_for(lambda: clean_db(db) != (0, 0), f"{lane}/{mode} in-flight DB witness", timeout=2)
            if accounting is not None:
                wait_for(lambda: accounting.in_flight(billing_before), f"{lane}/{mode} prepaid hold", timeout=2)
                billing_request = accounting.in_flight(billing_before)
            if edge:
                status, content = request_fixed(port, STATIC_PATH, STATIC_HOST, tls_context=tls_context)
                assert status == 200 and b"synvoid-paced-health" in content, f"static probe during a gated stream: HTTP {status}"
            if mode == "cancel":
                response.close()
                connection.close()
                outcome = "client-cancelled"
                # Settled state must precede the fixture's first post-cancel
                # write or ordinary close, otherwise it is not cancellation proof.
                wait_for(lambda: clean_db(db) == (0, 0), f"{lane}/{mode} cancel settlement", timeout=4)
            else:
                if mode != "idle":
                    case.gate.set()
                else:
                    if connection.sock is None:
                        raise AssertionError("idle check requires a live downstream socket")
                    connection.sock.settimeout(idle_timeout)
                completed = None
                deltas = [first["delta"]]
                try:
                    for event in events:
                        if event.get("type") == "response.completed":
                            completed = event
                        if event.get("type") == "response.output_text.delta":
                            deltas.append(event["delta"])
                        if event.get("type") in ("error", "response.failed", "response.incomplete"):
                            outcome = "terminal-error"
                except (http.client.IncompleteRead, ConnectionError):
                    outcome = "transport-error"
                except TimeoutError:
                    raise AssertionError(f"{lane}/{mode}: idle deadline did not end the stream") from None
                if mode == "normal":
                    assert completed and completed["response"]["usage"]["total_tokens"] == 3, f"{lane}: missing completion/usage"
                    assert deltas == ["first", "last"], (lane, deltas)
                    outcome = "completed"
                else:
                    assert completed is None, f"{lane}/{mode}: interrupted stream claimed success"
                    if mode == "idle":
                        assert not case.done.is_set(), f"{lane}/idle: fixture closed first"
                        assert outcome in ("transport-error", "terminal-error"), f"{lane}/idle: ended silently"
        if mode == "idle":
            wait_for(lambda: clean_db(db) == (0, 0), f"{lane}/{mode} idle settlement", timeout=4)
        case.gate.set()
        assert case.done.wait(4), f"{lane}/{mode}: mock did not finish"
        wait_for(lambda: clean_db(db) == (0, 0), f"{lane}/{mode} settlement")
        with mock.lock:
            calls = case.calls
        assert calls == 1, f"{lane}/{mode}: expected one upstream request, got {calls}"
        billing_result = accounting.finalized(billing_request, mode) if accounting is not None else {}
        print(json.dumps({"lane": lane, "case": mode, "outcome": outcome, "first_delta_ms": first_ms,
                          "upstream_posts": calls, "active_reservations": 0, "pending_requests": 0,
                          **billing_result}), flush=True)
    finally:
        case.gate.set()
        connection.close()


def fixtures(root, egg_port, edge_port, mock_port):
    db = root / "eggpool.db"
    egg = root / "eggpool.toml"
    egg.write_text(f"""
[server]
host = "127.0.0.1"
port = {egg_port}
[database]
path = "{db.as_posix()}"
[models]
startup_refresh = true
refresh_interval_s = 60
[model_info]
enabled = false
startup_refresh = false
[backup]
enabled = false
[providers.fixture]
id = "fixture"
base_url = "http://127.0.0.1:{mock_port}/v1"
protocols = ["openai"]
[providers.fixture.auth]
mode = "bearer"
[providers.fixture.wire_surfaces.openai_responses]
path_template = "/responses"
priority = 100
[providers.fixture.wire_surfaces.openai_responses.auth]
mode = "bearer"
[providers.fixture.model_wire."{MODEL}"]
preferred_surface = "openai_responses"
fixed = true
[[providers.fixture.static_models]]
id = "{MODEL}"
protocol = "openai"
[[providers.fixture.accounts]]
name = "fixture"
api_key = "{MOCK_KEY}"
""")
    egg.chmod(0o600)
    config = root / "edge"
    sites = config / "sites"
    sites.mkdir(parents=True)
    web = root / "static"
    web.mkdir()
    (web / "index.html").write_text("synvoid-paced-health")
    (config / "main.toml").write_text(f"""
[server]
host = "127.0.0.1"
port = {edge_port}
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
[honeypot_port]
enabled = false
""")
    (sites / "inference.toml").write_text(f"""
[site]
domains = ["{EDGE_HOST}"]
[site.upstream]
default = "http://127.0.0.1:{egg_port}"
[proxy]
stream_event_responses = true
[proxy.headers]
single_client_ip = true
[bot]
enabled = false
""")
    (sites / "status.toml").write_text(f"""
[site]
domains = ["{STATIC_HOST}"]
# Required site field; the fixture provider returns 404 for GET /.
[site.upstream]
default = "http://127.0.0.1:{mock_port}"
[static]
enabled = true
default_root = "{web.as_posix()}"
enable_file_watching = false
enable_minification = false
preload_on_startup = false
[[static.locations]]
path = "/"
root = "{web.as_posix()}"
index = "index.html"
""")
    return db, egg, config


@contextlib.contextmanager
def process(args, cwd, logfile, env):
    with logfile.open("wb") as log:
        child = subprocess.Popen(args, cwd=cwd, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT,
                                 env=env, start_new_session=True)
        try:
            yield child
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait(5)


def bootstrap_token(egg_args, root, env, password):
    # Managed inference requires a personal token, not the legacy server key.
    result = subprocess.run(
        egg_args + ["users", "bootstrap", "paced-fixture", "--password-stdin", "--show-secret"],
        cwd=root, env=env, input=password + "\n",
        text=True, capture_output=True, timeout=20, check=False,
    )
    # Never send bootstrap output (including the ephemeral token) to CI logs.
    if result.returncode != 0:
        raise RuntimeError(f"Eggpool fixture bootstrap failed (exit {result.returncode})")
    match = re.search(r"epk1_[A-Za-z0-9_-]+", result.stdout)
    if match is None:
        raise RuntimeError("Eggpool fixture bootstrap returned no personal token")
    return match.group(0)


def configure_private_tls(root, config, port):
    helper = runpy.run_path(str(Path(__file__).with_name("qualify-public-sites-https.py")))
    ca, cert, key = helper["create_fixture_ca"](root / "tls", (EDGE_HOST, STATIC_HOST))
    with (config / "main.toml").open("a") as out:
        out.write(f"""
[tls]
enabled = true
port = {port}
cert_path = {json.dumps(str(cert))}
key_path = {json.dumps(str(key))}
[[http.listeners]]
name = "fixture-tls"
address = "127.0.0.1"
port = {port}
tls = true
http2 = true
""")
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synvoid", type=Path, help="SynVoid binary under test")
    parser.add_argument("--eggpool", required=True, type=Path, help="Eggpool binary under test")
    parser.add_argument("--direct-only", action="store_true", help="diagnose the Eggpool baseline without starting SynVoid")
    parser.add_argument("--check-idle", type=float, metavar="SECONDS", help="also require edge timeout and settlement while the mock remains open (0 < seconds < 5)")
    parser.add_argument("--private-ca", action="store_true", help="serve the edge lane over verified loopback TLS")
    parser.add_argument("--check-funded", action="store_true", help="verify a synthetic prepaid balance and postings")
    args = parser.parse_args()
    if args.check_funded and args.check_idle is not None:
        parser.error("run funded settlement and opt-in idle diagnostics separately")
    if args.private_ca and args.direct_only:
        parser.error("--private-ca requires the SynVoid edge lane")
    if not args.direct_only and args.synvoid is None:
        parser.error("--synvoid is required unless --direct-only is set")
    if args.check_idle is not None and not 0 < args.check_idle < 5:
        parser.error("--check-idle must be between 0 and 5 seconds")
    repo = Path(__file__).resolve().parents[1]
    # Do not inherit credentials, real provider overrides, or external proxies.
    base_env = {"PATH": os.defpath, "LANG": "C.UTF-8", "SYNVOID_IPC_KEY": secrets.token_hex(32)}
    with tempfile.TemporaryDirectory(prefix="sv-ep-") as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        runtime = root / "run"
        runtime.mkdir(mode=0o700)
        env = {**base_env, "HOME": tmp, "XDG_CONFIG_HOME": tmp, "XDG_STATE_HOME": tmp,
               "XDG_RUNTIME_DIR": str(runtime), "EGGPOOL_RUNTIME_DIR": str(runtime)}
        mock = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock))
        mock.cases = {}
        mock.total_posts = 0
        mock.lock = threading.Lock()
        server_thread = threading.Thread(target=mock.serve_forever, daemon=True)
        server_thread.start()
        stack.callback(mock.shutdown)
        egg_port, edge_port = choose_ports()
        db, egg, config = fixtures(root, egg_port, edge_port, mock.server_port)
        tls_context = configure_private_tls(root, config, edge_port) if args.private_ca else None
        funded = None
        if args.check_funded:
            funded = runpy.run_path(str(Path(__file__).with_name("eggpool_funded.py")))
            funded["configure"](egg)
        egg_args = [str(args.eggpool.resolve()), "--config", str(egg)]
        egg_log, edge_log = root / "eggpool.log", root / "synvoid.log"
        try:
            subprocess.run(egg_args + ["check-config"], cwd=root, env=env, check=True, timeout=10)
            subprocess.run(egg_args + ["migrate"], cwd=root, env=env, check=True, timeout=20)
            password = f"Paced fixture {secrets.token_hex(16)}!"
            token = bootstrap_token(egg_args, root, env, password)
            egg_process = stack.enter_context(process(egg_args + ["serve", "--verbose"], root, egg_log, env))
            wait_for(lambda: egg_process.poll() is None and request_fixed(egg_port, "/v1/readyz", "127.0.0.1")[0] == 200,
                     "Eggpool readiness", timeout=30)
            accounting = funded["Accounting"](db, egg_port, password, MODEL) if funded else None
            if accounting is not None:
                connection = connect_fixture(egg_port, "127.0.0.1", CASE_TIMEOUT)
                try:
                    accounting.refused(connection, PATH, MODEL, headers("127.0.0.1", token))
                finally:
                    connection.close()
                with mock.lock:
                    assert mock.total_posts == 0, "unfunded request dispatched upstream"
                print(json.dumps({"case": "zero-credit", "http_status": 402, "upstream_posts": 0}), flush=True)
                accounting.credit()
            failures = []
            for edge, port, modes in [(False, egg_port, ("normal", "cancel", "abort", "normal")),
                                      (True, edge_port, ("normal", "cancel", "abort", "normal"))]:
                if edge and args.direct_only:
                    break
                if edge:
                    syn = [str(args.synvoid.resolve()), "--config-path", str(config)]
                    subprocess.run(syn + ["--configtest"], cwd=repo, env=env, check=True, timeout=20)
                    edge_process = stack.enter_context(process(syn + ["--foreground"], repo, edge_log, env))
                    wait_for(lambda: edge_process.poll() is None and request_fixed(edge_port, STATIC_PATH, STATIC_HOST, tls_context=tls_context)[0] == 200,
                             "SynVoid static readiness", timeout=30)
                    assert request_fixed(edge_port, "/", STATIC_HOST, tls_context=tls_context) == request_fixed(edge_port, "/index.html", STATIC_HOST, tls_context=tls_context)
                    assert request_fixed(edge_port, "/", STATIC_HOST, method="HEAD", tls_context=tls_context) == (200, b"")
                    if args.check_idle:
                        modes += ("idle",)
                for index, mode in enumerate(modes):
                    # The final normal request is a fresh marker; it witnesses
                    # re-admission after interruption and cancellation.
                    try:
                        exercise(mock, port, db, mode, token=token, edge=edge, idle_timeout=args.check_idle,
                                 sequence=index, tls_context=tls_context if edge else None, accounting=accounting)
                    except (AssertionError, OSError, http.client.HTTPException, sqlite3.Error, ValueError) as error:
                        failures.append(f"{'edge' if edge else 'direct'}/{mode}: {error}")
                        print(json.dumps({"failed": failures[-1]}), flush=True)
            if failures:
                raise SystemExit(1)
        except BaseException:
            for log in (egg_log, edge_log):
                if log.exists():
                    print(f"--- {log.name} (synthetic fixture only) ---", flush=True)
                    with log.open("rb") as stream:
                        stream.seek(max(0, log.stat().st_size - 8192))
                        print(stream.read().decode(errors="replace"), flush=True)
            raise


if __name__ == "__main__":
    main()
