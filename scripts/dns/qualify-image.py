#!/usr/bin/env python3
"""Qualify the real non-root SynVoid image with independent DNS clients."""
import argparse
import importlib.util
from pathlib import Path
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("dns_fixture", Path(__file__).with_name("qualify-binary.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=60).strip()


class ContainerProcess:
    def __init__(self, container):
        self.container = container
        self.returncode = None

    def poll(self):
        running, status = docker("inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", self.container).split()
        self.returncode = None if running == "true" else int(status)
        return self.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    image = parser.parse_args().image
    if docker("image", "inspect", "--format", "{{.Config.User}}", image) != "synvoid":
        raise RuntimeError("Image no longer defaults to the packaged synvoid user")
    with tempfile.TemporaryDirectory(prefix="sv-dns-image-") as folder:
        root = Path(folder)
        dns_port = 10553
        cfg = fixture.configure(root, 18080, dns_port, Path("/var/lib/synvoid/dns-keys"))
        options = ["--network", "none", "--cap-drop", "ALL",
                   "--env", "XDG_RUNTIME_DIR=/run/synvoid",
                   "--mount", f"type=bind,src={cfg},dst=/fixture-config,readonly"]
        print(docker("run", "--rm", *options, image, "--config-path", "/fixture-config", "--configtest"))
        container = docker("run", "-d", *options, image, "--config-path", "/fixture-config", "--foreground")
        try:
            uid = docker("exec", container, "id", "-u")
            if uid != "10001":
                raise RuntimeError(f"Unexpected runtime UID: {uid}")
            print("Packaged image runs as UID 10001 with networking disabled", flush=True)
            pid = docker("inspect", "--format", "{{.State.Pid}}", container)
            if not pid.isdecimal() or int(pid) <= 1:
                raise RuntimeError(f"Container missing live PID: {pid}")
            # Join only its network namespace: host dig/delv stay outside the
            # image filesystem and use the disposable trust anchor on the host.
            fixture.qualify(dns_port, root, ContainerProcess(container),
                            ("sudo", "-n", "nsenter", "--target", pid, "--net", "--"))
            if ContainerProcess(container).poll() is not None:
                raise RuntimeError("Packaged SynVoid exited after DNS checks")
        except Exception:
            print(docker("logs", "--tail", "120", container), flush=True)
            raise
        finally:
            docker("rm", "-fv", container)


if __name__ == "__main__":
    main()
