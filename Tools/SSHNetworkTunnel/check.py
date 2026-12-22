#!/usr/bin/env python3
# Copyright 2026 James Deucker (bitwisecook)
# SPDX-License-Identifier: GPL-3.0-only
"""Run the production SSH Network Tunnel engine against a real sshd on loopback.

SimpleVPNTests tests the app, so it cannot reach the packet tunnel's engine. This
compiles the engine's own source with a stand-in for the Go netstack. It needs no
privilege: sshd runs as you, on a free loopback port, from a temporary fixture, and
only the processes started here are stopped.

    Tools/SSHNetworkTunnel/check.py [--source DIR] [--library libSSHEngine.a] [scenario ...]

--source checks another copy of Shared/ and PacketTunnel/ (to compare two versions).
"""
from pathlib import Path
import argparse
import getpass
import hashlib
import base64
import os
import resource
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[2]
here = Path(__file__).resolve().parent
SCENARIOS = {"flows": ["150"], "churn": [], "halfclose": [], "backpressure": [], "keepalive": [], "stall": [],
             "late": [], "reconnect": []}

parser = argparse.ArgumentParser()
parser.add_argument("--source", type=Path, default=root)
parser.add_argument("--library", type=Path,
                    default=root / "Vendor/SSHEngine.xcframework/macos-arm64_x86_64/libSSHEngine.a")
parser.add_argument("--sanitize", choices=["address", "thread"])
parser.add_argument("scenario", nargs="*")
options = parser.parse_args()
for name in options.scenario:
    if name not in SCENARIOS:
        parser.error(f"unknown scenario {name}; choose from {', '.join(SCENARIOS)}")


def build(tmp):
    source = options.source
    include = [f"-I{p}" for p in (here, source / "Shared", source / "PacketTunnel/Bridges",
                                  root / "Vendor/libssh-include", root / "Vendor/proxy-engine/include",
                                  root / "Vendor/routing-core/include")]
    sanitize = [f"-fsanitize={options.sanitize}"] if options.sanitize else []
    objects = []
    for path in (source / "Shared/SSHBridge.m", here / "stub.m"):
        objects.append(tmp / (path.stem + ".o"))
        sp.run(["xcrun", "clang", "-c", "-g", "-fobjc-arc", "-Wall", "-Werror", *sanitize, *include, path,
                "-o", objects[-1]], check=True)
    # All of Shared/, as the extension compiles it; stub.m answers the one vendored
    # engine it reaches for.
    engines = ["SSHNetworkTunnelEngine", "EngineCallbackRegistry", "VirtualChildPacketPort"]
    binary = tmp / "harness"
    sp.run(["xcrun", "swiftc", "-g", "-warnings-as-errors", *(s.replace("-f", "-") for s in sanitize), "-swift-version", "6", "-parse-as-library",
            "-module-name", "SSHNetworkTunnelCheck", "-import-objc-header", here / "stub.h",
            *[x for i in include for x in ("-Xcc", i)], *include, here / "Harness.swift",
            *sorted((source / "Shared").glob("*.swift")),
            *[source / f"PacketTunnel/Engines/{n}.swift" for n in engines],
            *objects, options.library,
            "-framework", "NetworkExtension", "-framework", "IOKit", "-framework", "CoreFoundation",
            "-lz", "-lgssapi_krb5", "-lbsm", "-o", binary], check=True)
    return binary


def descendants(pid):
    children = {}
    for line in sp.run(["/bin/ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout.splitlines():
        child, parent = map(int, line.split())
        children.setdefault(parent, []).append(child)
    found, todo = [], [pid]
    while todo:
        for child in children.get(todo.pop(), []):
            found.append(child)
            todo.append(child)
    return found


class Server:
    def __init__(self, fixture):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = fixture / "sshd.log"
        with self.log.open("w") as log:
            self.process = sp.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", fixture / "sshd_config",
                                     "-o", f"Port={self.port}"], stdout=log, stderr=log)
        for _ in range(200):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        raise SystemExit(self.log.read_text())

    def signal(self, number):
        for pid in descendants(self.process.pid):
            os.kill(pid, number)

    def stop(self):
        for pid in [*descendants(self.process.pid), self.process.pid]:
            try:
                os.kill(pid, signal.SIGCONT)
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        self.process.wait(timeout=10)


# A flow is one descriptor in sshd and two or three here; launchd's default of 256
# would be the limit under test.
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 4096), hard))

failed = []
with tempfile.TemporaryDirectory(prefix="simplevpn-sshnet-") as name:
    tmp = Path(name)
    fixture = tmp / "fixture"
    sp.run([root / "Tools/ssh-live-test-fixture.sh", fixture], check=True, stdout=sp.DEVNULL)
    blob = base64.b64decode((fixture / "hostkey.pub").read_text().split()[1])
    binary = build(tmp)
    for scenario in options.scenario or SCENARIOS:
        print(f"== {scenario}", flush=True)
        server = Server(fixture)
        try:
            env = dict(os.environ, SSH_PORT=str(server.port), SSH_USER=getpass.getuser(),
                       SSH_KEY=str(fixture / "clientkey"), SSH_PIN=hashlib.sha256(blob).hexdigest())
            client = sp.Popen([binary, scenario, *SCENARIOS[scenario]], env=env, text=True,
                              stdin=sp.PIPE, stdout=sp.PIPE)
            guard = time.monotonic()
            for line in client.stdout:
                if line.strip() == "IDLE-DONE":
                    asked = server.log.read_text().count("keepalive@openssh.com")
                    print(f"  6.2 s idle at one keepalive a second: the server logged {asked}")
                    if asked < 5:
                        failed.append(f"{scenario} (keepalives skipped)")
                    server.signal(signal.SIGSTOP)
                    client.stdin.write("\n")
                    client.stdin.flush()
                elif line.strip() == "KILL-SESSION":
                    server.signal(signal.SIGKILL)
                    client.stdin.write("\n")
                    client.stdin.flush()
                else:
                    print(line, end="", flush=True)
            code = client.wait(timeout=120)
            if code != 0:
                failed.append(f"{scenario} (exit {code})")
            print(f"  {time.monotonic() - guard:.1f} s", flush=True)
        finally:
            if client.poll() is None:
                client.kill()
            server.stop()
if failed:
    sys.exit("FAILED: " + ", ".join(failed))
print("Passed: " + ", ".join(options.scenario or SCENARIOS))
