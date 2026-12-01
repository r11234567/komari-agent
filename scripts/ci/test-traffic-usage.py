#!/usr/bin/env python3
"""Run the managed helper over an isolated veth, at the production 6 GB limit."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


TRANSFER = """
import socket, sys, threading
side, size = sys.argv[1], int(sys.argv[2])
with socket.socket() as sock:
    sock.settimeout(120)
    if side == 'listener':
        sock.bind(('192.0.2.1', 19191))
        sock.listen(1)
        print('ready', flush=True)
        conn, _ = sock.accept()
    else:
        sock.connect(('192.0.2.1', 19191))
        conn = sock
    with conn:
        conn.settimeout(120)
        def send():
            payload = b'x' * (256 << 10)
            for _ in range(size):
                conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
        worker = threading.Thread(target=send)
        worker.start()
        data = bytearray(256 << 10)
        read = 0
        while True:
            count = conn.recv_into(data)
            if not count:
                break
            read += count
        worker.join()
        assert read == size * len(data), read
"""


def command(*args):
    subprocess.run(args, check=True)


def ready_file(file, child, predicate, timeout):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        assert child.poll() is None, f"fixture process stopped ({child.returncode})"
        if file.exists() and predicate(file.read_text()):
            return
        time.sleep(.1)
    raise AssertionError(f"fixture readiness timed out: {file.name}")


def main(binary, inbox, upload_uid):
    suffix = uuid.uuid4().hex[:8]
    monitored, peer = f"usage-mon-{suffix}", f"usage-peer-{suffix}"
    with tempfile.TemporaryDirectory(prefix="komari-usage-e2e-") as tmp, contextlib.ExitStack() as cleanup:
        root = Path(tmp)
        for name in (monitored, peer):
            command("ip", "netns", "add", name)
            cleanup.callback(command, "ip", "netns", "del", name)
            command("ip", "-n", name, "link", "set", "lo", "up")
        command("ip", "link", "add", "usage0", "netns", monitored, "type", "veth", "peer", "name", "peer0", "netns", peer)
        for name, iface, addr in ((monitored, "usage0", "192.0.2.1/24"), (peer, "peer0", "192.0.2.2/24")):
            command("ip", "-n", name, "addr", "add", addr, "dev", iface)
            command("ip", "-n", name, "link", "set", iface, "up")

        def start(ns, name, *argv):
            log = root / name
            with log.open("w") as out:
                child = subprocess.Popen(("ip", "netns", "exec", ns, *argv), stdout=out, stderr=out)

            def stop():
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
            cleanup.callback(stop)
            return child, log

        args = ("setpriv", "--no-new-privs", "--bounding-set=-all,+net_admin,+bpf,+perfmon", "--")
        state = root / "state"
        state.mkdir(mode=0o700)
        collector, helper_log = start(monitored, "helper.log", "sh", "-c",
                                      'exec "$@" 3>&1', "helper", *args, str(binary),
                                      "traffic-managed-helper", "--state-dir", str(state), "--interface", "usage0")
        try:
            # Workload detail may be unavailable in a fixture's cgroup or
            # kernel. This test requires interface and peer capture only.
            ready_file(helper_log, collector, lambda text: any(line.startswith("ebpf ") for line in text.splitlines()), 15)
            # Wait for the managed sampler to take its first interface baseline.
            time.sleep(33 - time.time() % 30)
            size = "12288"  # Exactly 3 GiB per direction; no threshold override.
            reader, listener_log = start(monitored, "listener.log", sys.executable, "-c", TRANSFER, "listener", size)
            ready_file(listener_log, reader, lambda text: "ready" in text, 5)
            command("ip", "netns", "exec", peer, sys.executable, "-c", TRANSFER, "sender", size)
            assert reader.wait(timeout=15) == 0, listener_log.read_text()
            end = time.monotonic() + 70
            while time.monotonic() < end:
                assert collector.poll() is None, helper_log.read_text()
                for file in state.glob("event-*.json"):
                    event = json.loads(file.read_text())
                    if event["reason"] != "usage_total_15m":
                        continue
                    assert event["complete"] and event["trigger_limit_bytes"] == 6_000_000_000, event
                    for key in ("ingress_sources", "egress_destinations"):
                        assert any(p["ip"] == "192.0.2.2" and p["bytes"] > 2_500_000_000 for p in event[key]), event
                    if inbox:
                        fd, temp = tempfile.mkstemp(prefix=".usage-", dir=inbox)
                        try:
                            with os.fdopen(fd, "wb") as stream:
                                stream.write(file.read_bytes())
                                # Keep mkstemp's owner-only mode; only the test uploader needs access.
                                os.fchown(stream.fileno(), upload_uid, -1)
                            os.replace(temp, inbox / file.name)
                        finally:
                            Path(temp).unlink(missing_ok=True)
                    print(f"PASS: real managed 6 GB alert with both peer directions: {event['observed']}", flush=True)
                    return
                time.sleep(.25)
            raise AssertionError("no rolling usage incident appeared")
        except BaseException:
            print(helper_log.read_text(), file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("inbox", type=Path, nargs="?")
    parser.add_argument("--upload-uid", type=int, help="UID of the test Agent reading the inbox")
    args = parser.parse_args()
    if args.inbox is not None and (args.upload_uid is None or args.upload_uid < 0 or args.upload_uid >= 2**32 - 1):
        parser.error("inbox requires a valid --upload-uid")
    main(args.binary.resolve(), args.inbox, args.upload_uid)
