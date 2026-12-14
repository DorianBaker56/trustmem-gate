#!/usr/bin/env -S python3 -I -B
"""Operator-side launcher for one Linux shift check on the plain QNX QEMU guest."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

CHANNELS = {"relay": "serve", "snapshot": "owner-notes"}


def guest_command(base, channel):
    if channel not in CHANNELS:
        raise ValueError("unknown shift channel")
    command = ("LD_LIBRARY_PATH=/data/tm/lib on -u 1008:1008 /data/tm/bin/trustmem "
               + CHANNELS[channel] + " --via /dev/trustmem")
    return ["ssh", "-T", "-i", str(base / "ssh/guest_ed25519"), "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + str(base / "ssh/known_hosts"),
            "-o", "ConnectTimeout=10", "-p", "2222", "root@127.0.0.1", command]


def client_command(folder, image):
    if not image or image.startswith("-"):
        raise ValueError("specify a local image name or digest")
    return ["docker", "run", "--pull=never", "--rm", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{Path(__file__).resolve().parent}:/client:ro", "-v", f"{folder}:/channels:ro",
            image, "python3", "-I", "-B", "/client/shift.py",
            "--relay", "/channels/relay", "--snapshot", "/channels/snapshot"]


def adapter(name):
    # In the client container this process only copies bytes over its one local socket.
    with socket.socket(socket.AF_UNIX) as link:
        link.connect(str(Path(__file__).with_name(name + ".sock")))
        inputs = [link]
        if name == "relay":
            inputs.append(0)
        else:
            link.shutdown(socket.SHUT_WR)
        while True:
            ready, _, _ = select.select(inputs, [], [])
            if link in ready:
                data = link.recv(65536)
                if not data:
                    return
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            if 0 in ready:
                data = os.read(0, 65536)
                if data:
                    link.sendall(data)
                else:
                    inputs.remove(0)
                    link.shutdown(socket.SHUT_WR)


def serve_once(listener, command, stopped):
    listener.settimeout(0.25)
    while not stopped.is_set():
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        with conn:
            subprocess.run(command, stdin=conn, stdout=conn, check=True, timeout=140)
        return
    raise RuntimeError("client did not complete both reads")


def run(base, image, *, summary=False, diagnostics=False):
    # Only the operator has the guest login. Mount the two adapters and sockets read-only.
    with tempfile.TemporaryDirectory(prefix="shift-") as tmp, ExitStack() as stack:
        folder = Path(tmp)
        cmd = client_command(folder, image)
        if summary:
            cmd.append("--summary")
        if diagnostics:
            cmd.append("--diagnostics")
        listeners = {}
        for name in CHANNELS:
            program = folder / name
            shutil.copyfile(__file__, program)
            program.chmod(0o700)
            listener = stack.enter_context(socket.socket(socket.AF_UNIX))
            listener.bind(str(folder / (name + ".sock")))
            listener.listen(1)
            listeners[name] = listener

        stopped = threading.Event()
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(serve_once, listener, guest_command(base, name), stopped)
                    for name, listener in listeners.items()]
            try:
                result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=185)
                if result.returncode not in (0, 3):
                    raise RuntimeError(f"client exited {result.returncode}")
            finally:
                stopped.set()
            # A broken operator transport must never release a partial approval to stdout.
            for job in jobs:
                job.result()
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        return result.returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="plain guest directory from README")
    parser.add_argument("--image", required=True, help="trusted local Docker image with Python 3.10+")
    parser.add_argument("--summary", action="store_true", help="show the decision and recall hash in plain text")
    parser.add_argument("--diagnostics", action="store_true",
                        help="include handshake versions in JSON, sending any summary to stderr")
    args = parser.parse_args(argv)
    try:
        return run(args.base.resolve(), args.image, summary=args.summary, diagnostics=args.diagnostics)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"HOLD: shift lab failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    role = Path(__file__).name
    if role in CHANNELS:
        if len(sys.argv) != 1:
            sys.exit(2)
        adapter(role)
    else:
        sys.exit(main())
