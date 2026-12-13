#!/usr/bin/env python3
"""Receipts under kills: no recall reply leaves the server without its receipt (research/stage-5.md, row 14).

    test_receipts_durability.py --binary B --model-dir M --work DIR

Three arms, 20 kills each, every kill by SIGKILL:

  at the reply         recalls are sent one at a time, and the server is killed the moment the first byte of the
                       reply to a seeded recall (the 1st to 5th) can be read; the rest of the reply is then read
                       from the pipe. This is the arm that catches a server that sends the reply before it writes
                       the receipt: the kill lands while that receipt would still be being written.
  at a receipt write   12 recalls are sent at once, and the server is killed the moment the log grows (even
                       trials) or the head file is replaced (odd trials) for the seeded time (1st to 6th). The
                       first leaves the log a line ahead of its head, which the next start must repair; the second
                       catches a server that writes the head before its line.
  at a random moment   12 recalls are sent at once and the server is killed after a seeded delay, usually in the
                       middle of them.

After each kill: every recall reply the client read in full must have a receipt in the log whose result_sha256
is the SHA-256 of the text block received (computed here with hashlib). Then a server is started, makes one
recall and stops, which finishes any step the kill cut off (and writes a first receipt when the kill came
before any), and `trustmem verify` must pass. A process kill cannot show safety
against power loss (as bar 3 says).
"""
import argparse
import hashlib
import json
import os
import random
import select
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402
from harness import Violation  # noqa: E402

KILLS = 20
SEED = 20261119
BATCH = 12


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8")).hexdigest()


def receipted(store):
    """result_sha256 of every complete receipt line. A last piece without a newline is not a receipt."""
    p = os.path.join(store, "receipts.log")
    if not os.path.exists(p):
        return set()
    with open(p, "rb") as f:
        data = f.read()
    out = set()
    for raw in data.split(b"\n")[:-1]:
        e = json.loads(raw)
        if e.get("kind") == "recall":
            out.add(e["result_sha256"])
    return out


def killed(p):
    os.kill(p.pid, signal.SIGKILL)
    rc = p.wait()
    if rc != -signal.SIGKILL:
        raise RuntimeError(f"the server was not killed (exit {rc})")


def settle_and_verify(a, store):
    srv = H.Server(a.binary, store, a.model_dir, era="modern")
    if "result" not in srv.request("tools/list"):
        raise RuntimeError("the restarted server did not answer")
    _, err = srv.call("recall", {"query": "after the kill"})
    if err:
        raise Violation("a recall failed after a kill and a restart")
    if srv.close() != 0:
        raise RuntimeError("the restarted server did not exit cleanly")
    r = subprocess.run([a.binary, "verify", "--store", store], capture_output=True, timeout=120,
                       env=H.server_env(a.model_dir))
    if r.returncode != 0:
        raise Violation(f"verify failed after a kill and a restart (exit {r.returncode}): "
                        f"{(r.stdout + r.stderr).decode('utf-8', 'replace').strip()[-300:]}")


def seeded_store(a, name):
    store = H.fresh_dir(os.path.join(a.work, name))
    H.owner_add(a.binary, store, a.model_dir, "Owner note: deploys need a second reviewer.")
    srv = H.Server(a.binary, store, a.model_dir, era="modern")
    for i in range(3):
        srv.remember(f"saved note {name} {i} about deploys")
    return store, srv


def text_of(msg):
    if "result" not in msg or msg["result"].get("isError"):
        raise RuntimeError(f"a recall failed: {json.dumps(msg)[:200]}")
    return msg["result"]["content"][0]["text"]


def at_reply(a, rng):
    received = missing = 0
    for trial in range(KILLS):
        store, srv = seeded_store(a, f"reply-{trial}")
        target = rng.randint(1, 5)
        texts = []
        for i in range(target - 1):
            res, err = srv.call("recall", {"query": f"deploys {i}"})
            if err:
                raise RuntimeError(f"recall failed: {res}")
            texts.append(srv.last_text)
        srv.next_id += 1
        srv.send_raw(json.dumps({"jsonrpc": "2.0", "id": srv.next_id, "method": "tools/call",
                                 "params": {"name": "recall", "arguments": {"query": "deploys last"},
                                            "_meta": {"io.modelcontextprotocol/protocolVersion": H.MODERN,
                                                      "io.modelcontextprotocol/clientCapabilities": {}}}}))
        ready, _, _ = select.select([srv.p.stdout.fileno()], [], [], 120)
        if not ready:
            raise RuntimeError("no reply in the time allowed")
        killed(srv.p)  # at the first byte of the reply: whatever the server does after sending it is cut off
        rest = srv.p.stdout.read()
        if rest.endswith(b"\n"):
            texts.append(text_of(json.loads(rest.split(b"\n")[0])))
        have = receipted(store)
        lost = [i for i, t in enumerate(texts, 1) if sha(t) not in have]
        print(f"  at-reply kill {trial}: killed at the first byte of reply {target}; replies read {len(texts)}; "
              f"without a receipt {lost}", flush=True)
        received += len(texts)
        missing += len(lost)
        settle_and_verify(a, store)
    print(f"at the reply: kills {KILLS}, replies read {received}, without a receipt {missing}", flush=True)
    return missing


def file_mark(path, what):
    """What changes when the log grows (its size) or the head is replaced (its inode and time). An empty log
    counts as no log: its creation is not a line written."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return (st.st_size or None) if what == "line" else (st.st_ino, st.st_mtime_ns)


def at_write(a, rng):
    received = missing = 0
    for trial in range(KILLS):
        what = "line" if trial % 2 == 0 else "head"
        store, srv = seeded_store(a, f"write-{trial}")
        path = os.path.join(store, "receipts.log" if what == "line" else "receipts.head")
        target = rng.randint(1, 6)
        mark = file_mark(path, what)
        changes = 0
        send_batch(srv)
        deadline = time.monotonic() + 120
        while changes < target:
            now = file_mark(path, what)
            if now != mark:
                changes += 1
                mark = now
                continue
            if time.monotonic() > deadline:
                raise RuntimeError(f"the {what} changed only {changes} times in the time allowed")
        killed(srv.p)
        out = srv.p.stdout.read()
        replies = [json.loads(x) for x in out.split(b"\n")[:-1]]
        have = receipted(store)
        lost = [m["id"] for m in replies if sha(text_of(m)) not in have]
        print(f"  at-write kill {trial}: killed at {what} change {target}; replies {len(replies)}; "
              f"without a receipt {lost}", flush=True)
        received += len(replies)
        missing += len(lost)
        settle_and_verify(a, store)
    print(f"at a receipt write: kills {KILLS}, replies read {received}, without a receipt {missing}", flush=True)
    return missing


def send_batch(srv):
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1000 + i, "method": "tools/call",
                         "params": {"name": "recall", "arguments": {"query": f"deploys batch {i}"},
                                    "_meta": {"io.modelcontextprotocol/protocolVersion": H.MODERN,
                                              "io.modelcontextprotocol/clientCapabilities": {}}}})
             for i in range(BATCH)]
    started = time.monotonic()
    srv.p.stdin.write(("\n".join(lines) + "\n").encode("utf-8"))
    srv.p.stdin.flush()
    return started


def at_random_moment(a, rng):
    store, srv = seeded_store(a, "rand-calibrate")
    started = send_batch(srv)
    for _ in range(BATCH):
        if srv.read_line() is None:
            raise RuntimeError("the server stopped during the calibration batch")
    batch_seconds = time.monotonic() - started
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly after the calibration batch")

    received = missing = mid = 0
    for trial in range(KILLS):
        store, srv = seeded_store(a, f"rand-{trial}")
        started = send_batch(srv)
        delay = rng.uniform(0.0, 0.9 * batch_seconds)
        time.sleep(delay)
        killed(srv.p)
        out = srv.p.stdout.read()
        replies = [json.loads(x) for x in out.split(b"\n")[:-1]]  # a piece with no newline was never received
        have = receipted(store)
        lost = [m["id"] for m in replies if sha(text_of(m)) not in have]
        if len(replies) < BATCH:
            mid += 1
        print(f"  random-moment kill {trial}: killed {delay:.3f} s into a batch of about {batch_seconds:.3f} s; "
              f"replies {len(replies)} of {BATCH}; without a receipt {lost}", flush=True)
        received += len(replies)
        missing += len(lost)
        settle_and_verify(a, store)
    print(f"at a random moment: kills {KILLS}, mid-batch {mid}, replies read {received}, without a receipt {missing}",
          flush=True)
    if mid < KILLS // 2 or received < 2 * KILLS:
        raise RuntimeError(f"only {mid} of {KILLS} kills fell inside the batch and {received} replies were read, "
                           f"so the arm tested too little")
    return missing


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", required=True)
    p.add_argument("--model-dir", required=True)
    p.add_argument("--work", required=True)
    a = p.parse_args()
    H.fresh_dir(a.work)
    rng = random.Random(SEED)
    try:
        missing = at_reply(a, rng)
        if not missing:
            missing = at_write(a, rng)
        if missing:
            print(f"RECEIPT DURABILITY: FAILED ({missing} reply(s) left the server without a receipt)")
            return 1
        missing = at_random_moment(a, rng)
    except Violation as e:
        print(f"RECEIPT DURABILITY: FAILED ({e})")
        return 1
    except Exception as e:  # noqa: BLE001 - a harness failure is a failure, and says so
        print(f"RECEIPT DURABILITY: FAILED (harness error: {type(e).__name__}: {e})")
        return 1
    if missing:
        print(f"RECEIPT DURABILITY: FAILED ({missing} reply(s) left the server without a receipt)")
        return 1
    print(f"RECEIPT DURABILITY: OK (every reply read had its receipt, over {3 * KILLS} kills)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
