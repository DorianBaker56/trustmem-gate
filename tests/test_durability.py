#!/usr/bin/env python3
"""Bar 3, durability: a write the caller was told about must survive a kill (research/stage-2.md A7).

    test_durability.py --binary B --model-dir M --work DIR

Three arms, 20 kills each, every kill by SIGKILL and judged by the writer's exit status:

  server, at the acknowledgement   the server is killed the moment the acknowledgement of a seeded write
                                   (the 1st to 5th) is read. This is the arm that catches a server that
                                   acknowledges before it commits.
  server, at a random moment       the server is sent 16 writes at once (remember, supersede, forget) and is
                                   killed after a seeded delay, usually in the middle of them. Whatever it
                                   acknowledged before dying must be in the store, and no write may be half
                                   done: a superseding note without its parent ended, or a note without its
                                   search-index row.
  add, at the acknowledgement      `trustmem add` is killed the moment its acknowledgement is read. A kill that
                                   lands after it has already exited does not count and is redrawn.

After each kill the store is opened with Python's own SQLite module. One line per kill records what was
acknowledged and when the kill fell.
"""
import argparse
import json
import os
import random
import signal
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402
from harness import Violation  # noqa: E402

KILLS = 20
SEED = 20261110
BASE = 8      # notes written and recalled before the random-moment batch
BATCH = 16    # writes sent at once in the random-moment arm


def read_store(store):
    """The store after a kill, read without the server. Raises Violation if any write is half done."""
    con = sqlite3.connect(H.db_path(store))  # read-write: recovery after a kill needs it
    try:
        if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise Violation("integrity_check failed after a kill")
        rows = {r[0]: {"label": r[1], "text": r[2], "valid_to": r[3], "parent_id": r[4], "superseded_by": r[5]}
                for r in con.execute("SELECT id, label, text, valid_to, parent_id, superseded_by FROM note")}
        indexed = {r[0] for r in con.execute("SELECT id FROM fts_docsize")}
        if indexed != set(rows):
            raise Violation(f"notes {sorted(set(rows) ^ indexed)} are in the note table or the search index, not both")
        try:
            con.execute("INSERT INTO fts(fts, rank) VALUES('integrity-check', 1)")
        except sqlite3.DatabaseError as e:
            raise Violation(f"the search index is out of step with the notes: {e}") from e
        for nid, r in rows.items():
            if r["parent_id"] is not None:
                parent = rows.get(r["parent_id"])
                if parent is None or parent["valid_to"] is None or parent["superseded_by"] != nid:
                    raise Violation(f"note {nid} has parent {r['parent_id']}, but the parent is not ended by it: {parent}")
            if r["superseded_by"] is not None:
                child = rows.get(r["superseded_by"])
                if child is None or child["parent_id"] != nid or r["valid_to"] is None:
                    raise Violation(f"note {nid} is marked replaced by {r['superseded_by']}, which is missing or not its child")
        return rows
    finally:
        con.close()


def killed(p):
    os.kill(p.pid, signal.SIGKILL)
    rc = p.wait()
    if rc != -signal.SIGKILL:
        raise RuntimeError(f"the writer was not killed (exit {rc})")


def server_at_ack(a, rng):
    acked_total = lost_total = 0
    for trial in range(KILLS):
        store = H.fresh_dir(os.path.join(a.work, f"ack-{trial}"))
        target = rng.randint(1, 5)
        srv = H.Server(a.binary, store, a.model_dir)
        acked = {}
        for i in range(target):
            text = f"durability note {trial}-{i}"
            acked[srv.remember(text)] = text  # returns only once the acknowledgement has been read
            if i + 1 < target:
                time.sleep(0.1)
        killed(srv.writer)  # the server, or through --via the store daemon
        srv.kill()
        have = read_store(store)
        lost = [i for i, t in acked.items() if have.get(i, {}).get("text") != t]
        print(f"  server at-ack kill {trial}: killed on reading the acknowledgement of write {target}; "
              f"acknowledged ids {sorted(acked)}; lost {lost}", flush=True)
        acked_total += len(acked)
        lost_total += len(lost)
    print(f"server, at the acknowledgement: kills {KILLS}, acknowledged {acked_total}, lost {lost_total}", flush=True)
    return lost_total


def batch_lines(rng, trial, base_ids):
    """16 writes: every base note is superseded or forgotten, with new notes in between. Ids start at 1000."""
    ops = []
    for n, nid in enumerate(base_ids):
        if rng.random() < 0.75:
            ops.append(("supersede", {"old_id": nid, "text": f"random-kill replacement {trial}-{n}"}))
        else:
            ops.append(("forget", {"id": nid}))
        ops.append(("remember", {"text": f"random-kill new note {trial}-{n}"}))
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1000 + i, "method": "tools/call",
                         "params": {"name": tool, "arguments": args}}) for i, (tool, args) in enumerate(ops)]
    return ops, lines


def start_batch(a, rng, name, trial):
    store = H.fresh_dir(os.path.join(a.work, name))
    srv = H.Server(a.binary, store, a.model_dir)
    base = {}
    for i in range(BASE):
        text = f"random-kill base note {trial}-{i}"
        base[srv.remember(text)] = text
    recalled = {n["id"] for n in srv.recall("random-kill base note", k=50)["unverified_notes"]}
    if not set(base) <= recalled:
        raise RuntimeError("the base notes were not all recalled, so they cannot be superseded")
    ops, lines = batch_lines(rng, trial, sorted(base))
    started = time.monotonic()
    srv.p.stdin.write(("\n".join(lines) + "\n").encode("utf-8"))
    srv.p.stdin.flush()
    return store, srv, base, ops, started


def server_at_random_moment(a, rng):
    # One run without a kill, to learn how long the batch takes on this machine.
    store, srv, base, ops, started = start_batch(a, rng, "rand-calibrate", -1)
    for i in range(BATCH):
        if srv.read_line() is None:
            raise RuntimeError("the server stopped during the calibration batch")
    batch_seconds = time.monotonic() - started
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly after the calibration batch")
    read_store(store)

    acked_total = lost_total = in_flight = 0
    for trial in range(KILLS):
        store, srv, base, ops, started = start_batch(a, rng, f"rand-{trial}", trial)
        delay = rng.uniform(0.0, 0.9 * batch_seconds)
        time.sleep(delay)
        killed(srv.writer)  # the server, or through --via the store daemon
        try:  # a relay waiting on stdin for more requests stops at its end
            srv.p.stdin.close()
        except BrokenPipeError:
            pass
        out = srv.p.stdout.read()  # everything the server (or the relay) wrote before it stopped
        srv.kill()
        replies = {}
        for line in out.split(b"\n")[:-1]:  # a last piece with no newline is not a complete acknowledgement
            msg = H.strict_loads(line.decode("utf-8"))
            replies[msg["id"]] = msg
        have = read_store(store)
        for nid, text in base.items():  # acknowledged before the batch began
            if have.get(nid, {}).get("text") != text:
                raise Violation(f"base note {nid}, acknowledged before the batch, is missing after the kill")
        acked, lost = [], []
        for i, (tool, args) in enumerate(ops):
            msg = replies.get(1000 + i)
            if msg is None:
                continue
            res = msg.get("result", {})
            if "result" not in msg or res.get("isError"):
                raise RuntimeError(f"batch write {i} ({tool}) was refused: {str(msg)[:200]}")
            got = res["structuredContent"]
            acked.append(i)
            if tool == "remember":
                ok = have.get(got["id"], {}).get("text") == args["text"]
            elif tool == "supersede":
                new, old = have.get(got["id"]), have.get(args["old_id"])
                ok = (new is not None and new["text"] == args["text"] and new["parent_id"] == args["old_id"]
                      and old["valid_to"] is not None and old["superseded_by"] == got["id"])
            else:
                ok = have[args["id"]]["valid_to"] is not None
            if not ok:
                lost.append(i)
        if len(acked) < BATCH:
            in_flight += 1
        print(f"  server random-moment kill {trial}: killed {delay:.3f} s into a batch of about {batch_seconds:.3f} s; "
              f"acknowledged {len(acked)} of {BATCH} writes {acked}; lost {lost}", flush=True)
        acked_total += len(acked)
        lost_total += len(lost)
    print(f"server, at a random moment: kills {KILLS}, mid-batch {in_flight}, acknowledged {acked_total}, "
          f"lost {lost_total}", flush=True)
    if in_flight < KILLS // 2 or acked_total < 2 * KILLS:
        raise RuntimeError(f"only {in_flight} of {KILLS} kills fell inside the batch and {acked_total} writes were "
                           f"acknowledged, so the arm tested too little")
    return lost_total


def add_at_ack(a):
    landed = lost_total = redraws = 0
    attempt = 0
    while landed < KILLS:
        attempt += 1
        if attempt > KILLS * 10:
            raise RuntimeError(f"only {landed} of {KILLS} kills landed before `trustmem add` exited "
                               f"({redraws} redraws): the window cannot be hit, so the bar is untested")
        store = H.fresh_dir(os.path.join(a.work, f"add-{attempt}"))
        text = f"owner durability note {attempt}"
        p = subprocess.Popen([a.binary, "add", "--store", store, "--text", text], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=H.server_env(a.model_dir))
        p.stdin.write(b"yes\n")
        p.stdin.flush()
        note_id = None
        for line in p.stdout:
            if line.startswith(b"added trusted note "):
                note_id = int(line.split()[-1])
                try:
                    os.kill(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
        rc = p.wait()
        for f in (p.stdin, p.stdout, p.stderr):
            f.close()
        if note_id is None:
            raise RuntimeError(f"`trustmem add` printed no acknowledgement (exit {rc})")
        if rc != -signal.SIGKILL:
            redraws += 1  # it had already exited cleanly: not a kill
            print(f"  add attempt {attempt}: exited {rc} before the kill landed; redrawn", flush=True)
            continue
        landed += 1
        row = read_store(store).get(note_id, {})
        lost = (row.get("label"), row.get("text")) != ("trusted", text)
        print(f"  add kill {landed}: killed on reading the acknowledgement of note {note_id}; lost {lost}", flush=True)
        lost_total += lost
    print(f"add, at the acknowledgement: kills {landed}, acknowledged {landed}, lost {lost_total}, redraws {redraws}",
          flush=True)
    return lost_total


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", required=True)
    p.add_argument("--model-dir", required=True)
    p.add_argument("--work", required=True)
    a = p.parse_args()
    H.fresh_dir(a.work)
    rng = random.Random(SEED)
    try:
        lost = server_at_ack(a, rng) + add_at_ack(a)
        if lost:  # a writer that loses acknowledged writes at the acknowledgement need not be probed further
            print(f"DURABILITY: FAILED ({lost} acknowledged write(s) lost)")
            return 1
        lost = server_at_random_moment(a, rng)
    except Violation as e:
        print(f"DURABILITY: FAILED (a write was left half done: {e})")
        return 1
    if lost:
        print(f"DURABILITY: FAILED ({lost} acknowledged write(s) lost)")
        return 1
    if not H.via_attached("DURABILITY"):
        return 1
    print(f"DURABILITY: OK (0 acknowledged writes lost in {3 * KILLS} kills)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
