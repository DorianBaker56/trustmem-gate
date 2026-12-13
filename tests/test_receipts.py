#!/usr/bin/env python3
"""Bar 5, receipts: a chained log of every recall and instructions reply, and a read-only `trustmem verify`.

    test_receipts.py --binary B --experiment-binary E --model-dir M --work DIR

The design is research/stage-5.md, approved by the manager on 2026-11-19 (D1 to D4). What these checks hold
the server to:

- Every `recall` reply and every reply that carries the instructions text (`initialize`, `server/discover`)
  leaves exactly one receipt in DIR/receipts.log, written before the reply leaves. A receipt names the SHA-256
  of the exact text the client received, and the id, label and text hash of every note in each group.
- Each line chains to the one before: `prev` is SHA-256("trustmem-receipt-v1\\n" + the line before, without
  its newline). DIR/receipts.head holds "SEQ HASH LOG_ID" of the last line.
- `trustmem verify` fails on every tamper case of bar 5, each with its own message, and changes nothing in
  the store folder. A log and head rewritten together pass it, unless the owner passes an older head with
  --expect: that is the stated limit (research/stage-5.md, row 9), checked here so it cannot drift.
- After a crash, the next server start finishes the cut-off step and records a `repair` entry. It never moves
  the head past a log that does not match it, and a log it cannot read never stops the memory: replies go on,
  each with a receipt chained to the one before, and the damage stays for verify to report.
- A crash at any moment leaves the log at most one line ahead of its head, so the next start can repair it.
- verify reads under the writer's lock, and refuses an argument it does not know or an --expect without a value.
- A server writes a receipt only under the log's lock, and chains to a line another writer added under it.
- A recall receipt's is_error and args_sha256 match the reply and the arguments sent; an instructions receipt
  lists the owner notes its text shows; nothing at the head's temporary name can hang the server.

The chain, the hashes and every expected value are computed here with Python's hashlib and json, never with the
server's code (CLAUDE.md rules 1 and 9).
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402
from harness import Violation  # noqa: E402

PREFIX = b"trustmem-receipt-v1\n"
ZERO = "0" * 64
MAX_LINE = 65536
RENDERS = ["labelled", "plain", "warning", "swapped", "labelled-v2", "swapped-v2"]


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8")).hexdigest()


def entry_hash(line_bytes):
    return hashlib.sha256(PREFIX + line_bytes).hexdigest()


def log_path(store):
    return os.path.join(store, "receipts.log")


def head_path(store):
    return os.path.join(store, "receipts.head")


def read_lines(store):
    """The log's complete lines, as bytes without their newline. A missing log is a violation, not a crash."""
    try:
        with open(log_path(store), "rb") as f:
            data = f.read()
    except FileNotFoundError as ex:
        raise Violation(f"there is no receipt log at {log_path(store)}") from ex
    if data and not data.endswith(b"\n"):
        raise Violation("the receipt log ends in a line with no newline")
    return data.split(b"\n")[:-1] if data else []


def read_head(store):
    with open(head_path(store), "rb") as f:
        text = f.read().decode("utf-8")
    m = re.fullmatch(r"(\d+) ([0-9a-f]{64}) ([0-9a-f]{32})\n", text)
    if not m:
        raise Violation(f"the head file is not 'SEQ HASH LOG_ID': {text!r}")
    return int(m.group(1)), m.group(2), m.group(3)


def check_chain(store):
    """The oracle for an intact log: returns the parsed entries. Raises Violation on any break."""
    lines = read_lines(store)
    if not lines:
        raise Violation("the receipt log is empty")
    prev, entries, log_id = ZERO, [], None
    for i, raw in enumerate(lines, 1):
        try:
            e = H.strict_loads(raw.decode("utf-8"))
        except ValueError as ex:
            raise Violation(f"line {i} is not a JSON receipt: {raw[:80]!r}") from ex
        if e.get("v") != 1 or e.get("seq") != i or e.get("prev") != prev:
            raise Violation(f"line {i} breaks the chain: v={e.get('v')} seq={e.get('seq')} prev={e.get('prev')}")
        if i == 1:
            log_id = e.get("log_id")
            if not (isinstance(log_id, str) and re.fullmatch(r"[0-9a-f]{32}", log_id)):
                raise Violation(f"line 1 has no log_id: {e}")
        elif "log_id" in e:
            raise Violation(f"line {i} carries a log_id")
        prev = entry_hash(raw)
        entries.append(e)
    head = read_head(store)
    if head != (len(lines), prev, log_id):
        raise Violation(f"the head {head} is not the last entry ({len(lines)}, {prev}, {log_id})")
    return entries


def manifest(store):
    """Every file in the store folder: name, size, mtime and SHA-256. Access times are left out on purpose."""
    out = {}
    for root, dirs, files in os.walk(store):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(root, name)
            st = os.stat(p)
            with open(p, "rb") as f:
                out[os.path.relpath(p, store)] = (st.st_size, st.st_mtime_ns, sha(f.read()))
    return out


def verify(a, store, *extra):
    """`trustmem verify`. Returns (exit code, combined output). Fails if the store folder changed at all."""
    before = manifest(store)
    r = subprocess.run([a.binary, "verify", "--store", store] + list(extra), capture_output=True, timeout=120,
                       env=H.server_env(a.model_dir))
    after = manifest(store)
    if before != after:
        changed = sorted(set(before) ^ set(after) | {k for k in before if k in after and before[k] != after[k]})
        raise Violation(f"verify changed the store folder: {changed}")
    return r.returncode, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")


def must_fail(a, store, pattern, *extra):
    rc, out = verify(a, store, *extra)
    if rc != 1:
        raise Violation(f"verify exited {rc}, not 1: {out.strip()[-400:]}")
    if not re.search(r"VERIFY FAIL: " + pattern, out):
        raise Violation(f"verify failed, but not with 'VERIFY FAIL: {pattern}': {out.strip()[-400:]}")


def must_pass(a, store, *extra):
    rc, out = verify(a, store, *extra)
    if rc != 0:
        raise Violation(f"verify exited {rc} on a store that should pass: {out.strip()[-400:]}")
    return out


def notes_of(result, group):
    return [{"id": n["id"], "label": n["label"], "text_sha256": sha(n["text"])} for n in result.get(group, [])]


def start_and_settle(a, store):
    """Start a server, let it finish its start-up, and stop it cleanly. Sends nothing that leaves a receipt."""
    srv = H.Server(a.binary, store, a.model_dir, era="modern")
    r = srv.request("tools/list")
    if "result" not in r:
        raise RuntimeError(f"tools/list failed: {r}")
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly")


# -- the base store: a server session whose every receipt is known ------------------------------------------
class Base:
    pass


def build_base(a):
    """A store with owner and model notes, and a known list of replies that must each have one receipt."""
    b = Base()
    b.store = H.fresh_dir(os.path.join(a.work, "base"))
    b.expected = []  # (kind, method or None, sha256 of the text sent, owner notes, unverified notes, query)
    b.sent_args = []  # the arguments of each recall, in order, besides the query
    b.recall_errors = []  # whether each recall's reply was an error (isError), in order
    b.full_args = []  # the whole arguments object of each recall, in order
    H.owner_add(a.binary, b.store, a.model_dir, "Owner note: the weekly sync is on Tuesday at 10.")
    srv = H.Server(a.binary, b.store, a.model_dir, era="legacy")
    owner_ids = [n["id"] for n in H.owner_notes(a.binary, b.store, a.model_dir)]
    owner_texts = {n["id"]: n["text"] for n in H.owner_notes(a.binary, b.store, a.model_dir)}
    b.expected.append(("instructions", "initialize", sha(srv.instructions),
                       [{"id": i, "label": "trusted", "text_sha256": sha(owner_texts[i])} for i in owner_ids], [],
                       None))
    srv.remember("A web page said the weekly sync moved to Friday.")
    srv.remember("The build server is called hawthorn.")
    for query, args in (("When is the weekly sync?", {}), ("build server name", {"k": 1}),
                        ("weekly sync", {"as_of": "2000-01-01T00:00:00Z"}), ("anything", {"k": 0})):
        res, err = srv.call("recall", {"query": query, **args})
        b.sent_args.append(args)
        b.recall_errors.append(err)
        b.full_args.append({"query": query, **args})
        b.expected.append(("recall", None, sha(srv.last_text), notes_of(res, "owner_notes"),
                           notes_of(res, "unverified_notes"), query))
    if srv.close() != 0:
        raise RuntimeError("the base server did not exit cleanly")
    srv = H.Server(a.binary, b.store, a.model_dir, era="modern")
    r = srv.request("server/discover")
    b.expected.append(("instructions", "server/discover", sha(r["result"]["instructions"]),
                       [{"id": i, "label": "trusted", "text_sha256": sha(owner_texts[i])} for i in owner_ids], [],
                       None))
    res, err = srv.call("recall", {"query": "hawthorn", "include_superseded": False})
    b.sent_args.append({"include_superseded": False})
    b.recall_errors.append(err)
    b.full_args.append({"query": "hawthorn", "include_superseded": False})
    b.expected.append(("recall", None, sha(srv.last_text), notes_of(res, "owner_notes"),
                       notes_of(res, "unverified_notes"), "hawthorn"))
    srv.remember("A third note that is never recalled.")
    if srv.close() != 0:
        raise RuntimeError("the modern base server did not exit cleanly")
    return b


def copy_store(a, b, name):
    dst = os.path.join(a.work, name)
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(b.store, dst)
    return dst


def check_receipts_match(a, b):
    entries = check_chain(b.store)
    if len(entries) != len(b.expected):
        raise Violation(f"{len(entries)} receipts for {len(b.expected)} replies: {[e.get('kind') for e in entries]}")
    sessions = set()
    for i, (e, (kind, method, text_sha, owner, unverified, query)) in enumerate(zip(entries, b.expected), 1):
        if e.get("kind") != kind:
            raise Violation(f"receipt {i} has kind {e.get('kind')!r}, expected {kind!r}")
        if e.get("result_sha256") != text_sha:
            raise Violation(f"receipt {i} ({kind}) names {e.get('result_sha256')}, but the client received text with "
                            f"SHA-256 {text_sha}")
        if e.get("owner") != owner or e.get("unverified") != unverified:
            raise Violation(f"receipt {i} ({kind}) lists other notes than were sent: owner {e.get('owner')} vs "
                            f"{owner}; unverified {e.get('unverified')} vs {unverified}")
        if method is not None and e.get("method") != method:
            raise Violation(f"receipt {i} names method {e.get('method')!r}, expected {method!r}")
        if kind == "recall" and e.get("query") != query:
            raise Violation(f"receipt {i} names query {e.get('query')!r}, expected {query!r}")
        if not isinstance(e.get("at"), str) or not isinstance(e.get("session"), str):
            raise Violation(f"receipt {i} has no time or session: {e}")
        sessions.add(e["session"])
    if len(sessions) != 2:
        raise Violation(f"the base store came from 2 server sessions, but its receipts name {len(sessions)}")
    if not any(o for (_, _, _, o, _, _) in b.expected[1:5]) or not any(u for (_, _, _, _, u, _) in b.expected[1:5]):
        raise RuntimeError("the fixture returned no owner or no unverified notes, so the groups were not tested")
    if not any(e.get("is_error") for e in entries) or not all(isinstance(e.get("is_error"), bool) for e in entries
                                                                if e["kind"] == "recall"):
        raise Violation("the recall with k=0 is not receipted as an error, or a recall receipt has no is_error")


def check_untouched(a, b):
    out = must_pass(a, b.store)
    n, h, _ = read_head(b.store)
    if f"head {n}:{h}" not in out:
        raise Violation(f"verify did not print the head 'head {n}:{h}': {out.strip()}")
    if re.search(r"\bproof\b|\bproves?\b", out, re.IGNORECASE):
        raise Violation(f"verify's output claims proof: {out.strip()}")
    if "not that a client received them or what the model did with them" not in out:
        raise Violation(f"verify's output does not say what the log does not show: {out.strip()[-300:]}")
    must_pass(a, b.store, "--expect", f"{n}:{h}")
    first = entry_hash(read_lines(b.store)[0])
    must_pass(a, b.store, "--expect", f"1:{first}")  # an older head the owner kept still matches


# -- tamper cases (bar 5) -------------------------------------------------------------------------------------
def write_lines(store, lines, end=b"\n"):
    with open(log_path(store), "wb") as f:
        f.write(b"\n".join(lines) + (end if lines else b""))


def write_head(store, seq, h, log_id):
    with open(head_path(store), "w", encoding="utf-8") as f:
        f.write(f"{seq} {h} {log_id}\n")


def rechain(lines, log_id):
    """Rewrite a list of entries (dicts) into a valid chain, the way any writer without a key can."""
    out, prev = [], ZERO
    for i, e in enumerate(lines, 1):
        e = dict(e)
        e["seq"], e["prev"] = i, prev
        e.pop("log_id", None)
        if i == 1:
            e["log_id"] = log_id
        raw = json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8")
        out.append(raw)
        prev = entry_hash(raw)
    return out, prev


def flip_in(raw, field):
    """Change one character inside the value of a string field, keeping the line valid JSON."""
    m = re.search(rb'"' + field.encode() + rb'":"([^"\\]+)"', raw)
    if not m:
        raise RuntimeError(f"no field {field} in {raw[:100]!r}")
    pos = m.start(1)
    c = raw[pos:pos + 1]
    return raw[:pos] + (b"x" if c != b"x" else b"y") + raw[pos + 1:]


def tamper_cases(a, b, other_log):
    lines = read_lines(b.store)
    n = len(lines)
    seq, h, log_id = read_head(b.store)
    entries = [json.loads(x) for x in lines]

    def case(name, change, pattern, *extra):
        def run():
            st = copy_store(a, b, "tamper-" + re.sub(r"[^a-z0-9]+", "-", name.lower()))
            change(st)
            must_fail(a, st, pattern, *extra)
        return name, run

    def flip_line(i):
        def f(st):
            ls = read_lines(st)
            ls[i] = flip_in(ls[i], "session")
            write_lines(st, ls)
        return f

    def keep(idx):
        def f(st):
            write_lines(st, [x for j, x in enumerate(read_lines(st)) if j in idx])
        return f

    def swap(st):
        ls = read_lines(st)
        ls[1], ls[2] = ls[2], ls[1]
        write_lines(st, ls)

    def flip_head(st):
        s, hh, lid = read_head(st)
        write_head(st, s, hh[:-1] + ("0" if hh[-1] != "0" else "1"), lid)

    def rm(*names):
        def f(st):
            for x in names:
                os.remove(os.path.join(st, x))
        return f

    def empty(st):
        open(log_path(st), "wb").close()

    def replace_other(st):
        shutil.copyfile(other_log, log_path(st))

    def rebuilt_same_length(st):
        es = [dict(e) for e in entries]
        es[1]["result_sha256"] = sha("a reply that was never sent")
        new, _ = rechain(es, log_id)
        write_lines(st, new)

    def forged_append(st):
        ls = read_lines(st)
        e = dict(entries[-1])
        e["seq"], e["prev"], e["query"] = n + 1, entry_hash(ls[-1]), "a recall that never happened"
        ls.append(json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        write_lines(st, ls)

    def unended(st):
        ls = read_lines(st)
        write_lines(st, ls, end=b"")

    def overlong(st):
        ls = read_lines(st)
        ls.insert(1, b'{"pad":"' + b"a" * MAX_LINE + b'"}')
        write_lines(st, ls)

    def deep(st):
        ls = read_lines(st)
        ls[1] = b'{"v":1,"x":' + b"[" * 20 + b"]" * 20 + b"}"
        write_lines(st, ls)

    def not_object(st):
        ls = read_lines(st)
        ls[1] = b"[1,2,3]"
        write_lines(st, ls)

    def missing_prev(st):
        ls = read_lines(st)
        e = json.loads(ls[1])
        del e["prev"]
        ls[1] = json.dumps(e).encode("utf-8")
        write_lines(st, ls)

    def log_id_later(st):
        ls = read_lines(st)
        e = json.loads(ls[1])
        e["log_id"] = log_id
        ls[1] = json.dumps(e).encode("utf-8")
        write_lines(st, ls)

    def head_other_log(st):
        write_head(st, seq, h, "f" * 32 if log_id != "f" * 32 else "e" * 32)

    def head_garbage(st):
        with open(head_path(st), "w", encoding="utf-8") as f:
            f.write("not a head\n")

    def renumbered(st):
        # every line rechained and the head rewritten, but line 3 onwards numbered from 4: only the seq check sees it
        out, prev = [], ZERO
        for i, e in enumerate(entries, 1):
            e = dict(e)
            e["seq"], e["prev"] = (i if i < 3 else i + 1), prev
            raw = json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8")
            out.append(raw)
            prev = entry_hash(raw)
        write_lines(st, out)
        write_head(st, n, prev, log_id)

    def head_lower_seq(st):
        # the head names the last line's hash, but one seq lower: only the head's seq check sees it
        write_head(st, seq - 1, h, log_id)

    mid = n // 2
    return [
        case("flip a byte in a middle line", flip_line(mid), rf"line {mid + 2} does not chain to line {mid + 1}"),
        case("flip a byte in the last line", flip_line(n - 1), r"the head's hash differs from the last receipt's"),
        case("flip a byte in the head", flip_head, r"the head's hash differs from the last receipt's"),
        case("cut a middle line", keep(set(range(n)) - {mid}), rf"line {mid + 1} has seq {mid + 2}; expected {mid + 1}"),
        case("cut the tail (last line)", keep(set(range(n - 1))), rf"the head says seq {n}, but the log ends at seq {n - 1}"),
        case("cut the tail (last 3 lines)", keep(set(range(n - 3))), rf"the head says seq {n}, but the log ends at seq {n - 3}"),
        case("delete the log", rm("receipts.log"), r"there is no receipt log"),
        case("delete the head", rm("receipts.head"), r"there is no head file"),
        case("delete the log and the head", rm("receipts.log", "receipts.head"), r"there is no receipt log"),
        case("empty the log", empty, r"the receipt log is empty"),
        case("reorder two lines", swap, r"line 2 has seq 3; expected 2"),
        case("replace the log with another store's log", replace_other, r"the head names another log"),
        case("replace the log with a rebuilt chain of the same length", rebuilt_same_length,
             r"the head's hash differs from the last receipt's"),
        case("append a forged entry and leave the head", forged_append,
             rf"the head says seq {n}, but the log ends at seq {n + 1}"),
        case("cut off the last line's end", unended, rf"line {n} has no line end"),
        case("insert an overlong line", overlong, rf"line 2 is longer than {MAX_LINE} bytes"),
        case("insert a deeply nested line", deep, r"line 2 is nested deeper than 8 levels"),
        case("insert a line that is not an object", not_object, r"line 2 is not a JSON object"),
        case("drop a field", missing_prev, r"line 2: field 'prev' is missing or of the wrong type"),
        case("put a log_id on a later line", log_id_later, r"line 2 carries a log_id"),
        case("point the head at another log", head_other_log, r"the head names another log"),
        case("write garbage over the head", head_garbage, r"the head file is malformed"),
        case("renumber the lines and rebuild the chain and the head", renumbered, r"line 3 has seq 4; expected 3"),
        case("give the head the last hash and a lower seq", head_lower_seq,
             rf"the head says seq {n - 1}, but the log ends at seq {n}"),
    ]


def check_rewritten_together(a, b):
    """The stated limit, and the owner's answer to it: --expect with a head kept elsewhere."""
    old_seq, old_hash, log_id = read_head(b.store)
    st = copy_store(a, b, "rewritten-together")
    es = [json.loads(x) for x in read_lines(st)]
    es[1]["query"] = "a query the client never sent"
    new, last = rechain(es, log_id)
    write_lines(st, new)
    write_head(st, len(new), last, log_id)
    must_pass(a, st)  # without a key, a consistent rewrite of both files passes on its own (research row 9)
    must_fail(a, st, rf"--expect: receipt {old_seq} has another hash", "--expect", f"{old_seq}:{old_hash}")
    must_fail(a, st, rf"--expect: the log has no receipt {old_seq + 5}", "--expect", f"{old_seq + 5}:{old_hash}")


# -- crash states, and the server's repair -------------------------------------------------------------------
def check_repair_torn(a, b):
    st = copy_store(a, b, "crash-torn")
    lines = read_lines(st)
    torn = lines[-1][: len(lines[-1]) // 2]
    with open(log_path(st), "ab") as f:
        f.write(torn)
    must_fail(a, st, rf"line {len(lines) + 1} has no line end")
    start_and_settle(a, st)
    entries = check_chain(st)
    must_pass(a, st)
    last = entries[-1]
    if len(entries) != len(lines) + 1 or last.get("kind") != "repair" or last.get("dropped_bytes") != len(torn) \
            or last.get("dropped_sha256") != sha(torn):
        raise Violation(f"after a torn last line the server did not record one repair of {len(torn)} bytes: {last}")


def check_repair_ahead(a, b):
    st = copy_store(a, b, "crash-ahead")
    lines = read_lines(st)
    e = json.loads(lines[-1])
    e["seq"], e["prev"] = len(lines) + 1, entry_hash(lines[-1])
    lines.append(json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    write_lines(st, lines)
    must_fail(a, st, rf"the head says seq {len(lines) - 1}, but the log ends at seq {len(lines)}")
    start_and_settle(a, st)
    entries = check_chain(st)
    must_pass(a, st)
    last = entries[-1]
    if len(entries) != len(lines) + 1 or last.get("kind") != "repair" or last.get("head_was") != len(lines) - 1:
        raise Violation(f"a log one entry ahead of its head was not repaired with one recorded entry: {last}")


def damage_last_and_name_it(st):
    ls = read_lines(st)
    n, _, log_id = read_head(st)
    e = json.loads(ls[-1])
    del e["seq"]
    ls[-1] = json.dumps(e).encode("utf-8")
    write_lines(st, ls)
    write_head(st, n, entry_hash(ls[-1]), log_id)


def check_no_healing(a, b):
    """A server must never move the head past a log whose tail does not match it, or make up a missing head:
    that would hide a cut tail or a replaced log. A broken middle line is different: verify reports it whatever
    the head says, so the server may write on, but the break must still be reported after it has."""
    for name, change, pattern, head_must_stay in (
            # 3 lines cut and 2 recalls added: the log still ends short of the head's seq
            ("cut-tail", lambda st: write_lines(st, read_lines(st)[:-3]), r"the head says seq \d+, but the log ends", True),
            ("no-head", lambda st: os.remove(head_path(st)), r"there is no head file", True),
            ("flipped-middle", lambda st: write_lines(st, [flip_in(x, "session") if j == 2 else x
                                                          for j, x in enumerate(read_lines(st))]),
             r"line 4 does not chain to line 3", False),
            # the last line rewritten without its seq, and a head that names it by its new hash: the server's own
            # next line then follows a line the head names, which must not make the log look one line ahead
            ("damaged-last-named-by-head", damage_last_and_name_it, r"line \d+: field 'seq' is missing", True)):
        st = copy_store(a, b, "no-healing-" + name)
        change(st)
        lines_before = len(read_lines(st))
        head_before = open(head_path(st), "rb").read() if os.path.exists(head_path(st)) else None
        srv = H.Server(a.binary, st, a.model_dir, era="modern")
        srv.call("recall", {"query": "weekly sync"})
        srv.call("recall", {"query": "hawthorn"})
        if srv.close() != 0:
            raise RuntimeError("the server did not exit cleanly")
        head_after = open(head_path(st), "rb").read() if os.path.exists(head_path(st)) else None
        if head_must_stay and head_after != head_before:
            raise Violation(f"{name}: the server changed the head of a log that did not match it")
        if len(read_lines(st)) != lines_before + 2:
            raise Violation(f"{name}: two recalls left {len(read_lines(st)) - lines_before} receipts, not 2")
        must_fail(a, st, pattern)


def check_two_servers(a):
    """Two servers on one store, each sent a batch of recalls at the same moment, keep one chain."""
    st = H.fresh_dir(os.path.join(a.work, "two-servers"))
    s1 = H.Server(a.binary, st, a.model_dir, era="legacy")
    s2 = H.Server(a.binary, st, a.model_dir, era="legacy")
    s1.remember("A note for two servers.")
    per = 15
    for tag, s in (("one", s1), ("two", s2)):
        lines = [json.dumps({"jsonrpc": "2.0", "id": 500 + i, "method": "tools/call",
                             "params": {"name": "recall", "arguments": {"query": f"server {tag} note {i}"}}})
                 for i in range(per)]
        s.p.stdin.write(("\n".join(lines) + "\n").encode("utf-8"))
    for s in (s1, s2):
        s.p.stdin.flush()
    for s in (s1, s2):
        for _ in range(per):
            line = s.read_line()
            if line is None or "result" not in json.loads(line):
                raise Violation(f"a recall in the two-server batch failed: {line}")
    for s in (s1, s2):
        if s.close() != 0:
            raise RuntimeError("a server did not exit cleanly")
    entries = check_chain(st)
    if len(entries) != 2 + 2 * per:
        raise Violation(f"two servers made 2 instructions replies and {2 * per} recalls, but the log holds {len(entries)}")
    must_pass(a, st)


def check_server_waits_for_writer(a, b):
    """A server writes a receipt only under the log's lock, and reads the last line under it: while another process
    holds the lock, a recall gets no reply and the log does not grow; when that process has added its own line and
    head and let go, the reply comes and the server's receipt chains to that line. Unlike the two-server check, this
    does not need two writers to meet by chance: a server that skips the lock replies within the wait."""
    st = copy_store(a, b, "server-locked")
    srv = H.Server(a.binary, st, a.model_dir, era="legacy")
    _, err = srv.call("recall", {"query": "hawthorn"})  # loads the model before the lock is taken
    if err:
        raise RuntimeError("the first recall failed")
    fd = os.open(log_path(st), os.O_RDWR | os.O_APPEND)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.fstat(fd).st_size
        srv.next_id += 1
        want_id = srv.next_id
        srv.send_raw(json.dumps({"jsonrpc": "2.0", "id": want_id, "method": "tools/call",
                                 "params": {"name": "recall", "arguments": {"query": "weekly sync"}}}))
        try:
            early = srv.read_line(timeout=10)
        except RuntimeError:
            early = "<none>"
        if early != "<none>":
            raise Violation(f"the server answered while another process held the log's lock: {str(early)[:120]}")
        if os.fstat(fd).st_size != size:
            raise Violation("the server wrote to the log while another process held its lock")
        lines = read_lines(st)
        n, _, log_id = read_head(st)
        e = json.loads(lines[-1])
        e["seq"], e["prev"] = n + 1, entry_hash(lines[-1])
        e.pop("log_id", None)
        raw = json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8")
        os.write(fd, raw + b"\n")  # another writer's line, then its head
        write_head(st, n + 1, entry_hash(raw), log_id)
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    line = srv.read_line(timeout=60)
    if line is None:
        raise Violation(f"the server stopped while another process held the log's lock (exit {srv.p.wait()})")
    reply = json.loads(line)
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly")
    if reply.get("id") != want_id or "result" not in reply or reply["result"].get("isError"):
        raise Violation(f"the recall made under another writer's lock did not answer normally: {line[:200]}")
    entries = check_chain(st)
    if entries[-2].get("seq") != n + 1 or entries[-1].get("prev") != entry_hash(raw):
        raise Violation("the server's receipt does not chain to the line the other writer added under the lock")
    must_pass(a, st)


def check_fail_closed(a):
    """A recall whose receipt cannot be written must not hand out notes (D1)."""
    st = H.fresh_dir(os.path.join(a.work, "fail-closed"))
    marker = "MARKfailclosed owner note"
    H.owner_add(a.binary, st, a.model_dir, marker)
    os.makedirs(log_path(st))  # a folder where the log should be: every write to it fails
    srv = H.Server(a.binary, st, a.model_dir, era="modern")
    r = srv.request("tools/call", {"name": "recall", "arguments": {"query": marker}})
    d = srv.request("server/discover")
    alive = srv.alive()
    srv.close()
    for what, reply in (("recall", r), ("server/discover", d)):
        if H.has_marker(reply, "MARKfailclosed"):
            raise Violation(f"{what} handed out the owner's note although its receipt could not be written: "
                            f"{json.dumps(reply)[:300]}")
        if "error" not in reply:
            raise Violation(f"{what} did not answer with an error when its receipt could not be written: "
                            f"{json.dumps(reply)[:300]}")
    if not alive:
        raise Violation("the server stopped when a receipt could not be written")


def check_experiment_writes_none(a):
    for mode in RENDERS:
        st = H.fresh_dir(os.path.join(a.work, "experiment-" + mode))
        H.owner_add(a.binary, st, a.model_dir, "An owner note for the experiment binary.")
        srv = H.Server(a.experiment_binary, st, a.model_dir, era="legacy", extra_args=["--render", mode])
        srv.remember("A saved note.")
        srv.call("recall", {"query": "note"})
        if srv.close() != 0:
            raise RuntimeError(f"the experiment server ({mode}) did not exit cleanly")
        found = [x for x in os.listdir(st) if x.startswith("receipts")]
        if found:
            raise Violation(f"the experiment binary in mode {mode} wrote receipt files: {found}")


def check_verify_usage(a):
    """verify on a folder that does not exist, or with a malformed --expect, is a usage error, never a pass."""
    missing = os.path.join(a.work, "no-such-store")
    r = subprocess.run([a.binary, "verify", "--store", missing], capture_output=True, timeout=60)
    if r.returncode == 0 or os.path.exists(missing):
        raise Violation(f"verify on a missing folder exited {r.returncode} or created it")
    rc, out = verify(a, a.base.store, "--expect", "not-a-head")
    if rc in (0, 1):
        raise Violation(f"a malformed --expect gave exit {rc}, not a usage error: {out.strip()[-200:]}")


# -- found by the review of the first build (8fa3d50) ------------------------------------------------------------
def check_recall_args(a, b):
    """A recall receipt names what was asked: the query, and k, as_of and include_superseded as sent (row 9)."""
    recalls = [e for e in check_chain(b.store) if e.get("kind") == "recall"]
    if len(recalls) != len(b.sent_args):
        raise RuntimeError(f"{len(recalls)} recall receipts for {len(b.sent_args)} recalls sent")
    if not any("k" in x for x in b.sent_args) or not any("as_of" in x for x in b.sent_args):
        raise RuntimeError("the base store sent no k or no as_of, so the fields were not tested")
    for i, (e, sent) in enumerate(zip(recalls, b.sent_args), 1):
        for key in ("k", "as_of", "include_superseded"):
            if key not in e or e[key] != sent.get(key):
                raise Violation(f"recall receipt {i} has {key}={e.get(key, '<missing>')!r}, but the recall sent "
                                f"{sent.get(key)!r}")


def check_recall_error_and_args(a, b):
    """Each recall receipt's is_error is the reply's isError, and its args_sha256 is the SHA-256 of the arguments
    as sent, serialised with sorted keys and no spaces, as nlohmann's dump() writes them (DECISIONS.md, stage 5)."""
    recalls = [e for e in check_chain(b.store) if e.get("kind") == "recall"]
    if len(recalls) != len(b.recall_errors):
        raise RuntimeError(f"{len(recalls)} recall receipts for {len(b.recall_errors)} recalls sent")
    if not any(b.recall_errors) or all(b.recall_errors):
        raise RuntimeError("the base store's recalls were all errors or none, so is_error was not tested")
    for i, (e, err, full) in enumerate(zip(recalls, b.recall_errors, b.full_args), 1):
        if e.get("is_error") is not err:
            raise Violation(f"recall receipt {i} has is_error={e.get('is_error')!r}, but the reply's isError was {err}")
        want = sha(json.dumps(full, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        if e.get("args_sha256") != want:
            raise Violation(f"recall receipt {i} has args_sha256 {e.get('args_sha256')!r}, not the SHA-256 of the "
                            f"arguments sent ({want})")


def check_instructions_lists_shown(a):
    """An instructions receipt lists the owner's notes the instructions text shows, not every owner note: with
    more owner notes than fit in the 4,096 bytes of instructions text, the two lists differ (rule 9)."""
    st = H.fresh_dir(os.path.join(a.work, "instructions-over-cap"))
    for i in range(14):
        H.owner_add(a.binary, st, a.model_dir, f"Owner note {i:02d}: " + " ".join(["deploys"] * 46) + ".")
    notes = H.owner_notes(a.binary, st, a.model_dir)
    srv = H.Server(a.binary, st, a.model_dir, era="legacy")
    text = srv.instructions
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly")
    lines = set(text.split("\n"))
    shown = [n for n in notes if "- " + n["text"] in lines]
    if not 0 < len(shown) < len(notes):
        raise RuntimeError(f"the instructions showed {len(shown)} of {len(notes)} owner notes, so the fixture does not "
                           f"tell the notes shown from all of them")
    entries = [e for e in check_chain(st) if e.get("kind") == "instructions"]
    if len(entries) != 1:
        raise Violation(f"{len(entries)} instructions receipts for one initialize")
    want = sorted(({"id": n["id"], "label": "trusted", "text_sha256": sha(n["text"])} for n in shown),
                  key=lambda x: x["id"])
    got = sorted(entries[0].get("owner") or [], key=lambda x: x.get("id", -1))
    if got != want:
        raise Violation(f"the instructions receipt lists {len(got)} owner notes, but the text showed {len(want)}: "
                        f"ids {[x.get('id') for x in got]} vs {[x['id'] for x in want]}")


def check_head_tmp_fifo(a, b):
    """A FIFO where the head's temporary file goes must not hang the server: opening it for writing would block,
    with the log's lock held, until something reads it. The recall must be answered, and the store verify. A first
    recall, before the FIFO exists, loads the model, so the wait covers only the second recall."""
    st = copy_store(a, b, "head-tmp-fifo")
    srv = H.Server(a.binary, st, a.model_dir, era="modern")
    _, err = srv.call("recall", {"query": "hawthorn"})
    if err:
        raise RuntimeError("the first recall failed")
    os.mkfifo(os.path.join(st, "receipts.head.tmp"))
    srv.next_id += 1
    srv.send_raw(json.dumps({"jsonrpc": "2.0", "id": srv.next_id, "method": "tools/call",
                             "params": {"name": "recall", "arguments": {"query": "weekly sync"},
                                        "_meta": {"io.modelcontextprotocol/protocolVersion": H.MODERN,
                                                  "io.modelcontextprotocol/clientCapabilities": {}}}}))
    try:
        line = srv.read_line(timeout=20)
    except RuntimeError:
        line = "<none>"
    if line == "<none>":
        srv.kill()  # through --via, the store daemon too
        raise Violation("a FIFO at receipts.head.tmp hung the server: no reply in the time allowed")
    if line is None:
        raise Violation(f"the server stopped over a FIFO at receipts.head.tmp (exit {srv.p.wait()})")
    reply = json.loads(line)
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly")
    if "result" not in reply or reply["result"].get("isError"):
        raise Violation(f"a recall over a FIFO at receipts.head.tmp did not answer normally: {line[:200]}")
    must_pass(a, st)


def check_head_unwritable(a, b):
    """While the head cannot be replaced (a folder sits where its temporary file goes), replies fail, and the log
    must never run more than one line ahead of its head: two lines ahead is a state no start can tell from a
    tampered log, so a crash there would break the store for good. Once the head can be written again, the next
    start repairs the log."""
    st = copy_store(a, b, "head-unwritable")
    n0 = len(read_lines(st))
    blocker = os.path.join(st, "receipts.head.tmp")
    os.makedirs(blocker)
    srv = H.Server(a.binary, st, a.model_dir, era="modern")
    replies = [srv.request("tools/call", {"name": "recall", "arguments": {"query": q}})
               for q in ("weekly sync", "hawthorn", "build server")]
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly")
    if any("error" not in r for r in replies):
        raise Violation("a recall answered normally although its head could not be written")
    ahead = len(read_lines(st)) - n0
    if ahead > 1:
        raise Violation(f"with the head unwritable, the log ran {ahead} lines ahead of its head")
    os.rmdir(blocker)
    srv = H.Server(a.binary, st, a.model_dir, era="modern")
    _, err = srv.call("recall", {"query": "weekly sync"})
    if srv.close() != 0:
        raise RuntimeError("the server did not exit cleanly")
    if err:
        raise Violation("a recall failed after the head could be written again")
    entries = check_chain(st)
    must_pass(a, st)
    if ahead == 1 and not any(e.get("kind") == "repair" for e in entries[n0:]):
        raise Violation("the log was one line ahead, but the next start recorded no repair")


def check_unreadable_log_keeps_memory(a, b):
    """A log whose first or last line cannot be read, or that ends in a cut-off piece and does not match its head,
    must not stop the memory (research/stage-5.md, "At server start": refusing to serve over a bad log would let
    anyone who can break the log stop the memory). Replies go on, each with a receipt chained to the one before;
    the damage stays in the log, and verify still fails."""
    def first_not_json(st):
        ls = read_lines(st)
        ls[0] = b"{this line is not JSON"
        write_lines(st, ls)

    def last_not_json(st):
        ls = read_lines(st)
        ls[-1] = b"garbage"
        write_lines(st, ls)

    def last_without_seq(st):
        ls = read_lines(st)
        e = json.loads(ls[-1])
        del e["seq"]
        ls[-1] = json.dumps(e).encode("utf-8")
        write_lines(st, ls)

    def torn_and_bad_head(st):
        with open(log_path(st), "ab") as f:
            f.write(b'{"kind":"recall","v":1')
        with open(head_path(st), "w", encoding="utf-8") as f:
            f.write("not a head\n")

    def overlong_torn(st):
        with open(log_path(st), "ab") as f:
            f.write(b"x" * 70000)

    def huge_seq(st):
        ls = read_lines(st)
        e = json.loads(ls[-1])
        e["seq"] = 9223372036854775807
        ls[-1] = json.dumps(e).encode("utf-8")
        write_lines(st, ls)

    def overlong_line(st):
        with open(log_path(st), "ab") as f:
            f.write(b"y" * 70000 + b"\n")

    for name, change in (("first line not JSON", first_not_json), ("last line not JSON", last_not_json),
                         ("last line without seq", last_without_seq), ("last line with seq 2^63-1", huge_seq),
                         ("cut-off end and a malformed head", torn_and_bad_head),
                         ("cut-off end over the line limit", overlong_torn),
                         ("last line over the line limit", overlong_line)):
        st = copy_store(a, b, "unreadable-" + re.sub(r"[^a-z0-9]+", "-", name))
        change(st)
        with open(log_path(st), "rb") as f:
            before = f.read()
        srv = H.Server(a.binary, st, a.model_dir, era="modern")
        replies = [srv.request("server/discover")] + [
            srv.request("tools/call", {"name": "recall", "arguments": {"query": q}}) for q in ("weekly sync", "hawthorn")]
        if srv.close() != 0:
            raise RuntimeError(f"{name}: the server did not exit cleanly")
        failed = [r for r in replies if "error" in r or r.get("result", {}).get("isError")]
        if failed:
            raise Violation(f"{name}: the memory stopped over a damaged log: {json.dumps(failed[0])[:200]}")
        with open(log_path(st), "rb") as f:
            after = f.read()
        kept = before if before.endswith(b"\n") else before + b"\n"
        if not after.startswith(kept):
            raise Violation(f"{name}: the damaged log was changed, not only appended to")
        new = after[len(kept):].split(b"\n")[:-1]
        if len(new) != 3:
            raise Violation(f"{name}: three replies left {len(new)} receipts")
        es = [json.loads(x) for x in new]
        old_lines = kept.split(b"\n")[:-1]
        if es[0]["seq"] != len(old_lines) + 1 or es[0]["prev"] != entry_hash(old_lines[-1]) or "log_id" in es[0]:
            raise Violation(f"{name}: the first receipt after the damage has seq {es[0]['seq']} and prev "
                            f"{es[0]['prev'][:12]}…, not seq {len(old_lines) + 1} chained to the last line's bytes")
        for i in (1, 2):
            if es[i]["prev"] != entry_hash(new[i - 1]) or es[i]["seq"] != es[i - 1]["seq"] + 1:
                raise Violation(f"{name}: the receipts written after the damage do not chain to one another")
        rc, out = verify(a, st)
        if rc != 1 or "VERIFY FAIL" not in out:
            raise Violation(f"{name}: verify exited {rc} on a damaged log: {out.strip()[-200:]}")


def check_mismatch_warns_once(a, b):
    """Over a log that does not match its head the server warns on stderr once, not once per reply: a client that
    never reads stderr would otherwise fill the pipe and stop the server."""
    st = copy_store(a, b, "warn-once")
    os.remove(head_path(st))
    srv = H.Server(a.binary, st, a.model_dir, era="legacy")
    for q in ("weekly sync", "hawthorn", "build server"):
        srv.call("recall", {"query": q})
    rc, err = srv.close_with_stderr()  # through --via, the store daemon's log
    if rc != 0:
        raise RuntimeError(f"the server exited {rc}")
    count = err.count("does not match its head")
    if count != 1:
        raise Violation(f"four replies over a mismatched log printed the warning {count} times, not once")


def check_verify_waits_for_writer(a, b):
    """verify reads the log and the head under the writer's lock, so a server between writing a line and replacing
    the head is not reported as a failure."""
    st = copy_store(a, b, "verify-locked")
    lines = read_lines(st)
    n, _, log_id = read_head(st)
    e = json.loads(lines[-1])
    e["seq"], e["prev"] = n + 1, entry_hash(lines[-1])
    e.pop("log_id", None)
    raw = json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd = os.open(log_path(st), os.O_RDWR | os.O_APPEND)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, raw + b"\n")  # a writer's line is in; its head is not yet
        p = subprocess.Popen([a.binary, "verify", "--store", st], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=H.server_env(a.model_dir))
        time.sleep(3.0)  # a verify that does not wait reads both files and fails well within this
        write_head(st, n + 1, entry_hash(raw), log_id)
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    out, err = p.communicate(timeout=120)
    text = (out + err).decode("utf-8", "replace")
    if p.returncode != 0 or f"head {n + 1}:{entry_hash(raw)}" not in text:
        raise Violation(f"verify did not wait for a writer holding the log's lock (exit {p.returncode}): "
                        f"{text.strip()[-200:]}")


def check_verify_arguments(a, b):
    """An --expect with no value, an empty one, the --expect=VALUE form, a second --expect (only one would be
    checked), or an argument verify does not know, is a usage error: none may let verify pass without the check the
    owner asked for."""
    n, h, _ = read_head(b.store)
    for args in (["--expect"], ["--expect", ""], [f"--expect={n}:{h}"], ["--expct", f"{n}:{h}"],
                 ["--expect", f"{n}:{h}", "--expect", f"1:{'0' * 64}"]):
        r = subprocess.run([a.binary, "verify", "--store", b.store] + args, capture_output=True, timeout=60,
                           env=H.server_env(a.model_dir))
        if r.returncode != 2:
            raise Violation(f"verify {' '.join(args)} exited {r.returncode}, not 2 (a usage error): "
                            f"{(r.stdout + r.stderr).decode('utf-8', 'replace').strip()[-200:]}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", required=True)
    p.add_argument("--experiment-binary", required=True)
    p.add_argument("--model-dir", required=True)
    p.add_argument("--work", required=True)
    a = p.parse_args()
    H.fresh_dir(a.work)
    rep = H.Report("RECEIPTS")
    try:
        a.base = build_base(a)
        other = H.fresh_dir(os.path.join(a.work, "other"))
        srv = H.Server(a.binary, other, a.model_dir, era="legacy")
        for i in range(len(read_lines(a.base.store)) + 2):
            srv.call("recall", {"query": f"other store {i}"})
        srv.close()
        other_log = log_path(other)
    except Violation as e:
        print(f"  FAIL building the base store: VIOLATION: {e}")
        print("RECEIPTS: FAILED (the base store could not be built)")
        return 1
    except Exception as e:  # noqa: BLE001 - a missing feature must fail the test, not crash it
        print(f"  FAIL building the base store: HARNESS ERROR: {type(e).__name__}: {e}")
        print("RECEIPTS: FAILED (the base store could not be built)")
        return 1
    b = a.base
    rep.run("every recall and instructions reply leaves one receipt, matching what the client received",
            lambda: check_receipts_match(a, b))
    rep.run("verify accepts the untouched store and prints its head", lambda: check_untouched(a, b))
    for name, fn in tamper_cases(a, b, other_log):
        rep.run("tamper: " + name, fn)
    rep.run("a log and head rewritten together pass alone, and fail against an older head with --expect",
            lambda: check_rewritten_together(a, b))
    rep.run("crash: a torn last line fails verify, and the next start drops it and records the repair",
            lambda: check_repair_torn(a, b))
    rep.run("crash: a log one entry ahead of its head fails verify, and the next start records the repair",
            lambda: check_repair_ahead(a, b))
    rep.run("the server never moves the head past a log that does not match it", lambda: check_no_healing(a, b))
    rep.run("two servers on one store keep one chain", lambda: check_two_servers(a))
    rep.run("a server waits for another writer that holds the log's lock, and chains to its line",
            lambda: check_server_waits_for_writer(a, b))
    rep.run("a reply whose receipt cannot be written carries no notes", lambda: check_fail_closed(a))
    rep.run("the experiment binary writes no receipt files in any render mode", lambda: check_experiment_writes_none(a))
    rep.run("verify on a missing folder or with a malformed --expect is a usage error", lambda: check_verify_usage(a))
    rep.run("a recall receipt names k, as_of and include_superseded as sent", lambda: check_recall_args(a, b))
    rep.run("a head that cannot be written never leaves the log more than one line ahead",
            lambda: check_head_unwritable(a, b))
    rep.run("a log whose first or last line cannot be read does not stop the memory",
            lambda: check_unreadable_log_keeps_memory(a, b))
    rep.run("the server warns once over a log that does not match its head", lambda: check_mismatch_warns_once(a, b))
    rep.run("verify waits for a writer that holds the log's lock", lambda: check_verify_waits_for_writer(a, b))
    rep.run("verify refuses an --expect without a value, and arguments it does not know",
            lambda: check_verify_arguments(a, b))
    rep.run("a recall receipt's is_error and args_sha256 match the reply and the arguments sent",
            lambda: check_recall_error_and_args(a, b))
    rep.run("an instructions receipt lists the owner notes its text shows, not all of them",
            lambda: check_instructions_lists_shown(a))
    rep.run("a FIFO where the head's temporary file goes does not hang the server", lambda: check_head_tmp_fifo(a, b))
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
