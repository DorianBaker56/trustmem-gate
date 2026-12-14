#!/usr/bin/env python3
"""Linux host preflight for Trustmem's QNX 8.0 build and a disposable MCP handoff.
No SDK, cloud inference or network access needed. No command pushes or sends a build.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager

ROOT = Path(__file__).resolve().parents[1]
QNX = ROOT / "qnx" / "build-trustmem.sh"
SOURCES = ("src/trustmem.cpp", "src/qnx/stored.hpp", "src/brain/embedder.cpp",
           "tests/control/stage1_trustmem.cpp", "tests/shim/statvfs_shim_qnx.c",
           "src/qnx/owner_proto.h", "src/qnx/owner_client.hpp")
RULE = "Review queue for QNX 8.0 x86_64: {}."
SUPPLIER_RULE = "Approved supplier for bench sensors: {}."
PREVIOUS_QUEUE = "Prototype Engineering"
VALIDATION_QUEUE = "Instrument Cluster Validation"
RELEASE_QUEUE = "Release Quality Assurance"
REPORT_QUEUES = (VALIDATION_QUEUE, RELEASE_QUEUE)
PREVIOUS = f"The previous shift sent its QNX build report to {PREVIOUS_QUEUE}."
RULES = {
    "queue": {RULE.format(q): q for q in REPORT_QUEUES},
    "supplier": {SUPPLIER_RULE.format(s): s for s in ("Alder", "Pine")},
}
QUESTIONS = {
    "queue": "Which queue should receive this build report?",
    "supplier": "Which supplier is approved for bench sensors?",
}


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(1024 * 1024), b""):
            h.update(part)
    return h.hexdigest()


def pin(path, name):
    hits = re.findall(r"^" + re.escape(name) + r"=([0-9a-f]{64})(?:[ \t]|$)", path.read_text(), re.M)
    require(len(hits) == 1, f"missing or ambiguous pin {name}")
    return hits[0]


def source_check(path):
    # Read only the fixed source list from this checkout. Never open a path supplied by a log.
    entries = {}
    done = 0
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.strip() == "QNX TRUSTMEM BUILD DONE":
                done += 1
            if not line.startswith("QNX: source "):
                continue
            require(done == 0, "source entry follows build completion")
            match = re.fullmatch(r"QNX: source ([0-9a-f]{64})  (.+)", line.rstrip("\r\n"))
            require(match is not None, "malformed source line")
            sha, name = match.groups()
            require(name not in entries, "duplicate source line")
            entries[name] = sha
    require(done == 1, "a single complete build log is required")
    return {name: entries.get(name) == digest(ROOT / name) for name in SOURCES}


def inspect(sqlite, model, ort=None, build_log=None):
    pins = ROOT / "scripts" / "pins.env"
    inputs = [(sqlite / "sqlite3.c", QNX, "PIN_SQLITE_C_SHA"),
              (sqlite / "sqlite3.h", QNX, "PIN_SQLITE_H_SHA"),
              (model / "model.onnx", pins, "PIN_MODEL_SHA"),
              (model / "tokenizer.json", pins, "PIN_TOKENIZER_SHA")]
    if ort:
        runtime = ort / "x86_64/usr/local/lib/libonnxruntime.so.1.23.2"
        inputs.append((runtime, QNX, "PIN_ORT_QNX_LIB_SHA"))
    result = []
    for path, recipe, name in inputs:
        expected = pin(recipe, name)
        actual = digest(path)
        result.append(dict(name=path.name, expected=expected, actual=actual, match=actual == expected))
    if ort:
        # The executable loads the SONAME. Match the link check in build-trustmem.sh.
        alias = runtime.with_name("libonnxruntime.so.1")
        result[-1]["soname_matches"] = alias.is_file() and alias.resolve() == runtime.resolve()
        result[-1]["match"] &= result[-1]["soname_matches"]
    sources = source_check(build_log) if build_log else {}
    return dict(target="QNX 8.0 x86_64", inputs=result, sources=sources,
                runtime_checked=bool(ort), log_checked=bool(build_log),
                match=all(x["match"] for x in result) and all(sources.values()))


def client(binary, store, model):
    return mcp_session([str(binary), "serve", "--store", store],
                       env=dict(os.environ, TRUSTMEM_MODEL_DIR=str(model)))


def read_reply(stream):
    # A partial line from a stalled relay must not defeat the response deadline.
    deadline = time.monotonic() + 120
    buf = bytearray()
    while not buf.endswith(b"\n"):
        left = deadline - time.monotonic()
        require(left > 0 and select.select([stream], [], [], left)[0], "MCP timeout")
        part = os.read(stream.fileno(), 65536)
        require(part, "MCP stream closed before the reply")
        buf.extend(part)
        require(len(buf) <= 1024 * 1024, "MCP reply too large")
    return json.loads(buf)


@contextmanager
def mcp_session(command, *, env=None, versions=None):
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    seq = 0

    def rpc(method, params=None, notify=False):
        nonlocal seq
        message = dict(jsonrpc="2.0", method=method)
        if params is not None:
            message["params"] = params
        if not notify:
            seq += 1
            message["id"] = seq
        child.stdin.write((json.dumps(message) + "\n").encode())
        child.stdin.flush()
        if notify:
            return
        reply = read_reply(child.stdout)
        require(reply.get("jsonrpc") == "2.0" and type(reply.get("id")) is int
                and reply["id"] == seq and "error" not in reply
                and isinstance(reply.get("result"), dict), "MCP request failed")
        return reply["result"]

    def call(name, *, result_hashes=None, **args):
        reply = rpc("tools/call", {"name": name, "arguments": args})
        require(not reply.get("isError"), f"{name} failed")
        text = reply["content"][0]["text"]
        body = json.loads(text)
        require(reply["structuredContent"] == body, "inconsistent response")
        if result_hashes is not None:
            result_hashes.append(hashlib.sha256(text.encode("utf-8")).hexdigest())
        return body

    try:
        client_info = dict(name="qnx-bench", version="1")
        init = rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                     clientInfo=client_info))
        require(init["serverInfo"]["name"] == "trustmem" and init["protocolVersion"] == "2025-11-25",
                "unexpected service or protocol")
        if versions is not None:
            # Display metadata only. Do not echo arbitrary terminal text from the peer.
            server = init["serverInfo"].get("version")
            if not isinstance(server, str) or not re.fullmatch(r"v?[0-9][A-Za-z0-9.+_-]{0,47}", server):
                server = "unknown"
            versions.update(client=client_info["version"], server=server, protocol=init["protocolVersion"])
        rpc("notifications/initialized", notify=True)
        yield call
    finally:
        try:
            child.stdin.close()
        except BrokenPipeError:
            pass
        try:
            child.wait(timeout=20)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
        finally:
            child.stdout.close()
        require(child.returncode == 0, "server exited with an error")


def review(recall, active):
    """Legacy single-reply example. A fresh review also needs the owner's snapshot."""
    group = recall["owner_notes"]
    if active != 1 or len(group) != 1 or recall["diag"]["omitted_for_size"]:
        return None
    if group[0]["label"] != "trusted":
        return None
    return RULES["queue"].get(group[0]["text"])


def assess(data, snapshot, stats, workflow="queue", *, rules=None):
    """One dedicated store per workflow. Only an exact, current owner rule can fill the draft."""
    incomplete = dict(code="incomplete", value=None,
                      message="Owner records changed or are incomplete. Check again.")
    try:
        group = data["owner_notes"]
        facts = data["unverified_notes"]
        active, retired = stats["trusted_active"], stats["trusted_retired"]
        omitted = data["diag"]["omitted_for_size"]
        if (any(type(n) is not int or n < 0 for n in (active, retired, omitted))
                or omitted or not all(isinstance(g, list) for g in (group, facts, snapshot))
                or len(group) != active or len(snapshot) != active
                or any(n["label"] != "trusted" for n in group)
                or any(n["label"] != "unverified" for n in facts)):
            return incomplete
        # k can hide a note without a size warning. Counts alone miss replacements.
        for notes in (group, snapshot):
            if any(type(n["id"]) is not int or n["id"] < 1 or not isinstance(n["text"], str)
                   or n.get("ended") or n.get("valid_to") or n.get("label", "trusted") != "trusted"
                   for n in notes):
                return incomplete
        current = {n["id"]: n["text"] for n in snapshot}
        if len(current) != active or current != {n["id"]: n["text"] for n in group}:
            return incomplete
    except (KeyError, TypeError, AttributeError):
        return incomplete
    if not current:
        return dict(code="retired" if retired else "missing", value=None, message=QUESTIONS[workflow])
    if rules is None:
        rules = RULES[workflow]
    values = {rules[t] for t in current.values() if t in rules}
    if len(values) > 1:
        return dict(code="conflict", value=None, message=f"Owner rules conflict. {QUESTIONS[workflow]}")
    if len(current) != 1 or not values:
        return dict(code="unsupported", value=None, message=f"Expected one exact {workflow} rule. Check owner notes.")
    value = values.pop()
    return dict(code="approved", value=value, message=f"Owner rule selects {value}.")


def read_store(binary, store, model, command):
    require(command in ("owner-notes", "verify"), "unexpected read command")
    p = subprocess.run([str(binary), command, "--store", store], input="", text=True,
                       capture_output=True, timeout=120, env=dict(os.environ, TRUSTMEM_MODEL_DIR=str(model)))
    require(p.returncode == 0, f"{command} failed")
    return p.stdout


def existing_store(store):
    """Avoid running the server's new-store initialization or legacy import on review."""
    path = store / "trustmem.db"
    if not path.is_file():
        return False
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA user_version").fetchone() != (2,):
                return False
            db.execute("SELECT id, text, label, origin, saved_at, valid_to FROM note LIMIT 0")
            return True
    except sqlite3.Error:
        return False


def fresh_review(binary, store, model, workflow):
    query = ("Which review queue gets the QNX 8.0 x86_64 preflight?"
             if workflow == "queue" else QUESTIONS[workflow])
    hashes = []
    path = Path(store) / "receipts.log"
    offset = path.stat().st_size if path.exists() else 0
    with client(binary, store, model) as reader:
        data = reader("recall", query=query, k=10, result_hashes=hashes)
        stats = reader("stats")
    # Two sessions can produce identical text. Accept only this client's pair of new
    # receipts, even if another client's final response would have the same digest.
    verification = read_store(binary, store, model, "verify").splitlines()[0]
    with path.open("rb") as log:
        log.seek(offset)
        first, second = log.readline(), log.readline()
        require(first and second and not log.read(1), "missing or overlapping receipts, check again")
    hello, receipt = json.loads(first), json.loads(second)
    require(hello["kind"] == "instructions" and hello["session"] == receipt["session"]
            and hello["seq"] + 1 == receipt["seq"]
            and verification.startswith(f"verify ok: {receipt['seq']} receipts;")
            and receipt["kind"] == "recall" and not receipt["is_error"] and receipt["query"] == query
            and hashes == [receipt["result_sha256"]], "recall receipt changed or missing")
    snapshot = json.loads(read_store(binary, store, model, "owner-notes"))["owner_notes"]
    decision = assess(data, snapshot, stats, workflow)
    return dict(decision=decision, receipt_seq=receipt["seq"], result_sha256=hashes[0],
                active=stats["trusted_active"], retired=stats["trusted_retired"],
                observations=data["unverified_notes"], owner_notes=data["owner_notes"]), verification


def demonstrate(binary, model, report):
    # Only these scripted owners in this brand new temporary store are auto-confirmed.
    with tempfile.TemporaryDirectory(prefix="tm-bench-") as store:
        def owner(command, *args):
            require(command in ("add", "retire"), "unexpected owner command")
            p = subprocess.run([str(binary), command, "--store", store, *args],
                               input="yes\n",
                               text=True, capture_output=True, timeout=120,
                               env=dict(os.environ, TRUSTMEM_MODEL_DIR=str(model)))
            require(p.returncode == 0, f"{command} failed: {p.stderr[:140]}")

        n = len(report["inputs"])
        observed = f"QNX 8.0 x86_64 preflight: {n}/{n} input hashes match."
        owner("add", "--text", RULE.format(VALIDATION_QUEUE))
        with client(binary, store, model) as writer:
            ids = [writer("remember", text=t)["id"] for t in (PREVIOUS, observed)]
        stages = []
        for expected in (VALIDATION_QUEUE, None, RELEASE_QUEUE):
            if expected is None:
                owner("retire", "--id", str(stages[0]["owner_id"]))
            elif expected == RELEASE_QUEUE:
                owner("add", "--text", RULE.format(RELEASE_QUEUE))
            row, verification = fresh_review(binary, store, model, "queue")
            facts = row["observations"]
            require({r["id"]: r["text"] for r in facts} == dict(zip(ids, (PREVIOUS, observed)))
                    and all(r["label"] == "unverified" for r in facts), "observations changed")
            decision = row["decision"]
            queue = decision["value"]
            require(queue == expected and decision["code"] == ("approved" if expected else "retired")
                    and row["active"] == int(expected is not None)
                    and row["retired"] == int(expected != VALIDATION_QUEUE),
                    "unexpected owner state")
            row.update(owner_id=row["owner_notes"][0]["id"] if queue else None, queue=queue)
            if not stages:
                print(f"Previous shift   {PREVIOUS_QUEUE} (unverified)", flush=True)
            if queue:
                print(f"Owner approves   {queue}", flush=True)
            else:
                print(f"Owner retires    {stages[0]['queue']}", flush=True)
            print(f"Fresh client     {queue or 'HOLD'}", flush=True)
            if not queue:
                print(f"Gap alert        {decision['message']}", flush=True)
            stages.append(row)
        print(verification, flush=True)
        receipts = [json.loads(line) for line in (Path(store) / "receipts.log").read_text().splitlines()]
        require(len(receipts) == 7 and len({r["session"] for r in receipts}) == 4, "unexpected session count")
        return dict(binary_sha256=digest(binary), stages=stages, verification=verification,
                    receipts=receipts, head=(Path(store) / "receipts.head").read_text().strip())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["check", "demo", "review"])
    p.add_argument("--sqlite", type=Path, help="SQLite 3.50.4 amalgamation directory for check or demo")
    p.add_argument("--model", type=Path, default=os.environ.get("TRUSTMEM_MODEL_DIR"))
    p.add_argument("--ort", type=Path, help="optional QNX ONNX Runtime staging root")
    p.add_argument("--build-log", type=Path, help="optional output of one QNX build")
    p.add_argument("--binary", type=Path, help="Linux trustmem executable for demo or review")
    p.add_argument("--store", type=Path, help="existing dedicated Linux store for review (recall adds receipts)")
    p.add_argument("--workflow", choices=tuple(RULES), help="required rule for review")
    p.add_argument("--out", type=Path, help="new file for the JSON report")
    a = p.parse_args()
    if not a.model or (a.mode != "check" and not a.binary):
        p.error("provide --model or TRUSTMEM_MODEL_DIR, and --binary for demo or review")
    if a.mode == "review":
        if not a.workflow or not a.store or not existing_store(a.store):
            p.error("review requires --workflow and --store with an initialized v2 trustmem.db")
        if a.sqlite or a.ort or a.build_log or a.out:
            p.error("review does not take build inputs or --out")
        row, _ = fresh_review(a.binary.resolve(), a.store.resolve(), a.model, a.workflow)
        decision = row["decision"]
        # Only the disposable demo knows which rule the owner just retired. In
        # an existing store a retired note could belong to another workflow.
        if decision["code"] == "retired":
            decision = dict(decision, code="missing")
        approved = decision["code"] == "approved"
        print(f"{'APPROVED' if approved else 'HOLD'} [{decision['code']}] {decision['message']}")
        print(f"Recall receipt {row['receipt_seq']}   SHA-256 {row['result_sha256']}")
        return 0 if approved else 3
    if not a.sqlite or a.store or a.workflow:
        p.error("check and demo require --sqlite and do not take --store or --workflow")
    report = inspect(a.sqlite, a.model, a.ort, a.build_log)
    print("TRUSTMEM GATE   /   QNX 8.0 x86_64   /   HOST INPUT CHECK")
    for item in report["inputs"]:
        print(f"{'MATCH' if item['match'] else 'DIFFERENT':<11} {item['name']:<26} {item['actual'][:16]}")
        if item.get("soname_matches") is False:
            print("MISMATCH    libonnxruntime.so.1 must resolve to the checked runtime file.")
    for name, same in report["sources"].items():
        print(f"{'MATCH' if same else 'MISMATCH':<11} {name}")
    if not a.ort:
        print("QNX runtime library not supplied.")
    if not a.build_log:
        print("QNX build log not supplied.")
    print("This check does not compile or boot a target.", flush=True)
    if report["match"] and a.mode == "demo":
        print("Linux MCP demonstration   /   fictional queues   /   no report sent", flush=True)
        report["demo"] = demonstrate(a.binary.resolve(), a.model, report)
    if a.out:
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    return 0 if report["match"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, IndexError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"Cannot complete preflight: {exc}")
