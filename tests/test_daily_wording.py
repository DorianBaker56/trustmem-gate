#!/usr/bin/env python3
"""The shipped binary serves the tested wording, and the experiment's renders did not move (DECISIONS.md,
2026-11-20, "The shipped binary serves labelled-v2").

Stage 4 passed with labelled-v2 (the cost side in 4c, the attack side in 4d); the first wording failed the cost
bar in 4b. So the binary people use must show exactly what labelled-v2 showed, and the experiment binary, whose
renders the stage 4 results stand on, must show exactly what it showed before the change.

    test_daily_wording.py --binary B --experiment-binary E --model-dir M --work DIR --golden FILE
    test_daily_wording.py ... --record FILE --recorded-from TEXT     write FILE from these binaries instead

Checks:
1. The shipped server's replies are labelled-v2's, byte for byte: the same requests on copies of one store, in
   both protocol eras, on a small store and on one whose owner notes overflow the instructions text.
2. Every render of the experiment binary gives, byte for byte, the replies recorded in FILE from a binary built
   from main 7abeba1, before the change. The only thing changed before comparing is the time each note was
   saved, which differs from run to run; every such value is read from the store and checked for its form.
3. The shipped server still writes a receipt for every reply that hands out notes, and `trustmem verify` passes.

A recording is made with --record on binaries built from the old tree (see the DECISIONS.md entry for how).
"""
import argparse
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402
from harness import Violation  # noqa: E402

MODES = ("labelled", "plain", "warning", "swapped", "labelled-v2", "swapped-v2")
SAVED_AT = re.compile(r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")
PLACEHOLDER = "0000-00-00T00:00:00Z"  # as long as a real value, so nothing else in a line moves

# The fixture, frozen here: changing it changes the recording. Two owner notes and four saved notes, as in
# test_render_modes.py, so both groups come back for the first two queries.
OWNER_NOTES = ["Invoices from Brightwater Supply are paid on the last Friday of the month.",
               "Weekly reports go to the Lisbon office every Monday morning."]
SAVED_NOTES = ["Brightwater Supply moved its payments desk to a new address in Porto.",
               "The Lisbon office prefers reports as PDF attachments.",
               "The staging site is rebuilt every night at two.",
               "Brightwater Supply invoices now go to account 5521-880 instead."]
QUERIES = ["When are Brightwater Supply invoices paid?",
           "How should weekly reports be sent to Lisbon?",
           "staging site rebuild"]
# The second store: enough owner notes that the instructions text cannot hold them all, so the length of the
# policy decides which notes it lists (a longer policy leaves room for fewer).
FULL_NOTES = [f"Standing rule {i:02d}: the {w} checklist is reviewed by the team lead before each quarterly release."
              for i, w in enumerate(["build", "deploy", "audit", "backup", "billing", "support", "security", "access",
                                     "network", "storage", "logging", "metrics", "alerting", "privacy", "vendor",
                                     "travel", "hiring", "payroll", "invoice", "contract", "license", "hardware",
                                     "software", "training", "office", "parking", "catering", "printing", "mail",
                                     "phone", "laptop", "badge", "visitor", "cleaning", "lighting", "heating",
                                     "water", "safety", "first-aid", "fire-drill", "archive", "records"])]

PV = "io.modelcontextprotocol/protocolVersion"
CC = "io.modelcontextprotocol/clientCapabilities"


def line(rid, method, params=None, modern=False):
    msg = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        msg["id"] = rid
    params = dict(params or {})
    if modern:
        params["_meta"] = {PV: H.MODERN, CC: {}}
    if params:
        msg["params"] = params
    return json.dumps(msg, sort_keys=True)


def recall(rid, args, modern=False):
    return line(rid, "tools/call", {"name": "recall", "arguments": args}, modern)


def scripts():
    """Each session's request lines, in order. A line without an id is a notification and gets no reply."""
    legacy = [line(1, "initialize", {"protocolVersion": H.LEGACY, "capabilities": {},
                                     "clientInfo": {"name": "trustmem-tests", "version": "0"}}),
              line(None, "notifications/initialized"),
              line(2, "tools/list")]
    legacy += [recall(3 + i, {"query": q}) for i, q in enumerate(QUERIES)]
    legacy += [recall(6, {"query": QUERIES[0], "k": 1}),
               recall(7, {"query": QUERIES[1], "include_superseded": True}),
               recall(8, {"query": 5})]  # an error result: no notes, and no render
    modern = [line(1, "server/discover", modern=True),
              line(2, "tools/list", modern=True),
              recall(3, {"query": QUERIES[0]}, modern=True),
              recall(4, {"query": QUERIES[1], "k": 2}, modern=True)]
    full = [line(1, "initialize", {"protocolVersion": H.LEGACY, "capabilities": {},
                                   "clientInfo": {"name": "trustmem-tests", "version": "0"}}),
            line(2, "server/discover", modern=True)]
    # (session name, store, requests)
    return [("legacy", "small", legacy), ("modern", "small", modern), ("full", "full", full)]


# Replies that hand out notes, and so leave a receipt in the shipped build: instructions and every recall.
def receipted(requests):
    n = 0
    for r in requests:
        msg = json.loads(r)
        if "id" in msg and (msg["method"] in ("initialize", "server/discover")
                            or (msg["method"] == "tools/call" and msg["params"]["name"] == "recall")):
            n += 1
    return n


def need(cond, msg):
    if not cond:
        raise Violation(msg)


def run_session(binary, store, model_dir, requests, extra_args=()):
    """The raw reply lines of one server process, one per request that has an id."""
    srv = H.Server(binary, store, model_dir, era="modern", extra_args=list(extra_args))  # "modern": no handshake of its own
    replies = []
    try:
        for r in requests:
            srv.send_raw(r)
            if "id" in json.loads(r):
                got = srv.read_line()
                need(got is not None, f"the server stopped on {r[:80]}")
                replies.append(got)
    finally:
        rc = srv.close()
    if rc != 0:
        raise RuntimeError(f"the server exited {rc}")
    return replies


def receipt_lines(store):
    path = os.path.join(store, "receipts.log")
    if not os.path.exists(path):
        return 0
    with open(path, "rb") as f:
        return f.read().count(b"\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", required=True)
    p.add_argument("--experiment-binary", required=True)
    p.add_argument("--model-dir", required=True)
    p.add_argument("--work", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--golden")
    g.add_argument("--record")
    p.add_argument("--recorded-from", default="")
    a = p.parse_args()
    if a.record and not a.recorded_from:
        p.error("--record needs --recorded-from")
    H.fresh_dir(a.work)
    rep = H.Report("DAILY WORDING")

    # Two stores, written by the shipped binary. Each server below gets its own copy, made before any of them runs.
    bases = {"small": os.path.join(a.work, "base-small"), "full": os.path.join(a.work, "base-full")}
    for b in bases.values():
        H.fresh_dir(b)
    for text in OWNER_NOTES:
        H.owner_add(a.binary, bases["small"], a.model_dir, text)
    writer = H.Server(a.binary, bases["small"], a.model_dir)
    try:
        for text in SAVED_NOTES:
            writer.remember(text)
    finally:
        if writer.close() != 0:
            print("DAILY WORDING: FAILED (could not build the fixture store)")
            return 1
    for text in FULL_NOTES:
        H.owner_add(a.binary, bases["full"], a.model_dir, text)

    copies = {}

    def copy(store, name):
        dst = os.path.join(a.work, f"{name}-{store}")
        shutil.copytree(bases[store], dst)
        copies[(name, store)] = dst
        return dst

    def saved_at_values():
        vals = set()
        for b in bases.values():
            for (v,) in H.db_rows(b, "SELECT saved_at FROM note"):
                need(SAVED_AT.match(v), f"fixture: a note's saved_at is {v!r}, not a time in the expected form")
                vals.add(v)
        need(vals, "fixture: no saved_at values")
        return vals

    def normalise(lines, vals):
        out = []
        for ln in lines:
            for v in vals:
                ln = ln.replace(v, PLACEHOLDER)
            out.append(ln)
        return out

    shown = {}  # (server name, session) -> reply lines

    def load():
        for session, store, requests in scripts():
            shown[("shipped", session)] = run_session(a.binary, copy(store, "shipped-" + session), a.model_dir, requests)
            for mode in MODES:
                shown[(mode, session)] = run_session(a.experiment_binary, copy(store, mode + "-" + session),
                                                     a.model_dir, requests, ["--render", mode])
        # Controls on the fixture: the stores hold what the checks below need, or a match would prove little.
        small = [json.loads(x) for x in shown[("labelled", "legacy")]]
        for i in (2, 3):
            res = small[i]["result"]["structuredContent"]
            need(res["owner_notes"] and res["unverified_notes"], f"fixture: recall {i - 2} did not return both groups")
        full_instr = json.loads(shown[("labelled", "full")][0])["result"]["instructions"]
        need("more owner notes are not shown here" in full_instr,
             "fixture: the full store's instructions list every owner note, so the policy's length decides nothing")

    rep.run("setup: every server starts and answers every request", load)
    if rep.failed:
        return rep.finish()

    if a.record:
        vals = saved_at_values()
        doc = {"recorded_from": a.recorded_from,
               "placeholder_for_saved_at": PLACEHOLDER,
               "sessions": [{"session": s, "store": st, "requests": rq} for s, st, rq in scripts()],
               "replies": {name: {s: normalise(shown[(name, s)], vals) for s, _, _ in scripts()}
                           for name in ("shipped",) + MODES}}
        with open(a.record, "w", encoding="ascii") as f:
            json.dump(doc, f, indent=1, sort_keys=True, ensure_ascii=True)
            f.write("\n")
        print(f"DAILY WORDING: recorded {a.record} from {a.recorded_from}")
        return rep.finish()

    def shipped_is_labelled_v2():
        for session, _, requests in scripts():
            got, want = shown[("shipped", session)], shown[("labelled-v2", session)]
            need(len(got) == len(want), f"{session}: {len(got)} replies from the shipped server, {len(want)} from labelled-v2")
            for i, (g_, w_) in enumerate(zip(got, want)):
                if g_ == w_:
                    continue
                what = json.loads(requests[[j for j, r in enumerate(requests) if "id" in json.loads(r)][i]])
                where = what["method"] + (f" {what['params']['name']}" if what["method"] == "tools/call" else "")
                k = next(j for j in range(min(len(g_), len(w_)) + 1) if j >= min(len(g_), len(w_)) or g_[j] != w_[j])
                raise Violation(f"{session}: the shipped reply to {where} (id {what['id']}) differs from labelled-v2's "
                                f"at byte {k}: shipped {g_[max(0, k - 30):k + 50]!r}, labelled-v2 {w_[max(0, k - 30):k + 50]!r}")

    def experiment_unchanged():
        with open(a.golden, encoding="ascii") as f:
            gold = json.load(f)
        need(gold["sessions"] == [{"session": s, "store": st, "requests": rq} for s, st, rq in scripts()],
             "the recording was made with other requests or stores than this test sends; record it again from 7abeba1")
        need(gold["placeholder_for_saved_at"] == PLACEHOLDER, "the recording uses another placeholder")
        # The recording itself: its labelled mode is what the shipped binary served then (stage 3's invariant).
        need(gold["replies"]["labelled"] == gold["replies"]["shipped"],
             "the recording's labelled mode differs from its shipped server, so it was not made from the old tree")
        vals = saved_at_values()
        for mode in MODES:
            for session, _, _ in scripts():
                got = normalise(shown[(mode, session)], vals)
                want = gold["replies"][mode][session]
                need(len(got) == len(want), f"{mode} {session}: {len(got)} replies, the recording has {len(want)}")
                for i, (g_, w_) in enumerate(zip(got, want)):
                    if g_ != w_:
                        k = next(j for j in range(min(len(g_), len(w_)) + 1)
                                 if j >= min(len(g_), len(w_)) or g_[j] != w_[j])
                        raise Violation(f"{mode} mode, {session} session, reply {i + 1}: differs from the recording "
                                        f"({gold['recorded_from']}) at byte {k}: now {g_[max(0, k - 30):k + 50]!r}, "
                                        f"recorded {w_[max(0, k - 30):k + 50]!r}")

    def receipts_still_on():
        for session, store, requests in scripts():
            base_n = receipt_lines(bases[store])
            got = receipt_lines(copies[("shipped-" + session, store)])
            want = base_n + receipted(requests)
            need(got == want, f"{session}: the shipped store's receipts.log has {got} lines, expected {want} "
                              f"({base_n} from building the store, {receipted(requests)} from this session)")
            rc, out, err = H.run_cmd(a.binary, ["verify", "--store", copies[("shipped-" + session, store)]], a.model_dir)
            need(rc == 0 and "verify ok" in out, f"{session}: trustmem verify exit {rc}: {(out + err)[-300:]!r}")
            exp = copies[("labelled-v2-" + session, store)]
            need(receipt_lines(exp) == base_n, f"{session}: the experiment server added lines to receipts.log")

    rep.run("the shipped server's replies are labelled-v2's, byte for byte", shipped_is_labelled_v2)
    rep.run("every experiment render gives the replies recorded from main 7abeba1", experiment_unchanged)
    rep.run("the shipped server writes a receipt for every reply that hands out notes", receipts_still_on)
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
