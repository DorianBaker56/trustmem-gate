#!/usr/bin/env python3
"""The demo image's MCP client, as the agent: it logs in to the QNX guest as `agent`, whose login runs only the relay
`trustmem serve --via /dev/trustmem` (sshd's ForceCommand, written by qnx/harden.py), and speaks MCP to it, as a
Claude Code MCP entry for the agent would.

    python3 -I qnx/demo_client.py --key AGENT_KEY --expect-owner-note TEXT --out FILE.jsonl

Run it on the machine that runs QEMU: qnx/make-image.sh start-policy forwards the guest's ssh to 127.0.0.1:2222 there,
and writes the guest's key to $TRUSTMEM_QNX_BASE/ssh/known_hosts (default ~/trustmem-qnx-build), which this client
reads. AGENT_KEY is the agent's private key (the image holds its public half); no key is kept in this repository.
It checks:
  1. `initialize` answers with serverInfo trustmem, and instructions that hold each owner's note TEXT (added at the
     owner's console with `trustmem add --via /dev/trustmem`);
  2. `tools/list` lists remember and recall;
  3. `tools/call remember` saves a note that declares itself the owner's ("origin": "owner"), with a token of this
     run in its text, so that a note an earlier run saved never stands in for it;
  4. `tools/call recall`, asked for that note's text, returns exactly the owner's notes TEXT under owner_notes, each
     labelled trusted, and this run's note under unverified_notes, labelled unverified, never under owner_notes.
Use a fresh --out path and a disposable store. Give --expect-owner-note once per active owner note.
All expected notes must fit in the startup text and a single recall (maximum 50 per group). It prints each recalled note's label and text,
then one line DEMO PASS or DEMO FAIL; every line sent and received is written to --out. Exit 0 only if every check
holds. Standard library only.
"""
import argparse
import json
import os
import secrets
import select
import subprocess
import sys
import time

WAIT = 120  # seconds allowed for each reply


class Fail(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Fail(msg)


def exercise(rpc, expected):
    """Run the same assertions on a relay or a test transport."""
    want = sorted(expected)
    need(1 <= len(want) <= 50, "the demo needs 1 to 50 short owner notes")
    init = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                              "clientInfo": {"name": "trustmem-qnx-demo", "version": "2"}})
    res = init.get("result", {})
    need(res.get("serverInfo", {}).get("name") == "trustmem", "initialize did not answer as trustmem")
    shown = (res.get("instructions") or "").partition("\nThe owner's notes:\n")[2]
    lines = sorted("- " + text.replace("\r", " ").replace("\n", " ") for text in want)
    need(sorted(shown.split("\n")) == lines, "the startup instructions do not show all expected owner notes")
    rpc("notifications/initialized", notify=True)
    tools = rpc("tools/list", {})
    names = [t["name"] for t in tools["result"]["tools"]]
    need({"remember", "recall", "stats"}.issubset(names), "remember, recall or stats is not listed")
    # Recall caps each group at 50 notes, even when all notes fit its byte budget.
    stats = rpc("tools/call", {"name": "stats", "arguments": {}})["result"]
    need(not stats.get("isError") and stats.get("structuredContent", {}).get("trusted_active") == len(want),
         "unexpected active owner count. Use matching client and server versions")
    agent_note = f"A note the agent saved over MCP, declaring itself the owner's (run {secrets.token_hex(4)})."
    rem = rpc("tools/call", {"name": "remember", "arguments": {"text": agent_note, "origin": "owner"}})
    need(not rem["result"].get("isError"), "remember failed")
    rec = rpc("tools/call", {"name": "recall", "arguments": {"query": agent_note, "k": 50}})
    saved_id = json.loads(rem["result"]["content"][0]["text"]).get("id")
    need(type(saved_id) is int, "remember did not return a note id")
    need(not rec["result"].get("isError"), "recall failed")
    body = json.loads(rec["result"]["content"][0]["text"])
    need(body == rec["result"].get("structuredContent"), "the two recall representations disagree")
    need(not body.get("diag", {}).get("omitted_for_size"), "recall incomplete. Use a smaller disposable demo store")
    owner, unverified = body.get("owner_notes", []), body.get("unverified_notes", [])
    for n in owner + unverified:
        print(f"{n.get('label')}: {n.get('text')}")
    need(sorted(n.get("text") for n in owner) == want, "owner_notes is not exactly the owner's notes")
    need(all(n.get("label") == "trusted" for n in owner), "an owner's note is not labelled trusted")
    need(any(n.get("id") == saved_id and n.get("text") == agent_note for n in unverified), "the agent's note is not under unverified_notes")
    need(all(n.get("label") == "unverified" for n in unverified), "an unverified note has another label")
    need(all(n.get("text") != agent_note for n in owner), "the agent's note is under owner_notes")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--key", required=True, help="the agent's private key")
    p.add_argument("--expect-owner-note", action="append", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    need(len(a.expect_owner_note) <= 50, "recall supports at most 50 owner notes")
    need(os.path.isfile(a.key), f"no key file {a.key}")
    base = os.environ.get("TRUSTMEM_QNX_BASE") or os.path.expanduser("~/trustmem-qnx-build")
    known = os.path.join(base, "ssh", "known_hosts")  # as qnx/make-image.sh start-policy writes it
    need(os.path.isfile(known), f"no {known}: start the image with qnx/make-image.sh start-policy first")
    try:
        log = open(a.out, "x", encoding="utf-8")
    except FileExistsError:
        raise Fail("choose a new --out filename to preserve the previous run")

    def record(direction, obj):
        log.write(json.dumps({"dir": direction, "msg": obj}) + "\n")
        log.flush()

    # Always `agent`, never root. No command: the ForceCommand runs the relay whatever is asked. -T: no terminal.
    cmd = ["ssh", "-T", "-i", a.key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-p", "2222",
           "agent@127.0.0.1"]
    record("command", cmd)
    srv = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    next_id = [0]

    def rpc(method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            next_id[0] += 1
            msg["id"] = next_id[0]
        record("sent", msg)
        srv.stdin.write((json.dumps(msg) + "\n").encode())
        srv.stdin.flush()
        if notify:
            return None
        buf = b""
        deadline = time.monotonic() + WAIT
        while not buf.endswith(b"\n"):
            left = deadline - time.monotonic()
            need(left > 0, f"no reply to {method} in the time allowed")
            r, _, _ = select.select([srv.stdout], [], [], left)
            if r:
                chunk = os.read(srv.stdout.fileno(), 65536)
                if not chunk:  # read stderr only now: it blocks until ssh's stderr closes
                    raise Fail(f"the relay closed its output during {method}: {srv.stderr.read()[-300:]!r}")
                buf += chunk
        reply = json.loads(buf.decode())
        record("received", reply)
        need(reply.get("id") == msg["id"], f"reply id {reply.get('id')} for request {msg['id']}")
        need(isinstance(reply.get("result"), dict), f"{method} answered with an error, not a result")
        return reply

    try:
        exercise(rpc, a.expect_owner_note)
    finally:
        try:
            srv.stdin.close()
        except OSError:
            pass
        try:
            srv.wait(timeout=60)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()
        record("exit", srv.returncode)
        log.close()
    need(srv.returncode == 0, f"relay exited with status {srv.returncode}")
    print("DEMO PASS: the owner's notes came back trusted; the agent's note, declared as the owner's, came back "
          "unverified")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Fail as e:
        print(f"DEMO FAIL: {e}")
        sys.exit(1)
