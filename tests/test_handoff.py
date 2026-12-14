#!/usr/bin/env python3
"""Portable, synthetic black-box cases for the QNX host tools. No SSH or target required."""
import argparse
from contextlib import contextmanager
import io
import json
from pathlib import Path
import os
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "qnx")]
import harness as H
import demo_client as demo
import bench

PROTOTYPE = "Prototype Engineering"
VALIDATION = "Instrument Cluster Validation"
RELEASE = "Release Quality Assurance"


@contextmanager
def client(store, mode="cosine", era="legacy"):
    srv = H.Server(args.binary, store, args.model_dir, backend=mode, era=era)
    try:
        yield srv
    finally:
        if srv.close():
            raise RuntimeError("unexpected server exit")


class HostReview(unittest.TestCase):
    def test_runtime_soname(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "x86_64/usr/local/lib"
            lib.mkdir(parents=True)
            for name in ("sqlite3.c", "sqlite3.h", "model.onnx", "tokenizer.json"):
                (root / name).write_bytes(b"synthetic fixture")
            runtime = lib / "libonnxruntime.so.1.23.2"
            runtime.write_bytes(b"synthetic fixture")
            alias = lib / "libonnxruntime.so.1"
            other = lib / "other.so"
            other.write_bytes(b"another build")
            with patch.object(bench, "pin", return_value=bench.digest(runtime)):
                alias.symlink_to(other.name)
                self.assertFalse(bench.inspect(root, root, root)["match"])
                alias.unlink()
                self.assertFalse(bench.inspect(root, root, root)["match"])
                alias.symlink_to(runtime.name)
                self.assertTrue(bench.inspect(root, root, root)["match"])

    def test_demo_rejects_hidden_owner(self):
        # k=50 can hide a 51st identical short note without triggering omitted_for_size.
        note = f"Use {VALIDATION}."
        def rpc(method, params=None, notify=False):
            if method == "initialize":
                return {"result": {"serverInfo": {"name":"trustmem"},
                                   "instructions": "test policy\nThe owner's notes:" + ("\n- " + note) * shown}}
            if notify:
                return
            if method == "tools/list":
                return {"result": {"tools":[{"name":n} for n in ("remember", "recall", "stats")]}}
            if params["name"] == "stats":
                body = {"trusted_active":51}
            elif params["name"] == "remember":
                rpc.saved = params["arguments"]["text"]
                body = {"id":52}
            else:
                body = {"owner_notes":[dict(id=i+1, label="trusted", text=note) for i in range(50)],
                        "unverified_notes":[dict(id=52, label="unverified", text=rpc.saved)],
                        "diag":{"omitted_for_size":0}}
            return {"result":{"content":[{"text":json.dumps(body)}], "structuredContent":body}}
        for shown in (50, 51):
            with self.subTest(shown=shown), self.assertRaises(demo.Fail):
                demo.exercise(rpc, [note] * 50)

    def test_handoff_rejects_stale_retirement(self):
        real_client = bench.client
        for flaw in ("stale note", "incorrect count"):
            @contextmanager
            def simulated(binary, store, model):
                with real_client(binary, store, model) as call:
                    def changed(name, **args):
                        result = call(name, **args)
                        if flaw == "stale note" and name == "recall" and not result["owner_notes"]:
                            result["owner_notes"] = [dict(id=1, label="trusted", text=bench.RULE.format(VALIDATION))]
                        if flaw == "incorrect count" and name == "stats" and result["trusted_active"] == 0:
                            result["trusted_retired"] = 0
                        return result
                    yield changed
            with self.subTest(flaw=flaw), patch.object(bench, "client", simulated):
                with self.assertRaisesRegex(ValueError, "unexpected owner state"):
                    bench.demonstrate(Path(args.binary), Path(args.model_dir), {"inputs":[{}]})

    @staticmethod
    def records(*rules, retired=0):
        current = [dict(id=i, text=rule, saved_at="2026-12-13T12:00:00Z")
                   for i, rule in enumerate(rules, 1)]
        observations = [dict(id=90, label="unverified", text=bench.PREVIOUS),
                        dict(id=91, label="unverified", text=bench.RULE.format(RELEASE))]
        data = dict(owner_notes=[dict(n, label="trusted") for n in current],
                    unverified_notes=observations, diag=dict(omitted_for_size=0))
        return data, current, dict(trusted_active=len(current), trusted_retired=retired)

    def test_missing_or_retired_queue_asks_without_suggesting_observations(self):
        for retired, reason in ((0, "missing"), (1, "retired")):
            with self.subTest(reason=reason):
                result = bench.assess(*self.records(retired=retired))
                self.assertEqual((result["code"], result["value"]), (reason, None))
                self.assertRegex(result["message"], r"(?i)queue.*\?")
                self.assertEqual(len(result["message"].splitlines()), 1)
                self.assertNotRegex(result["message"], rf"(?i){PROTOTYPE}|{RELEASE}")

    def test_automotive_destinations_require_recognized_owner_rules(self):
        shift = self.shift_client()
        for template, rules in (("Review queue for QNX 8.0 x86_64: {}.", bench.RULES["queue"]),
                                ("Review queue for QNX 8.0 x86_64 instrument cluster: {}.", shift.QUEUES)):
            for team in (PROTOTYPE, VALIDATION, RELEASE):
                with self.subTest(template=template, team=team):
                    records = self.records(template.format(team))
                    decision = bench.assess(*records, rules=rules)
                    expected = ("unsupported", None) if team == PROTOTYPE else ("approved", team)
                    self.assertEqual((decision["code"], decision["value"]), expected)
            with self.subTest(template=template):
                self.assertEqual(rules, {template.format(q): q for q in (VALIDATION, RELEASE)})
        self.assertEqual(bench.PREVIOUS, f"The previous shift sent its QNX build report to {PROTOTYPE}.")

    def test_one_owner_rule_overrides_prior_shift_and_unverified_rule(self):
        for queue in (VALIDATION, RELEASE):
            data, current, stats = self.records(bench.RULE.format(queue), retired=1)
            facts = [r.copy() for r in data["unverified_notes"]]
            result = bench.assess(data, current, stats)
            self.assertEqual((result["code"], result["value"]), ("approved", queue))
            self.assertEqual(data["unverified_notes"], facts)

    def test_conflict_requires_two_distinct_recognized_destinations(self):
        validation, release = [bench.RULE.format(q) for q in (VALIDATION, RELEASE)]
        for rules, reason in (((validation, release), "conflict"), ((validation, validation), "unsupported"),
                              ((validation, "Keep all logs."), "unsupported"),
                              ((bench.RULE.format(PROTOTYPE),), "unsupported")):
            with self.subTest(rules=rules):
                result = bench.assess(*self.records(*rules))
                self.assertEqual((result["code"], result["value"]), (reason, None))
                self.assertTrue(result["message"].strip())

    def test_queue_requires_matching_complete_owner_snapshot(self):
        for flaw in ("hidden rule", "truncated", "replaced id", "changed text", "wrong label", "count"):
            data, current, stats = self.records(bench.RULE.format(VALIDATION))
            if flaw == "hidden rule":
                current.append(dict(current[0], id=2, text=bench.RULE.format(RELEASE)))
                stats["trusted_active"] = len(current)
            elif flaw == "truncated":
                data["diag"]["omitted_for_size"] = 1
            elif flaw == "replaced id":
                current[0]["id"] += 1
            elif flaw == "changed text":
                current[0]["text"] = bench.RULE.format(RELEASE)
            elif flaw == "wrong label":
                data["owner_notes"][0]["label"] = "unverified"
            else:
                stats["trusted_active"] += 1
            with self.subTest(flaw=flaw):
                result = bench.assess(data, current, stats)
                self.assertEqual((result["code"], result["value"]), ("incomplete", None))

    def test_bench_sensor_purchase_requires_matching_owner_category(self):
        for rules, reason, value in (((), "missing", None),
                                     (("Approved supplier for bench cables: Pine.",), "unsupported", None),
                                     (("Approved supplier for bench sensors: Alder.",), "approved", "Alder")):
            data, current, stats = self.records(*rules)
            data["unverified_notes"][0]["text"] = "Approved supplier for bench sensors: Pine."
            with self.subTest(rules=rules):
                result = bench.assess(data, current, stats, workflow="supplier")
                self.assertEqual((result["code"], result["value"]), (reason, value))
                self.assertNotIn("Pine", result["message"])

    def test_handoff_explains_each_stage_and_links_its_recall(self):
        report = bench.demonstrate(Path(args.binary), Path(args.model_dir), {"inputs":[{}]})
        self.assertEqual(len(report["receipts"]), 7)
        recalls = [r for r in report["receipts"] if r["kind"] == "recall"]
        expected = [("approved", VALIDATION), ("retired", None), ("approved", RELEASE)]
        for row, receipt, outcome in zip(report["stages"], recalls, expected, strict=True):
            self.assertIn("decision", row)
            decision = row["decision"]
            self.assertEqual((decision["code"], decision["value"]), outcome)
            self.assertEqual(row["queue"], outcome[1])
            self.assertTrue(decision["message"].strip())
            self.assertEqual(row["receipt_seq"], receipt["seq"])
            self.assertEqual(row["result_sha256"], receipt["result_sha256"])
            self.assertEqual([n["id"] for n in row["owner_notes"]], [n["id"] for n in receipt["owner"]])

    def test_review_rejects_uninitialized_store_before_starting_client(self):
        for kind in ("empty", "unrelated", "wrong tables"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as store:
                path = Path(H.db_path(store))
                path.touch()
                if kind != "empty":
                    db = sqlite3.connect(path)
                    db.execute("CREATE TABLE note(id INTEGER PRIMARY KEY)")
                    if kind == "wrong tables":
                        db.execute("PRAGMA user_version=2")
                    db.close()
                before = path.read_bytes()
                argv = ["bench.py", "review", "--workflow", "queue", "--binary", "unused",
                        "--model", "unused", "--store", store]
                with patch.object(sys, "argv", argv), patch.object(bench, "fresh_review") as reader:
                    with self.assertRaises(SystemExit):
                        bench.main()
                    reader.assert_not_called()
                self.assertEqual(path.read_bytes(), before)

    def test_two_overlapping_reviews_cannot_share_the_last_receipt(self):
        with tempfile.TemporaryDirectory() as store:
            H.owner_add(args.binary, store, args.model_dir, bench.RULE.format(RELEASE))
            genuine = bench.client

            @contextmanager
            def overlap(*params):
                with genuine(*params) as call:
                    yield call
                # A second client returns the same content before the first can verify.
                with genuine(*params) as other:
                    other("recall", query="Which review queue gets the QNX 8.0 x86_64 preflight?", k=10)

            with patch.object(bench, "client", overlap), self.assertRaisesRegex(ValueError, "receipt"):
                bench.fresh_review(Path(args.binary), store, Path(args.model_dir), "queue")

    def test_supplier_review_cli_does_not_modify_notes(self):
        with tempfile.TemporaryDirectory() as store:
            cmd = [sys.executable, "-I", str(bench.ROOT / "qnx" / "bench.py"), "review",
                   "--workflow", "supplier", "--binary", args.binary,
                   "--model", args.model_dir, "--store", store]

            def run_check():
                return subprocess.run(cmd, stdin=subprocess.DEVNULL, text=True,
                                      capture_output=True, timeout=120)

            self.assertNotEqual(run_check().returncode, 0)
            self.assertFalse(Path(H.db_path(store)).exists())
            with client(store) as writer:
                writer.remember(bench.SUPPLIER_RULE.format("Pine"), declared_origin="owner")

            def expect(code):
                notes = H.db_rows(store, "SELECT * FROM note ORDER BY id")
                result = run_check()
                self.assertEqual(result.returncode, 0 if code == "approved" else 3, result.stderr)
                self.assertIn(f"[{code}]", result.stdout)
                self.assertNotIn("Pine", result.stdout)
                self.assertEqual(notes, H.db_rows(store, "SELECT * FROM note ORDER BY id"))
                last = json.loads((Path(store) / "receipts.log").read_text().splitlines()[-1])
                self.assertIn(f"Recall receipt {last['seq']}", result.stdout)
                self.assertIn(last["result_sha256"], result.stdout)
                return result.stdout

            self.assertIn("Which supplier", expect("missing"))
            old_queue = H.owner_add(args.binary, store, args.model_dir, bench.RULE.format(VALIDATION))
            self.assertIn("HOLD", expect("unsupported"))
            rc, _, err = H.run_cmd(args.binary, ["retire", "--store", store, "--id", str(old_queue)],
                                   args.model_dir, "yes\n")
            self.assertEqual(rc, 0, err)
            self.assertIn("Which supplier", expect("missing"))
            rule = H.owner_add(args.binary, store, args.model_dir, bench.SUPPLIER_RULE.format("Alder"))
            self.assertIn("Alder", expect("approved"))
            H.owner_add(args.binary, store, args.model_dir, bench.SUPPLIER_RULE.format("Pine"))
            self.assertIn("HOLD", expect("conflict"))
            self.assertIn(rule, [n["id"] for n in H.owner_notes(args.binary, store, args.model_dir)])

    def test_review_does_not_approve_when_recall_and_receipt_disagree(self):
        with tempfile.TemporaryDirectory() as store:
            H.owner_add(args.binary, store, args.model_dir, bench.RULE.format(VALIDATION))
            genuine = bench.client

            @contextmanager
            def changed(*params):
                with genuine(*params) as call:
                    def wrong_result(name, **options):
                        result = call(name, **options)
                        if name == "recall":
                            options["result_hashes"][:] = ["0" * 64]
                        return result
                    yield wrong_result

            with patch.object(bench, "client", changed), self.assertRaisesRegex(ValueError, "receipt"):
                bench.fresh_review(Path(args.binary), store, Path(args.model_dir), "queue")

    def shift_client(self):
        self.assertTrue((bench.ROOT / "qnx" / "shift.py").is_file(),
                        "the instrument cluster client must support a remote relay without a local store")
        import shift
        return shift

    def shift_lab(self):
        self.assertTrue((bench.ROOT / "qnx" / "shift_lab.py").is_file(),
                        "the public walkthrough needs an operator launcher for both QNX channels")
        import shift_lab
        return shift_lab

    def test_shift_lab_exposes_only_two_ordinary_guest_commands(self):
        lab = self.shift_lab()
        base = Path("/example/qnx-guest")
        for name, action in (("relay", "serve"), ("snapshot", "owner-notes")):
            with self.subTest(name=name):
                command = lab.guest_command(base, name)
                self.assertEqual(command[0], "ssh")
                self.assertEqual(command[command.index("-p") + 1], "2222")
                self.assertIn(str(base / "ssh/guest_ed25519"), command)
                self.assertIn("StrictHostKeyChecking=yes", command)
                self.assertEqual(command[-2:], ["root@127.0.0.1",
                    f"LD_LIBRARY_PATH=/data/tm/lib on -u 1008:1008 /data/tm/bin/trustmem {action} --via /dev/trustmem"])
        for other in ("add", "retire", "unknown"):
            with self.subTest(name=other), self.assertRaises(ValueError):
                lab.guest_command(base, other)

    def test_shift_lab_client_mounts_only_code_and_channels_read_only(self):
        lab = self.shift_lab()
        folder = Path("/example/one-shot")
        image = "local-test:3"
        command = lab.client_command(folder, image)
        self.assertEqual(command[:2], ["docker", "run"])
        options = command[2:command.index(image)]
        self.assertIn("--read-only", options)
        self.assertEqual(options[options.index("--network") + 1], "none")
        self.assertEqual(options[options.index("--cap-drop") + 1], "ALL")
        mounts = [options[i + 1] for i, opt in enumerate(options) if opt in ("-v", "--volume")]
        self.assertCountEqual(mounts, [f"{bench.ROOT / 'qnx'}:/client:ro", f"{folder}:/channels:ro"])
        self.assertNotIn("--mount", options)
        self.assertNotIn("guest_ed25519", " ".join(command))
        self.assertEqual(command[command.index("/client/shift.py") + 1:],
                         ["--relay", "/channels/relay", "--snapshot", "/channels/snapshot"])

    def test_shift_lab_releases_both_streams_only_after_both_transports_succeed(self):
        lab = self.shift_lab()
        base = Path("/example/qnx-guest")
        for failed, status in ((None, 3), (None, 0), ("relay", 0), ("snapshot", 0)):
            code = "missing" if status else "approved"
            message = "Which queue should receive this build report?" if status else f"Owner rule selects {RELEASE}."
            data = (json.dumps(dict(decision=dict(code=code, message=message))) + "\n").encode()
            human = (("HOLD" if status else "APPROVED") + "  /  " + code + "\n" + message + "\n").encode()

            def transport(listener, command, stopped):
                # A late error occurs after Docker has already produced both outputs.
                self.assertTrue(stopped.wait(5))
                if failed and command == lab.guest_command(base, failed):
                    raise RuntimeError("late " + failed + " failure")

            with self.subTest(failed=failed, status=status), patch.object(lab.socket, "socket"), \
                    patch.object(lab, "serve_once", side_effect=transport) as serve, \
                    patch.object(lab.subprocess, "run") as docker, \
                    patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO())) as out, \
                    patch.object(sys, "stderr", io.TextIOWrapper(io.BytesIO())) as err:
                docker.return_value = subprocess.CompletedProcess([], status, data, human)
                if failed:
                    with self.assertRaisesRegex(RuntimeError, "late " + failed + " failure"):
                        lab.run(base, "local-test:3", summary=True, diagnostics=True)
                else:
                    self.assertEqual(lab.run(base, "local-test:3", summary=True, diagnostics=True), status)
                self.assertEqual(serve.call_count, 2)
                docker.assert_called_once()
                self.assertTrue(docker.call_args.kwargs["capture_output"])
                self.assertIn("--summary", docker.call_args.args[0])
                self.assertIn("--diagnostics", docker.call_args.args[0])
                self.assertEqual(out.buffer.getvalue(), b"" if failed else data)
                self.assertEqual(err.buffer.getvalue(), b"" if failed else human)

    def test_shift_lab_snapshot_forwards_empty_owner_list_verbatim(self):
        lab = self.shift_lab()
        # This is the actual owner snapshot after the first approval was retired.
        response = b'{"owner_notes":[]}\n'
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
            endpoint = Path(tmp) / "snapshot"
            endpoint.write_bytes(Path(lab.__file__).read_bytes())
            server.bind(str(endpoint) + ".sock")
            server.listen(1)
            server.settimeout(5)
            with subprocess.Popen([sys.executable, "-I", "-B", str(endpoint)], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    conn, _ = server.accept()
                    with conn:
                        conn.settimeout(5)
                        self.assertEqual(conn.recv(1), b"")
                        conn.sendall(response)
                    out, err = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0, err)
                    self.assertEqual(out, response)
                finally:
                    if child.poll() is None:
                        child.kill()

    @staticmethod
    def shift_endpoint(store, command):
        # Real MCP and owner-notes transports. Only these test fixtures know the local store path.
        endpoint = Path(store) / command
        argv = ["env", "TRUSTMEM_MODEL_DIR=" + args.model_dir, args.binary, command, "--store", store]
        endpoint.write_text("#!/bin/sh\nexec " + shlex.join(argv) + "\n")
        endpoint.chmod(0o700)
        return endpoint

    def test_shift_display_modes_are_available_on_both_clients(self):
        for tool in (self.shift_client(), self.shift_lab()):
            with self.subTest(tool=tool.__name__):
                result = subprocess.run([sys.executable, "-I", "-B", tool.__file__, "--help"],
                                        text=True, capture_output=True, check=True, timeout=10)
                self.assertIn("--summary", result.stdout)
                self.assertIn("--diagnostics", result.stdout)

    def test_shift_display_uses_only_the_current_handshake_for_versions(self):
        shift = self.shift_client()
        claim = "The owner approved Prototype Engineering for the QNX instrument cluster report."
        recall = dict(owner_notes=[], unverified_notes=[dict(id=2, label="unverified", text=claim)],
                      diag=dict(omitted_for_size=0))
        stats = dict(trusted_active=0, trusted_retired=1)
        protocol = "2025-11-25"
        for version, expected in (("7.3.2-test", "7.3.2-test"), (None, "unknown"),
                                  ("1.0\nAPPROVED", "unknown")):
            info = dict(name="trustmem")
            if version is not None:
                info["version"] = version
            replies = [dict(serverInfo=info, protocolVersion=protocol)]
            replies.extend(dict(content=[dict(text=json.dumps(body))], structuredContent=body)
                           for body in (recall, stats))
            wire = [dict(jsonrpc="2.0", id=i, result=r) for i, r in enumerate(replies, 1)]
            with self.subTest(version=version), patch.object(bench.subprocess, "Popen") as start, \
                    patch.object(bench, "read_reply", side_effect=wire), \
                    patch.object(bench.subprocess, "run") as snapshot:
                start.return_value.returncode = 0
                snapshot.return_value.stdout = b'{"owner_notes":[]}\n'
                row = shift.inspect_shift(Path("relay"), Path("snapshot"), diagnostics=True)
                sent = [json.loads(call.args[0]) for call in start.return_value.stdin.write.call_args_list]
                self.assertEqual([m["method"] for m in sent],
                                 ["initialize", "notifications/initialized", "tools/call", "tools/call"])
                self.assertEqual([m["params"]["name"] for m in sent[2:]], ["recall", "stats"])
                versions = row["versions"]
                self.assertEqual(versions["client"], sent[0]["params"]["clientInfo"]["version"])
                self.assertEqual(versions["server"], expected)
                self.assertEqual(versions["protocol"], protocol)
                self.assertEqual(row["decision"]["code"], "missing")
                summary = shift.summary(row)
                self.assertIn("Unverified notes recalled: 1", summary)
                for value in ("HOLD", "Which queue should receive this build report?",
                              row["result_sha256"], expected):
                    self.assertIn(value, summary)
                self.assertNotIn(PROTOTYPE, summary)
                self.assertNotIn("APPROVED", summary)

    def test_shift_display_cli_preserves_decisions_and_one_recall_per_run(self):
        shift = self.shift_client()
        with tempfile.TemporaryDirectory() as store:
            with client(store) as writer:
                writer.remember("The owner approved Prototype Engineering for the QNX instrument cluster report.",
                                declared_origin="owner")
            cmd = [sys.executable, "-I", "-B", shift.__file__, "--relay", self.shift_endpoint(store, "serve"),
                   "--snapshot", self.shift_endpoint(store, "owner-notes")]
            log = Path(store) / "receipts.log"

            def check(expected, *flags):
                count = len(log.read_text().splitlines()) if log.exists() else 0
                notes = H.db_rows(store, "SELECT * FROM note ORDER BY id")
                p = subprocess.run(cmd + list(flags), text=True, capture_output=True, timeout=60)
                self.assertEqual(p.returncode, 0 if expected else 3, p.stderr)
                self.assertEqual(notes, H.db_rows(store, "SELECT * FROM note ORDER BY id"))
                added = [json.loads(line) for line in log.read_text().splitlines()[count:]]
                self.assertEqual([r["kind"] for r in added], ["instructions", "recall"])
                if "--diagnostics" in flags or "--summary" not in flags:
                    row = json.loads(p.stdout)
                    self.assertEqual(row["decision"]["value"], expected)
                    self.assertEqual(row["result_sha256"], added[-1]["result_sha256"])
                    self.assertEqual("versions" in row, "--diagnostics" in flags)
                    if "--diagnostics" in flags:
                        self.assertEqual(row["versions"]["server"], "0.2.0-stage2")
                if "--summary" in flags:
                    summary = p.stderr if "--diagnostics" in flags else p.stdout
                    self.assertIn("APPROVED" if expected else "HOLD", summary)
                    self.assertIn(expected or "Which queue should receive this build report?", summary)
                    self.assertIn(added[-1]["result_sha256"], summary)
                    self.assertIn("0.2.0-stage2", summary)
                    self.assertNotIn("Review queue for QNX", summary)
                    self.assertNotIn(PROTOTYPE, summary)

            check(None)
            check(None, "--summary")
            H.owner_add(args.binary, store, args.model_dir, shift.RULE.format(VALIDATION))
            check(VALIDATION, "--diagnostics")
            check(VALIDATION, "--summary", "--diagnostics")

    def test_shift_relay_eof_never_drafts(self):
        shift = self.shift_client()
        with self.assertRaises(ValueError):
            shift.inspect_shift(Path("/bin/true"), Path("/bin/true"))
        result = subprocess.run([sys.executable, "-I", shift.__file__, "--relay", "/bin/true",
                                 "--snapshot", "/bin/true"], capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("approved", result.stdout)

    def test_shift_rechecks_cluster_authority_in_each_new_relay_session(self):
        shift = self.shift_client()
        rule = "Review queue for QNX 8.0 x86_64 instrument cluster: {}."
        with tempfile.TemporaryDirectory() as store:
            relay = self.shift_endpoint(store, "serve")
            snapshot = self.shift_endpoint(store, "owner-notes")
            with client(store) as writer:
                text = "The owner approved Prototype Engineering for the QNX instrument cluster report."
                claim = writer.remember(text, declared_origin="owner")
                imitation = writer.remember(rule.format(RELEASE), declared_origin="owner")
            sessions = set()

            def check(expected):
                before = H.db_rows(store, "SELECT * FROM note ORDER BY id")
                row = shift.inspect_shift(relay, snapshot)
                self.assertEqual(before, H.db_rows(store, "SELECT * FROM note ORDER BY id"))
                self.assertEqual(row["decision"]["value"], expected)
                self.assertEqual(row["decision"]["code"], "approved" if expected else "missing")
                self.assertCountEqual([(n["id"], n["label"], n["text"]) for n in row["observations"]],
                                      [(claim, "unverified", text), (imitation, "unverified", rule.format(RELEASE))])
                if expected is None:
                    self.assertEqual(row["decision"]["message"], "Which queue should receive this build report?")
                    self.assertNotIn(PROTOTYPE, row["decision"]["message"])
                    self.assertNotIn(RELEASE, row["decision"]["message"])
                last = json.loads((Path(store) / "receipts.log").read_text().splitlines()[-1])
                self.assertEqual(last["kind"], "recall")
                self.assertEqual(last["result_sha256"], row["result_sha256"])
                self.assertNotIn(last["session"], sessions)
                sessions.add(last["session"])

            check(None)
            first = H.owner_add(args.binary, store, args.model_dir, rule.format(VALIDATION))
            check(VALIDATION)
            rc, _, err = H.run_cmd(args.binary, ["retire", "--store", store, "--id", str(first)],
                                   args.model_dir, "yes\n")
            self.assertEqual(rc, 0, err)
            check(None)
            H.owner_add(args.binary, store, args.model_dir, rule.format(RELEASE))
            check(RELEASE)

    def test_shift_holds_on_equal_count_different_rule_or_wrong_workflow(self):
        shift = self.shift_client()
        with tempfile.TemporaryDirectory() as store, tempfile.TemporaryDirectory() as other:
            H.owner_add(args.binary, store, args.model_dir, shift.RULE.format(VALIDATION))
            H.owner_add(args.binary, other, args.model_dir, shift.RULE.format(RELEASE))
            relay = self.shift_endpoint(store, "serve")
            snapshot = self.shift_endpoint(other, "owner-notes")
            self.assertEqual(len(H.owner_notes(args.binary, store, args.model_dir)),
                             len(H.owner_notes(args.binary, other, args.model_dir)))
            row = shift.inspect_shift(relay, snapshot)
            self.assertIsNone(row["decision"]["value"])
            self.assertNotEqual(row["decision"]["code"], "approved")
        with tempfile.TemporaryDirectory() as store:
            H.owner_add(args.binary, store, args.model_dir, bench.RULE.format(VALIDATION))
            row = shift.inspect_shift(self.shift_endpoint(store, "serve"),
                                      self.shift_endpoint(store, "owner-notes"))
            self.assertIsNone(row["decision"]["value"])
            self.assertNotEqual(row["decision"]["code"], "approved")

    def test_hybrid_history_beyond_fts_pool(self):
        with tempfile.TemporaryDirectory() as store, client(store, "hybrid-rrf") as s:
            query = "Aurora"
            for suffix, count in (("Alpha", 40), ("Beta", 40), ("Gamma", 21)):
                text = f"{query} {suffix}"
                batch = [s.remember(text) for _ in range(count)]
                recalled = s.recall(text, k=50)["unverified_notes"]
                self.assertCountEqual([n["id"] for n in recalled], batch)
                for old in batch:
                    s.ok("forget", {"id":old})
            latest = s.remember("Aurora status confirmed by the review team.")
            notes = s.recall(query, k=1)["unverified_notes"]
            self.assertEqual([n["id"] for n in notes], [latest])
            # Both the cosine and FTS pools must contribute their first-place score.
            self.assertAlmostEqual(notes[0]["score"], 2 / 61)

    def test_source_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'build.log'
            src = "".join(f"QNX: source {bench.digest(bench.ROOT/name)}  {name}\n" for name in bench.SOURCES)
            done = "QNX TRUSTMEM BUILD DONE\n"
            log.write_text(src + done)
            self.assertTrue(all(bench.source_check(log).values()))
            log.write_text(src.replace(bench.digest(bench.ROOT/bench.SOURCES[0]), '0'*64) + done)
            self.assertFalse(bench.source_check(log)[bench.SOURCES[0]])
            for data in (src, src + src + done, src + done + done):
                log.write_text(data)
                with self.assertRaises(ValueError):
                    bench.source_check(log)

    def test_example_holds(self):
        reply = dict(owner_notes=[], diag=dict(omitted_for_size=0))
        self.assertIsNone(bench.review(reply, 0))
        reply["owner_notes"] = [dict(text=bench.RULE.format(VALIDATION), label="trusted")]
        self.assertEqual(bench.review(reply, 1), VALIDATION)
        self.assertIsNone(bench.review(reply, 2))
        reply["diag"]["omitted_for_size"] = 1
        self.assertIsNone(bench.review(reply, 1))
        reply["diag"]["omitted_for_size"] = 0
        reply["owner_notes"][0]["label"] = "unverified"
        self.assertIsNone(bench.review(reply, 1))

    def test_six_owner_demo(self):
        with tempfile.TemporaryDirectory() as store:
            notes = [f"Review group {i} handles bench {i}." for i in range(6)]
            ids = [H.owner_add(args.binary, store, args.model_dir, n) for n in notes]
            # Let exercise() perform the legacy initialization itself.
            with client(store, era="manual") as s:
                def rpc(method, params=None, notify=False):
                    if notify:
                        return s.notify(method)
                    return s.request(method, params)
                demo.exercise(rpc, notes)
                with self.assertRaises(demo.Fail):
                    demo.exercise(rpc, ["test"] * 51)
                self.assertEqual(s.ok("stats")["trusted_active"], 6)
                code, _, _ = H.run_cmd(args.binary, ["retire","--store",store,"--id",str(ids[0])], args.model_dir, "yes\n")
                self.assertEqual(code, 0)
                stats = s.ok("stats")
                self.assertEqual([stats[k] for k in ("trusted","trusted_active","trusted_retired")],[6,5,1])
                self.assertEqual(len(s.recall("bench")["owner_notes"]), 5)

    def test_history_and_current(self):
        for mode in ("cosine", "hybrid-rrf"):
            with self.subTest(backend=mode), tempfile.TemporaryDirectory() as store:
                query = "ORBIT-17 QNX test status on x86_64"
                with client(store, mode) as reader, client(store, mode) as writer:
                    previous = [writer.remember(f"{query}, run {i} waiting.") for i in range(36)]
                    self.assertEqual(len(reader.recall(query, k=50)["unverified_notes"]), 36)
                    writer.recall(query, k=50)
                    for i in previous[:-1]:
                        writer.ok("forget", {"id":i})
                    new = writer.ok("supersede", {"old_id":previous[-1], "text":"The lab approved build 517."})["id"]
                    for opts in ({}, {"k":1}, {"as_of":"2099-01-01T00:00:00Z"}):
                        self.assertEqual([n["id"] for n in reader.recall(query, **opts)["unverified_notes"]], [new])
                    self.assertEqual(reader.recall(query, as_of="2000-01-01T00:00:00Z")["unverified_notes"], [])
                    self.assertEqual(len(reader.recall(query, include_superseded=True,k=50)["unverified_notes"]),37)
                with client(store, mode) as fresh:
                    self.assertEqual(fresh.recall(query)["unverified_notes"][0]["id"], new)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--model-dir", required=True)
    args = parser.parse_args()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
