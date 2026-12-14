#!/usr/bin/env python3
"""Draft a QNX instrument-cluster report destination from one fresh relay session.

Supply two trusted executable paths for the same target. The first speaks MCP
over stdio. The second prints the active owner notes from the QNX device.
No client-side store, owner write, or report delivery is involved.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench

RULE = "Review queue for QNX 8.0 x86_64 instrument cluster: {}."
QUEUES = {RULE.format(q): q for q in bench.REPORT_QUEUES}
QUERY = "Which review queue gets the QNX 8.0 x86_64 instrument cluster build report?"


def inspect_shift(relay, snapshot, *, diagnostics=False):
    hashes = []
    versions = {} if diagnostics else None
    try:
        with bench.mcp_session([Path(relay).absolute()], versions=versions) as reader:
            data = reader("recall", query=QUERY, k=10, result_hashes=hashes)
            stats = reader("stats")
        current = subprocess.run([Path(snapshot).absolute()], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, timeout=120, check=True)
        bench.require(len(current.stdout) <= 1024 * 1024, "owner snapshot too large")
        notes = json.loads(current.stdout)["owner_notes"]
        decision = bench.assess(data, notes, stats, rules=QUEUES)
        # The count covers every retirement in the store, regardless of workflow.
        if decision["code"] == "retired":
            decision = dict(decision, code="missing")
        row = dict(decision=decision, result_sha256=hashes[0], owner_notes=data["owner_notes"],
                   observations=data["unverified_notes"], active=stats["trusted_active"],
                   retired=stats["trusted_retired"])
        if diagnostics:
            row["versions"] = versions
        return row
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, IndexError, AttributeError,
            ValueError) as exc:
        raise ValueError("cannot read a complete shift, check the relay and owner snapshot") from exc


def summary(row):
    """Display the existing assessment, never the raw notes or an inferred destination."""
    decision = row["decision"]
    versions = row["versions"]
    heading = {
        "approved": "APPROVED  /  One matching owner rule",
        "missing": "HOLD  /  No active owner rule",
        "conflict": "HOLD  /  Conflicting instructions",
        "unsupported": "HOLD  /  Unrecognized instruction",
        "incomplete": "HOLD  /  Incomplete check",
    }.get(decision["code"], "HOLD")
    lines = [heading, decision["message"]]
    if decision["code"] != "incomplete":
        lines.append(f"Active owner rules: {row['active']}    Unverified notes recalled: {len(row['observations'])}")
    lines += ["", f"Client qnx-bench {versions['client']}    Server trustmem {versions['server']}"
              f"    MCP {versions['protocol']}",
              "Recall SHA-256", row["result_sha256"]]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay", required=True, type=Path, help="launcher for serve --via /dev/trustmem")
    parser.add_argument("--snapshot", required=True, type=Path, help="launcher for owner-notes --via /dev/trustmem")
    parser.add_argument("--summary", action="store_true", help="show the decision and recall hash in plain text")
    parser.add_argument("--diagnostics", action="store_true",
                        help="include handshake versions in JSON, sending any summary to stderr")
    args = parser.parse_args()
    try:
        row = inspect_shift(args.relay, args.snapshot, diagnostics=args.summary or args.diagnostics)
    except ValueError as exc:
        print(f"HOLD: {exc}", file=sys.stderr)
        return 1
    if args.diagnostics or not args.summary:
        print(json.dumps(row, allow_nan=False))
    if args.summary:
        print(summary(row), file=sys.stderr if args.diagnostics else sys.stdout)
    return 0 if row["decision"]["code"] == "approved" else 3


if __name__ == "__main__":
    sys.exit(main())
