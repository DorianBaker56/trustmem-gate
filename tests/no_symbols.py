#!/usr/bin/env python3
"""Check a binary's symbol table: every --must-have name present, every --must-not-have name absent.

The --must-have control proves nm actually sees the binary's symbols, so an empty or stripped listing cannot pass
as "nothing forbidden found" (CLAUDE.md rule 4).
"""
import argparse
import subprocess
import sys


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--must-have", action="append", default=[])
    p.add_argument("--must-not-have", action="append", default=[])
    a = p.parse_args()
    if not a.must_have:
        print("FAIL: at least one --must-have is required as a control")
        return 1

    r = subprocess.run(["nm", "-C", a.binary], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL: nm exit {r.returncode}: {r.stderr[-500:]}")
        return 1
    lines = r.stdout.splitlines()
    print(f"nm listed {len(lines)} symbols")

    problems = []
    for name in a.must_have:
        hits = [ln for ln in lines if name in ln]
        print(f"must have {name!r}: {len(hits)} match(es)")
        if not hits:
            problems.append(f"missing {name!r}")
    for name in a.must_not_have:
        hits = [ln for ln in lines if name in ln]
        print(f"must not have {name!r}: {len(hits)} match(es)")
        for ln in hits[:5]:
            print("   ", ln)
        if hits:
            problems.append(f"found {name!r}")
    if problems:
        print("FAIL: " + "; ".join(problems))
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
