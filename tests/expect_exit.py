#!/usr/bin/env python3
"""Run a command; pass only on the exact exit code and every expected piece of text.

A death by signal (an uncaught exception, an abort) is always a failure, whatever --code says, so a crash can
never stand in for an expected refusal (CLAUDE.md rule 4).

    expect_exit.py --code N [--stdout-contains S]... [--stderr-contains S]... [--env NAME=VALUE]... [--unset NAME]...
                   -- command [args...]
"""
import argparse
import os
import subprocess
import sys


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--code", type=int, required=True)
    p.add_argument("--stdout-contains", action="append", default=[])
    p.add_argument("--stderr-contains", action="append", default=[])
    p.add_argument("--env", action="append", default=[])
    p.add_argument("--unset", action="append", default=[])
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    a = p.parse_args()
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd:
        print("FAIL: no command given")
        return 1

    env = dict(os.environ)
    for name in a.unset:
        env.pop(name, None)
    for kv in a.env:
        if "=" not in kv:
            print(f"FAIL: --env needs NAME=VALUE, got {kv!r}")
            return 1
        k, v = kv.split("=", 1)
        env[k] = v

    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
    print(f"command: {' '.join(cmd)}")
    print(f"exit: {r.returncode}")
    # Enough tail to show every self-test line for both engines when a test fails.
    print("stdout:", r.stdout[-12000:])
    print("stderr:", r.stderr[-4000:])

    problems = []
    if r.returncode < 0:
        problems.append(f"killed by signal {-r.returncode}")
    elif r.returncode != a.code:
        problems.append(f"exit {r.returncode}, expected {a.code}")
    problems += [f"stdout lacks {s!r}" for s in a.stdout_contains if s not in r.stdout]
    problems += [f"stderr lacks {s!r}" for s in a.stderr_contains if s not in r.stderr]
    if problems:
        print("FAIL: " + "; ".join(problems))
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
