#!/usr/bin/env python3
"""The shipped binaries carry nothing from the test-only statfs shim, and query file-system types only through
statfs.

    shipped_binary_check.py BINARY...

For each binary:
  - its NEEDED libraries hold libonnxruntime and libsqlite3 (the control: readelf really read it) and no statfs_shim;
  - its bytes hold neither "statfs_shim" nor the shim's settings "TRUSTMEM_TEST_STATFS";
  - of the calls that can read a file system's type, it imports exactly statfs. The shim fakes statfs (and
    statfs64) only, so a guard moved to fstatfs, statvfs or a raw syscall would be untested; this fails first.
"""
import re
import subprocess
import sys

# syscall is here because a raw syscall could read the type unseen by the shim. If a future build imports syscall for
# another reason (libstdc++'s std::atomic::wait, for one), this test turns red, never falsely green: then narrow it.
TYPE_CALLS = {"statfs", "statfs64", "fstatfs", "fstatfs64", "statvfs", "statvfs64", "fstatvfs", "fstatvfs64",
              "syscall", "__statfs", "__fstatfs"}


def readelf(args, binary):
    r = subprocess.run(["readelf"] + args + [binary], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"readelf {' '.join(args)} {binary}: exit {r.returncode}: {r.stderr[-300:]}")
    return r.stdout


def check(binary):
    problems = []
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", readelf(["-d", "-W"], binary))
    print(f"{binary}: NEEDED {needed}")
    for want in ("libonnxruntime", "libsqlite3"):
        if not any(n.startswith(want) for n in needed):
            problems.append(f"control failed: {want} is not among NEEDED, so the listing proves nothing")
    if any("statfs_shim" in n for n in needed):
        problems.append("the statfs shim is a NEEDED library")
    with open(binary, "rb") as f:
        data = f.read()
    for marker in (b"statfs_shim", b"TRUSTMEM_TEST_STATFS"):
        if marker in data:
            problems.append(f"the binary contains {marker.decode()!r}")
    imports = set()
    for line in readelf(["--dyn-syms", "-W"], binary).splitlines():
        cols = line.split()
        if len(cols) >= 8 and cols[6] == "UND":
            imports.add(cols[7].split("@")[0])
    if len(imports) < 10:
        problems.append(f"control failed: only {len(imports)} imported symbols listed")
    found = sorted(imports & TYPE_CALLS)
    print(f"{binary}: {len(imports)} imported symbols; file-system type calls imported: {found}")
    if found != ["statfs"]:
        problems.append(f"file-system type calls imported are {found}, not exactly ['statfs']")
    return problems


def main():
    if len(sys.argv) < 2:
        print("FAIL: give at least one binary")
        return 1
    problems = []
    for b in sys.argv[1:]:
        problems += [f"{b}: {p}" for p in check(b)]
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        return 1
    print(f"PASS: {len(sys.argv) - 1} binaries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
