#!/usr/bin/env python3
"""QNX phase 2: the shipped QNX `trustmem`, and the image that ships it, checked from their files with the SDP's
readelf and objdump, on the machine that builds them. tests/shipped_binary_check.py checks the CMake build's
binaries in the same spirit.

    shipped_binary_check.py --binary B --experiment E --sqlite-obj O --source SRC --readelf R --objdump D
                            [--image-dir DIR --console LOG]

The binary B (qnx/build-trustmem.sh's OUT/trustmem):
  [gate]       imports secpol_resmgr_attach, procmgr_ability_create and iofunc_client_info_able, and not a plain
               resmgr_attach (a node attached without the policy's mount_point rule);
  [shim]       does not need or name the test-only statvfs shim (tests/shim/statvfs_shim_qnx.c): no NEEDED entry
               and no bytes "statvfs_shim", "statfs_shim", "TRUSTMEM_TEST_STATVFS" or "TRUSTMEM_TEST_STATFS";
  [type-read]  reads the file-system type only through statvfs: of the calls that can read it, statvfs is called from
               the shared-folder guard (refuse_shared_fs), the only call the shim fakes, and every other one that is
               imported (fstatvfs: SQLite's QNX sector-size code) is called only from functions of SQLite's own
               object O, the one build-trustmem.sh links in. A type call imported with no direct call site found
               fails too, since it cannot be attributed; so does one whose address is taken anywhere in B (a dynamic
               relocation other than its PLT slot, or an import with a non-zero value: a PLT entry used as its
               address), since a call through a pointer has no call site. The guard calls no devctl directly (QNX's
               other way to ask a file system for its type, DCMD_FSYS_STATVFS), which the shim would not fake either,
               and devctl's address is taken nowhere. Not read: a function that the guard calls (only its direct calls
               are), a devctl sent as a message (MsgSend), a call found at run time (dlsym);
  [render]     holds none of the experiment build's render texts (the first wording's policy and recall
               description, the warning arm's sentence, read from SRC's experiment-only constants, and two of its
               messages), each of which must be in the experiment binary E, the control.
Controls (each fails the check, never passes it, under its own tag): [needed-control] NEEDED must list libonnxruntime
and libsecpol; [imports-control] the import list must hold at least 50 names; [type-read-control] B must be
position-independent (in a fixed-address binary a taken address hides in the PLT, not in a relocation), every
imported type call and devctl must have a dynamic relocation listed (so the relocation listing was read), the objdump
listing must name at least 100 functions besides its PLT stubs and section heads, O must define at least 100
functions, sqlite3_open_v2 among them and neither main nor the guard (trustmem's own code), and at least 90% of O's
functions must be functions of B (O is the object linked into B, not another); [render-control] SRC must give all
three texts, and each text must be in E.

With --image-dir (qnx/make-image.sh's qemu-pol folder) and --console (that image's console log):
  [stamp]        the image's stamp output/checked.txt is kind `secure`, variant `demo`, and its hash is the image's
                 output/build/secpol.bin: a `secure-test` image (test keys, test types, a broken setting) never ships;
  [image-binary] the file the image's system partition packs as libexec/trustmem/trustmem (output/build/system.build)
                 and the shipped manifest's entry for /system/libexec/trustmem/trustmem have B's sha256;
  [guest-binary] the booted guest's own sha256 of /system/libexec/trustmem/trustmem (qnx/audit.py's line "TMAUDIT RAW
                 binary: ...", hashed on the guest) is B's, and the audit's shipped-set check passed;
  [console]      the console log is this image's boot, and its audit passed: exactly one audit line "TMAUDIT RAW policy:
                 /proc/boot/secpol.bin sha256 H", H the stamp's hash; exactly one line with the audit's start,
                 "TMAUDIT RAW start: variant V ...", V the stamp's variant (a log of another image's boot, such as a
                 secure-test variant of the same binary, would otherwise vouch for this one; qnx/make-image.sh gives
                 the variant demo to `secure` images alone); and exactly one line with the audit's end, which must be
                 "TMAUDIT END pass=N fail=0" with N at least 1 (a boot whose audit failed, or checked nothing, vouches
                 for no image). The console's shell prints its prompt "$ " just before the audit's first line, so
                 that one prefix is allowed on the start line, and no other.

Prints "FAIL: [tag] ..." for each problem and ends "SHIPPED BINARY CHECK PASS" (exit 0) or "SHIPPED BINARY CHECK
FAIL: N problem(s)" (exit 1); a missing file or a tool that fails ends "SHIPPED BINARY CHECK ERROR" (exit 2).
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys

GATE_IMPORTS = ("secpol_resmgr_attach", "procmgr_ability_create", "iofunc_client_info_able")
PLAIN_ATTACH = "resmgr_attach"
NEEDED_CONTROLS = ("libonnxruntime", "libsecpol")
SHIM_MARKERS = (b"statvfs_shim", b"statfs_shim", b"TRUSTMEM_TEST_STATVFS", b"TRUSTMEM_TEST_STATFS")
# Every libc call that can report a file system's type: the statvfs and statfs families, under the names C libraries
# give them. The guard's own is statvfs (QNX names the file system in f_basetype); the shim fakes that one call only.
TYPE_CALLS = {"statvfs", "statvfs64", "fstatvfs", "fstatvfs64", "statfs", "statfs64", "fstatfs", "fstatfs64",
              "__statvfs", "__fstatvfs", "__statfs", "__fstatfs", "_statvfs", "_fstatvfs", "syscall"}
GUARD_CALL = "statvfs"
# QNX's devctl family: DCMD_FSYS_STATVFS asks a file system for its statvfs (type included) without statvfs().
DEVCTL_CALLS = {"devctl", "_devctl", "devctlv", "_devctlv"}
SQLITE_MARKER = "sqlite3_open_v2"   # a function SQLite's object must define (the control that it is SQLite's)
LINKED_SHARE = 0.9                  # of O's functions, the share that must be functions of B
GUARD_FUNCTION = "refuse_shared_fs"
# The experiment build's constants in SRC whose texts must not ship, and two of its messages.
RENDER_CONSTANTS = ("kPolicy", "kRecallDescriptionV1", "kWarning")
RENDER_MESSAGES = (b"unknown render mode '", b"the experiment build needs --render")
SHIPPED_PATH = "/system/libexec/trustmem/trustmem"
PACKED = "libexec/trustmem/trustmem"


class ToolError(Exception):
    pass


def run(argv):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, errors="replace")
    except OSError as e:
        raise ToolError(f"cannot run {argv[0]}: {e}")
    if r.returncode != 0:
        raise ToolError(f"{' '.join(argv[:3])} ...: exit {r.returncode}: {r.stderr[-300:]}")
    return r.stdout


def read_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise ToolError(f"cannot read {path}: {e}")


def sha256(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()


def imports_of(readelf, binary):
    """The undefined dynamic symbols of BINARY, without symbol versions: {name: value}. An import's value is 0 unless the
    linker made a PLT entry its address (a canonical PLT entry, for an address taken)."""
    names = {}
    for line in run([readelf, "--dyn-syms", "-W", binary]).splitlines():
        cols = line.split()
        if len(cols) >= 8 and cols[6] == "UND":
            try:
                value = int(cols[1], 16)
            except ValueError:
                raise ToolError(f"readelf --dyn-syms: no hexadecimal value in {line.strip()!r}")
            name = cols[7].split("@")[0]
            names[name] = names.get(name, 0) | value
    return names


def needed_of(readelf, binary):
    return re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", run([readelf, "-d", "-W", binary]))


def defined_functions(readelf, obj):
    """The function symbols OBJ defines (its own code, static functions included)."""
    names = set()
    for line in run([readelf, "-s", "-W", obj]).splitlines():
        cols = line.split()
        if len(cols) >= 8 and cols[3] == "FUNC" and cols[6] != "UND":
            names.add(cols[7])
    return names


def elf_type(readelf, binary):
    m = re.search(r"^\s*Type:\s+(\S+)", run([readelf, "-h", "-W", binary]), re.M)
    return m.group(1) if m else "unknown"


def relocations_of(readelf, binary):
    """{symbol: set of relocation types} over BINARY's dynamic relocations, without symbol versions."""
    out = {}
    for line in run([readelf, "-r", "-W", binary]).splitlines():
        cols = line.split()
        if len(cols) >= 5 and cols[2].startswith("R_") and cols[4] != "+":
            out.setdefault(cols[4].split("@")[0], set()).add(cols[2])
    return out


FUNC_HEAD = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
PLT_REF = re.compile(r"<([A-Za-z0-9_.$]+)@plt(?:\+0x[0-9a-f]+)?>")


def call_sites(objdump, binary):
    """{called name: set of functions that reference NAME@plt}, and the set of functions listed (the PLT stubs and
    section heads left out). Every instruction that names a PLT entry counts (call, jmp for a tail call, bl or b on
    arm64); the PLT stubs themselves do not."""
    sites, functions, current = {}, set(), None
    for line in run([objdump, "-d", "--no-show-raw-insn", binary]).splitlines():
        m = FUNC_HEAD.match(line)
        if m:
            current = m.group(1)
            if not current.endswith("@plt") and not current.startswith("."):
                functions.add(current)
            continue
        if current is None or current.endswith("@plt") or "@plt" not in line:
            continue
        for name in PLT_REF.findall(line):
            sites.setdefault(name, set()).add(current)
    return sites, functions


C_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def render_texts(source):
    """The texts of SRC's experiment-only constants (adjacent string literals joined), as bytes."""
    text = read_bytes(source).decode("utf-8")
    out = {}
    for name in RENDER_CONSTANTS:
        m = re.search(r"const char\* const " + name + r" =\s*((?:\"(?:[^\"\\\n]|\\.)*\"\s*)+);", text)
        if not m:
            continue
        parts = C_STRING.findall(m.group(1))
        if any("\\" in p for p in parts):
            raise ToolError(f"{source}: {name} holds an escape this check does not read")
        out[name] = "".join(parts).encode("utf-8")
    return out


def short(names):
    return ", ".join(sorted(names)) or "none"


def check_binary(a, problems):
    fail = lambda tag, msg: problems.append(f"[{tag}] {msg}")  # noqa: E731
    data = read_bytes(a.binary)
    built = hashlib.sha256(data).hexdigest()
    print(f"binary {a.binary}: sha256 {built}")

    needed = needed_of(a.readelf, a.binary)
    print(f"NEEDED: {needed}")
    for want in NEEDED_CONTROLS:
        if not any(n.startswith(want) for n in needed):
            fail("needed-control", f"{want} is not among NEEDED {needed}, so the listing proves nothing")
    import_values = imports_of(a.readelf, a.binary)
    imports = set(import_values)
    print(f"imports: {len(imports)} names")
    if len(imports) < 50:
        fail("imports-control", f"only {len(imports)} imported names listed, so the listing proves nothing")

    # [gate]
    for name in GATE_IMPORTS:
        if name in imports:
            print(f"gate: imports {name}")
        else:
            fail("gate", f"does not import {name}: the shipped gate calls it")
    if PLAIN_ATTACH in imports:
        fail("gate", f"imports {PLAIN_ATTACH}: a node attached that way does not take the policy's mount_point rule")

    # [shim]
    shim_needed = [n for n in needed if "statvfs_shim" in n or "statfs_shim" in n]
    if shim_needed:
        fail("shim", f"needs the test-only shim: NEEDED {shim_needed}")
    for marker in SHIM_MARKERS:
        if marker in data:
            fail("shim", f"names the test-only shim: its bytes hold {marker.decode()!r}")

    # [type-read]
    sqlite_funcs = defined_functions(a.readelf, a.sqlite_obj)
    print(f"SQLite object {a.sqlite_obj}: {len(sqlite_funcs)} functions defined")
    if len(sqlite_funcs) < 100:
        fail("type-read-control", f"SQLite's object defines only {len(sqlite_funcs)} functions, so it cannot tell "
                                  f"SQLite's call sites from trustmem's")
    if SQLITE_MARKER not in sqlite_funcs:
        fail("type-read-control", f"the object {a.sqlite_obj} does not define {SQLITE_MARKER}, so it is not SQLite's")
    own = sorted(f for f in sqlite_funcs if f == "main" or GUARD_FUNCTION in f)
    if own:
        fail("type-read-control", f"the object {a.sqlite_obj} defines {', '.join(own)}, trustmem's own code, so it is "
                                  f"not SQLite's alone and its call sites prove nothing")
    kind = elf_type(a.readelf, a.binary)
    print(f"ELF type: {kind}")
    if kind != "DYN":
        fail("type-read-control", f"the binary is not position-independent (ELF type {kind}): a taken address of an "
                                  f"imported call would hide in its PLT, so the relocations prove nothing")
    sites, heads = call_sites(a.objdump, a.binary)
    nfuncs = len(heads)
    print(f"objdump: {nfuncs} functions listed")
    if nfuncs < 100:
        fail("type-read-control", f"objdump listed only {nfuncs} functions, so the call sites prove nothing")
    linked = sqlite_funcs & heads
    print(f"SQLite object: {len(linked)} of its {len(sqlite_funcs)} functions are functions of the binary")
    if sqlite_funcs and len(linked) < LINKED_SHARE * len(sqlite_funcs):
        fail("type-read-control", f"only {len(linked)} of the object's {len(sqlite_funcs)} functions are functions of "
                                  f"the binary, so it is not the object linked in and its names prove nothing")
    # A call through a pointer has no call site to read, so no type call or devctl may have its address taken: its only
    # dynamic relocation must be its PLT slot, and its import's value 0.
    relocs = relocations_of(a.readelf, a.binary)
    for name in sorted((TYPE_CALLS | DEVCTL_CALLS) & (imports | set(relocs))):
        print(f"relocations of {name}: {', '.join(sorted(relocs.get(name, ()))) or 'none'}; import value "
              f"{import_values.get(name, 0):#x}")
        if name in imports and name not in relocs:
            fail("type-read-control", f"{name} is imported but no dynamic relocation names it, so the relocation "
                                      f"listing proves nothing")
        taken = sorted(r for r in relocs.get(name, ()) if "JUMP_SLOT" not in r)
        if taken:
            fail("type-read", f"the address of {name} is taken ({', '.join(taken)}), so a call through it has no call "
                              f"site to read")
        if import_values.get(name, 0):
            fail("type-read", f"the address of {name} is taken (its import has value {import_values[name]:#x}, a PLT "
                              f"entry used as its address), so a call through it has no call site to read")
    used = sorted(imports & TYPE_CALLS)
    print(f"type calls imported: {used}")
    for name in used:
        callers = sites.get(name, set())
        print(f"type call {name}: called from {short(callers)}")
        if not callers:
            fail("type-read", f"{name} is imported but no direct call site was found, so its use cannot be told")
            continue
        if name == GUARD_CALL:
            if not any(GUARD_FUNCTION in c for c in callers):
                fail("type-read", f"{name} is not called from the guard {GUARD_FUNCTION}: callers {short(callers)}")
            continue
        foreign = {c for c in callers if c not in sqlite_funcs}
        if foreign:
            fail("type-read", f"{name} reads the file-system type outside SQLite, from {short(foreign)}: the shim "
                              f"fakes {GUARD_CALL} only")
    guard_all = {n for n, callers in sites.items() if any(GUARD_FUNCTION in c for c in callers)}
    guard_devctl = guard_all & DEVCTL_CALLS
    if guard_devctl:
        fail("type-read", f"the guard {GUARD_FUNCTION} calls {short(guard_devctl)}, a second way to read the type that "
                          f"the shim does not fake")
    guard_calls = guard_all & TYPE_CALLS
    if GUARD_CALL not in imports or guard_calls != {GUARD_CALL}:
        fail("type-read", f"the guard {GUARD_FUNCTION} must read the type through {GUARD_CALL} alone; it calls "
                          f"{short(guard_calls)}, and {GUARD_CALL} is {'' if GUARD_CALL in imports else 'not '}imported")

    # [render]
    texts = render_texts(a.source)
    missing = [n for n in RENDER_CONSTANTS if n not in texts]
    if missing:
        fail("render-control", f"{a.source} does not give the experiment's {', '.join(missing)}")
    experiment = read_bytes(a.experiment)
    checks = [(n, t) for n, t in texts.items()] + [(m.decode(), m) for m in RENDER_MESSAGES]
    for name, text in checks:
        if text not in experiment:
            fail("render-control", f"{name} ({text[:40]!r}) is not in the experiment binary, so its absence proves "
                                   f"nothing")
        if text in data:
            fail("render", f"holds the experiment build's text {name} ({text[:50]!r})")
    print(f"render: {len(checks)} experiment texts looked for")
    return built


def check_image(a, built, problems):
    fail = lambda tag, msg: problems.append(f"[{tag}] {msg}")  # noqa: E731
    out = os.path.join(a.image_dir, "output")
    stamp = read_bytes(os.path.join(out, "checked.txt")).decode("utf-8", "replace").split()
    print(f"stamp: {' '.join(stamp)}")
    if len(stamp) != 3:
        fail("stamp", f"the stamp is {stamp!r}, not KIND HASH VARIANT")
        stamp += ["-"] * 3
    kind, sum_, variant = stamp[:3]
    if kind != "secure":
        fail("stamp", f"the image's stamp kind is {kind}, not secure: a {kind} image never ships")
    if variant != "demo":
        fail("stamp", f"the image's variant is {variant}, not demo: only the demo image ships")
    pol = sha256(os.path.join(out, "build", "secpol.bin"))
    if pol != sum_:
        fail("stamp", f"the image's secpol.bin sha256 {pol} is not the stamp's {sum_}")

    lines = read_bytes(os.path.join(out, "build", "system.build")).decode("utf-8", "replace").splitlines()
    # A line is "[attributes] PATH-ON-IMAGE=HOST-FILE"; the attributes hold '=' too, so the split comes after them.
    packed = [m.group(1).strip() for m in (re.match(r"^\[[^\]]*\]\s*" + re.escape(PACKED) + r"\s*=(.+)$", ln)
                                           for ln in lines) if m]
    if len(packed) != 1:
        fail("image-binary", f"system.build packs {PACKED} {len(packed)} times, not once")
    else:
        got = sha256(packed[0])
        print(f"image packs {PACKED} from {packed[0]}: sha256 {got}")
        if got != built:
            fail("image-binary", f"the image packs a {PACKED} with sha256 {got}, not the built binary's {built}")
        man = os.path.join(os.path.dirname(os.path.dirname(packed[0])), "manifest.txt")
        entries = [ln.split()[0] for ln in read_bytes(man).decode("utf-8").splitlines()
                   if ln.endswith("  " + SHIPPED_PATH)]
        print(f"shipped manifest {man}: {SHIPPED_PATH} {entries}")
        if entries != [built]:
            fail("image-binary", f"the shipped manifest lists {SHIPPED_PATH} as {entries}, not the built binary's")

    console = read_bytes(a.console).decode("utf-8", "replace").replace("\r", "").splitlines()
    booted = [ln for ln in console if ln.startswith("TMAUDIT RAW policy: /proc/boot/secpol.bin sha256 ")]
    if len(booted) != 1:
        fail("console", f"the console log has {len(booted)} audit lines with the booted secpol.bin's sha256, not 1, so "
                        f"it cannot be tied to this image")
    elif booted[0].split()[-1] != sum_:
        fail("console", f"the console log's guest booted secpol.bin sha256 {booted[0].split()[-1]}, not this image's "
                        f"stamped {sum_}: it is another image's boot")
    start_lines = [ln for ln in console if "TMAUDIT RAW start: " in ln]
    started = [re.match(r"(?:\$ )?TMAUDIT RAW start: variant (\S+)(?:\s|$)", ln) for ln in start_lines]
    if len(started) != 1 or started[0] is None:
        fail("console", f"the console log has {len(start_lines)} lines with the audit's start, not exactly 1 of the "
                        f"form '[$ ]TMAUDIT RAW start: variant V ...'")
    elif started[0].group(1) != variant:
        fail("console", f"the console log's audit ran on variant {started[0].group(1)}, not this image's {variant}: it "
                        f"is another image's boot")
    end_lines = [ln for ln in console if "TMAUDIT END" in ln]
    ended = [re.fullmatch(r"TMAUDIT END pass=(\d+) fail=(\d+)", ln) for ln in end_lines]
    if len(ended) != 1 or ended[0] is None:
        fail("console", f"the console log has {len(end_lines)} lines with the audit's end, not exactly 1 of the form "
                        f"'TMAUDIT END pass=N fail=M'")
    elif int(ended[0].group(2)) != 0:
        fail("console", f"the console log's audit ended with fail={ended[0].group(2)}, not fail=0: a boot whose audit "
                        f"failed vouches for no image")
    elif int(ended[0].group(1)) == 0:
        fail("console", "the console log's audit ended with pass=0: an audit that checked nothing vouches for no image")
    raw = [ln for ln in console if ln.startswith(f"TMAUDIT RAW binary: {SHIPPED_PATH} sha256 ")]
    shipped_set = [ln for ln in console if ln.startswith(("TMAUDIT PASS shipped-set:", "TMAUDIT FAIL shipped-set:"))]
    if len(raw) != 1:
        fail("guest-binary", f"the console log has {len(raw)} audit lines with the guest's {SHIPPED_PATH} sha256, not 1")
    else:
        guest = raw[0].split()[-1]
        print(f"guest: {SHIPPED_PATH} sha256 {guest}")
        if guest != built:
            fail("guest-binary", f"the guest's {SHIPPED_PATH} has sha256 {guest}, not the built binary's {built}")
    if len(shipped_set) != 1 or not shipped_set[0].startswith("TMAUDIT PASS"):
        fail("guest-binary", f"the audit's shipped-set check did not pass once: {shipped_set}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for name in ("--binary", "--experiment", "--sqlite-obj", "--source", "--readelf", "--objdump"):
        ap.add_argument(name, required=True)
    ap.add_argument("--image-dir")
    ap.add_argument("--console")
    a = ap.parse_args(argv)
    if bool(a.image_dir) != bool(a.console):
        print("SHIPPED BINARY CHECK ERROR: --image-dir and --console go together")
        return 2
    problems = []
    try:
        built = check_binary(a, problems)
        if a.image_dir:
            check_image(a, built, problems)
    except ToolError as e:
        print(f"SHIPPED BINARY CHECK ERROR: {e}")
        return 2
    for p in problems:
        print(f"FAIL: {p}")
    if problems:
        print(f"SHIPPED BINARY CHECK FAIL: {len(problems)} problem(s)")
        return 1
    print("SHIPPED BINARY CHECK PASS" + (" (binary and image)" if a.image_dir else " (binary)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
