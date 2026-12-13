"""The QNX shipped-binary check, qnx/shipped_binary_check.py, on stand-in fixtures built here with the C compiler and
read with the build's readelf and objdump.

The check itself reads the QNX build with the SDP's readelf and objdump. This test exercises every rule and every
refusal on stand-ins, so each CI run checks them all:
  - a clean "shipped" binary: imports the three gate calls from a stub libsecpol.so.1, links a stub
    libonnxruntime.so.1, calls statvfs from refuse_shared_fs, and links a fake SQLite object whose
    setDeviceCharacteristics calls fstatvfs (as SQLite's QNX code does);
  - one broken binary per refusal, each the clean source with one change (-D...);
  - one broken input per control (too few imports; a stripped binary with more PLT stubs than the function count's
    bar, so the stubs must not count; a fixed-address binary; a SQLite object too small, without sqlite3_open_v2, not
    the one linked in, or holding trustmem's main and guard; a library missing from NEEDED; a source without a render
    constant), each of which must fail the check, never pass it;
  - a stand-in readelf (the real one, but with no relocations listed, or with fstatvfs's import given a non-zero value
    as a canonical PLT entry has), so the relocation listing's control and the import-value rule each see their case;
  - an "experiment" binary holding the render texts read from src/trustmem.cpp, the control;
  - a fake image folder (stamp, secpol.bin, system.build, the shipped manifest) and console log, with one broken
    copy per image refusal.
Each case must give its exit code, and its FAIL lines must carry exactly its tags, each with its text, so no case is
satisfied by another rule's failure. A missing file must stop the check (exit 2). Exits non-zero on any wrong case.

    test_shipped_binary_check_qnx.py --cc CC [--readelf readelf] [--objdump objdump]
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKER = os.path.join(ROOT, "qnx", "shipped_binary_check.py")
SOURCE = os.path.join(ROOT, "src", "trustmem.cpp")
sys.path.insert(0, os.path.join(ROOT, "qnx"))  # -I leaves the script's folder off the path
import shipped_binary_check as SBC  # noqa: E402

N_IMPORTS = 60   # stub imports, so the import-count control holds on a small fixture
N_SQLITE = 120   # fake SQLite functions, so the function-count controls hold
N_FILLER = 120   # the shipped binary's own functions, so its count control holds with a small SQLite object too
N_PLT = 120      # imports the stripped binary calls directly: more PLT stubs than the function count's bar of 100

STUB_SECPOL = """
int secpol_resmgr_attach(void) { return 1; }
int resmgr_attach(void) { return 2; }
int procmgr_ability_create(void) { return 3; }
int iofunc_client_info_able(void) { return 4; }
int devctl(void) { return 6; }
"""
STUB_SHIM = "int statvfs_shim_marker(void) { return 5; }\n"

SHIPPED = r"""
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
int secpol_resmgr_attach(void);
int resmgr_attach(void);
int procmgr_ability_create(void);
int iofunc_client_info_able(void);
int devctl(void);
int statvfs_shim_marker(void);
int sqlite_entry(int fd);
%(import_decls)s
#ifdef MANY_PLT
%(plt_decls)s
#endif
typedef int (*fn)(void);
#ifdef NO_ORT_IMPORTS
static fn imports[] = { procmgr_ability_create };
#else
static fn imports[] = { %(import_refs)s };
#endif
%(fillers)s
typedef int (*filler_fn)(int);
static filler_fn fillers[] = { %(filler_refs)s };
#ifdef STATIC_POINTER
static int (*volatile fstatvfs_ptr)(int, struct statvfs*) = fstatvfs;  /* a data relocation, not a GOT entry */
#endif

__attribute__((noinline)) int refuse_shared_fs(const char* path) {
    int r = 0;
#if defined(GUARD_FSTATVFS)
    struct statvfs v;
    int fd = open(path, O_RDONLY);
    r += fstatvfs(fd, &v);
#elif defined(GUARD_NONE)
    r += path[0];
#else
    struct statvfs v;
    r += statvfs(path, &v);
#endif
#ifdef GUARD_STATFS
    struct statfs f;
    r += statfs(path, &f);
#endif
#ifdef GUARD_DEVCTL
    r += devctl();
#endif
#ifdef GUARD_ADDRESS
    struct statvfs w;
    int (*volatile via)(int, struct statvfs*) = fstatvfs;  /* a call through a pointer: no call site to read */
    r += via(open(path, O_RDONLY), &w);
#endif
#ifdef GUARD_DEVCTL_ADDRESS
    int (*volatile dv)(void) = devctl;  /* devctl through a pointer */
    r += dv();
#endif
#ifdef STATIC_POINTER
    struct statvfs sw;
    r += fstatvfs_ptr(open(path, O_RDONLY), &sw);
#endif
    return r;
}

int main(int argc, char** argv) {
    int r = 0;
#ifdef NO_SECPOL
    r += resmgr_attach();
#else
    r += secpol_resmgr_attach();
#endif
#ifndef NO_ABILITY
    r += procmgr_ability_create();
#endif
#ifndef NO_ABLE
    r += iofunc_client_info_able();
#endif
    r += devctl();  /* the owner client's devctl, as in trustmem: not the guard's */
#ifdef GUARD_NONE
    struct statvfs v;
    r += statvfs(argv[0], &v);
#endif
#ifdef TAKE_STATFS
    int (*volatile taken)(const char*, struct statfs*) = statfs;  /* imported, never called directly */
    r += taken != 0;
#endif
#ifdef SHIM_LINK
    r += statvfs_shim_marker();
#endif
#ifdef SHIM_NAME
    r += getenv("TRUSTMEM_TEST_STATVFS_TYPE") != 0;
#endif
#ifdef RENDER
%(render_puts)s
#endif
#ifdef MANY_PLT
%(plt_calls)s
#endif
    r += refuse_shared_fs(argv[0]);
    r += sqlite_entry(argc);
    for (unsigned i = 0; i < sizeof imports / sizeof imports[0]; i++) r += imports[i]();
    for (unsigned i = 0; i < sizeof fillers / sizeof fillers[0]; i++) r += fillers[i](argc);
    return r;
}
"""

FAKE_SQLITE = r"""
#include <sys/statvfs.h>
__attribute__((noinline)) static int setDeviceCharacteristics(int fd) {
    struct statvfs v;
    return fstatvfs(fd, &v) == 0 ? (int)v.f_bsize : 0;
}
int sqlite_entry(int fd) { return setDeviceCharacteristics(fd); }
#ifndef NO_OPEN
int sqlite3_open_v2(void) { return 7; }
#endif
%(dummies)s
"""


READELF_WRAPPER = r"""import re, subprocess, sys
real, mode, args = %(real)s, %(mode)s, sys.argv[1:]
if mode == "no-relocs" and "-r" in args:
    print("\nThere are no relocations in this file.")
    sys.exit(0)
r = subprocess.run([real, *args], capture_output=True, text=True)
out = r.stdout
if mode == "value-fstatvfs" and "--dyn-syms" in args:
    out = "".join(re.sub(r"^(\s*\d+: )0{16}( .* UND fstatvfs\b)", r"\g<1>0000000000401030\g<2>", ln)
                  for ln in out.splitlines(keepends=True))
sys.stdout.write(out)
sys.stderr.write(r.stderr)
sys.exit(r.returncode)
"""


def readelf_wrapper(d, real, mode):
    """A stand-in readelf, D/readelf-MODE: MODE no-relocs lists no relocations for -r; MODE value-fstatvfs gives
    fstatvfs's import the value 0x401030 in --dyn-syms. Every other call is the real readelf's."""
    path = os.path.join(d, f"readelf-{mode}")
    with open(path, "w") as f:
        f.write(f"#!{sys.executable} -I\n" + READELF_WRAPPER % {"real": repr(real), "mode": repr(mode)})
    os.chmod(path, 0o755)
    return path


def c_string(b):
    s = b.decode("ascii")  # the render texts are ASCII; json.dumps gives C-compatible escapes for it
    return json.dumps(s)


def sh(argv, cwd):
    r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"SHIPPED BINARY CHECK TEST FAIL: fixture build failed: {' '.join(argv)}\n{r.stderr[-800:]}")


def build_fixtures(cc, d):
    """Writes and compiles every fixture into D; returns {name: path}."""
    texts = SBC.render_texts(SOURCE)
    if sorted(texts) != sorted(SBC.RENDER_CONSTANTS):
        raise SystemExit(f"SHIPPED BINARY CHECK TEST FAIL: src/trustmem.cpp gives {sorted(texts)}, not all of "
                         f"{SBC.RENDER_CONSTANTS}")
    render = list(texts.values()) + list(SBC.RENDER_MESSAGES)
    with open(os.path.join(d, "secpol.c"), "w") as f:
        f.write(STUB_SECPOL)
    with open(os.path.join(d, "ort.c"), "w") as f:
        f.write("".join(f"int ort_import_{i}(void) {{ return {i}; }}\n" for i in range(N_IMPORTS)))
    with open(os.path.join(d, "shim.c"), "w") as f:
        f.write(STUB_SHIM)
    with open(os.path.join(d, "plt.c"), "w") as f:
        f.write("".join(f"int plt_import_{i}(void) {{ return {i}; }}\n" for i in range(N_PLT)))
    def dummies(prefix, n):
        return "".join(f"int {prefix}_{i}(int x) {{ return x + {i}; }}\n" for i in range(n))
    for name, text in (("fake_sqlite.c", dummies("sqlite_dummy", N_SQLITE)), ("small_sqlite.c", dummies("sqlite_dummy", 3)),
                       ("other_sqlite.c", dummies("other_dummy", N_SQLITE)),
                       # SQLite's object with trustmem's main and guard in it (a unity build): every name is the
                       # binary's, so only the own-code control can tell.
                       ("mixed_sqlite.c", dummies("sqlite_dummy", N_SQLITE) + "int main(void) { return 0; }\n"
                        "int refuse_shared_fs(const char* p) { return p[0]; }\n")):
        with open(os.path.join(d, name), "w") as f:
            f.write(FAKE_SQLITE % {"dummies": text})
    with open(os.path.join(d, "shipped.c"), "w") as f:
        f.write(SHIPPED % {
            "import_decls": "".join(f"int ort_import_{i}(void);\n" for i in range(N_IMPORTS)),
            "import_refs": ", ".join(f"ort_import_{i}" for i in range(N_IMPORTS)),
            "fillers": "".join(f"int trustmem_filler_{i}(int x) {{ return x * {i + 2}; }}\n" for i in range(N_FILLER)),
            "filler_refs": ", ".join(f"trustmem_filler_{i}" for i in range(N_FILLER)),
            "plt_decls": "".join(f"int plt_import_{i}(void);\n" for i in range(N_PLT)),
            "plt_calls": "".join(f"    r += plt_import_{i}();\n" for i in range(N_PLT)),
            "render_puts": "\n".join(f"    puts({c_string(t)});" for t in render)})
    for lib, src in (("libsecpol.so.1", "secpol.c"), ("libonnxruntime.so.1", "ort.c"),
                     ("statvfs_shim_qnx.so", "shim.c"), ("libother.so.1", "ort.c"), ("libnotsecpol.so.1", "secpol.c"),
                     ("libplt.so.1", "plt.c")):
        sh([cc, "-shared", "-fPIC", f"-Wl,-soname,{lib}", src, "-o", lib], d)
    for obj, src, defs in (("sqlite3.o", "fake_sqlite.c", []), ("small-sqlite.o", "small_sqlite.c", []),
                           ("no-open-sqlite.o", "fake_sqlite.c", ["-DNO_OPEN"]), ("other-sqlite.o", "other_sqlite.c", []),
                           ("mixed-sqlite.o", "mixed_sqlite.c", [])):
        sh([cc, "-O0", "-fPIE", *defs, "-c", src, "-o", obj], d)
    secpol, ort = "-l:libsecpol.so.1", "-l:libonnxruntime.so.1"
    variants = {  # name: (defines, SQLite object, libraries, extra link flags)
        "clean": ([], "sqlite3.o", [secpol, ort], []),
        "no-secpol": (["-DNO_SECPOL"], "sqlite3.o", [secpol, ort], []),
        "no-ability": (["-DNO_ABILITY"], "sqlite3.o", [secpol, ort], []),
        "no-able": (["-DNO_ABLE"], "sqlite3.o", [secpol, ort], []),
        "shim-link": (["-DSHIM_LINK"], "sqlite3.o", [secpol, ort, "-l:statvfs_shim_qnx.so"], []),
        "shim-name": (["-DSHIM_NAME"], "sqlite3.o", [secpol, ort], []),
        "guard-fstatvfs": (["-DGUARD_FSTATVFS"], "sqlite3.o", [secpol, ort], []),
        "guard-statfs": (["-DGUARD_STATFS"], "sqlite3.o", [secpol, ort], []),
        "guard-none": (["-DGUARD_NONE"], "sqlite3.o", [secpol, ort], []),
        "guard-devctl": (["-DGUARD_DEVCTL"], "sqlite3.o", [secpol, ort], []),
        "guard-address": (["-DGUARD_ADDRESS"], "sqlite3.o", [secpol, ort], []),
        "guard-devctl-address": (["-DGUARD_DEVCTL_ADDRESS"], "sqlite3.o", [secpol, ort], []),
        "static-pointer": (["-DSTATIC_POINTER"], "sqlite3.o", [secpol, ort], []),
        "take-statfs": (["-DTAKE_STATFS"], "sqlite3.o", [secpol, ort], []),
        "render": (["-DRENDER"], "sqlite3.o", [secpol, ort], []),
        "experiment": (["-DRENDER"], "sqlite3.o", [secpol, ort], []),
        # The controls' broken inputs.
        "few-imports": (["-DNO_ORT_IMPORTS"], "sqlite3.o", [secpol, ort], []),
        "stripped": (["-DMANY_PLT"], "sqlite3.o", [secpol, ort, "-l:libplt.so.1"], ["-s"]),
        "no-pie": ([], "sqlite3.o", [secpol, ort], []),  # built without -pie below: a fixed-address binary
        "small-sqlite": ([], "small-sqlite.o", [secpol, ort], []),
        "no-open": ([], "no-open-sqlite.o", [secpol, ort], []),
        # NEEDED without libonnxruntime, or without libsecpol: the same imports from a library of another name.
        "no-ort": ([], "sqlite3.o", [secpol, "-l:libother.so.1"], []),
        "no-libsecpol": ([], "sqlite3.o", ["-l:libnotsecpol.so.1", ort], []),
    }
    out = {}
    for name, (defs, obj, libs, extra) in variants.items():
        pie = ["-fno-PIE", "-no-pie"] if name == "no-pie" else ["-fPIE", "-pie"]
        sh([cc, "-O0", "-fno-inline", *pie, *defs, "shipped.c", obj, *extra, "-Wl,--no-as-needed", "-L.",
            *libs, "-o", name], d)
        out[name] = os.path.join(d, name)
    for obj in ("sqlite3.o", "small-sqlite.o", "no-open-sqlite.o", "other-sqlite.o", "mixed-sqlite.o"):
        out[obj] = os.path.join(d, obj)
    # The source without one of the render constants (the render control).
    src = open(SOURCE, encoding="utf-8").read()
    decl = "const char* const kWarning ="
    if src.count(decl) != 1:
        raise SystemExit(f"SHIPPED BINARY CHECK TEST FAIL: {decl!r} is not in src/trustmem.cpp once")
    out["no-warning.cpp"] = os.path.join(d, "no-warning.cpp")
    with open(out["no-warning.cpp"], "w", encoding="utf-8") as f:
        f.write(src.replace(decl, "const char* const kWarnin_ ="))
    return out


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def make_image(d, name, packed_binary, built_binary, kind="secure", variant="demo", secpol_ok=True,
               manifest_binary=None, guest=None, raw_lines=1, shipped_set=("PASS",), stamp_extra="", packs=1,
               console_policy=None, policy_lines=1, console_variant=None, start_lines=1, start_prefix="$ ",
               end_lines=("TMAUDIT END pass=13 fail=0",)):
    """A fake qemu-pol folder and console log, as qnx/make-image.sh and qnx/audit.py leave them. By default the console
    log is the stamped image's boot: its policy line carries the stamp's hash and its start line the stamp's variant,
    after the console shell's prompt "$ " (the shell prints it just before the audit's first line), and it ends with a
    passing audit's END line. end_lines are the log's END lines, written as given."""
    img = os.path.join(d, "img-" + name)
    st = os.path.join(img, "local", "tm-system")
    os.makedirs(os.path.join(st, "libexec"))
    os.makedirs(os.path.join(img, "output", "build"))
    shutil.copy(packed_binary, os.path.join(st, "libexec", "trustmem"))
    with open(os.path.join(st, "manifest.txt"), "w") as f:
        f.write(f"{'0' * 64}  /system/bin/trustmem\n{sha256(manifest_binary or packed_binary)}  "
                f"{SBC.SHIPPED_PATH}\n")
    with open(os.path.join(img, "output", "build", "secpol.bin"), "wb") as f:
        f.write(b"compiled policy " + name.encode())
    pol = sha256(os.path.join(img, "output", "build", "secpol.bin"))
    stamped = pol if secpol_ok else "f" * 64
    with open(os.path.join(img, "output", "checked.txt"), "w") as f:
        f.write(f"{kind} {stamped} {variant}{stamp_extra}\n")
    with open(os.path.join(img, "output", "build", "system.build"), "w") as f:
        f.write("[uid=0 gid=0 type=dir dperms=0755] libexec/trustmem\n"
                + f"[uid=0 gid=0 perms=0555] {SBC.PACKED}={st}/libexec/trustmem\n" * packs
                + f"[uid=0 gid=0 perms=0555] bin/trustmem={st}/trustmem.sh\n")
    con = os.path.join(d, f"console-{name}.log")
    with open(con, "w", newline="") as f:
        for _ in range(start_lines):
            f.write(f"{start_prefix}TMAUDIT RAW start: variant {console_variant or variant} harden yes; audit pid 643090, "
                    f"startup pids [20482, 352271, 643090]\r\n")
        for _ in range(policy_lines):
            f.write(f"TMAUDIT RAW policy: /proc/boot/secpol.bin sha256 {console_policy or stamped}\r\n")
        for _ in range(raw_lines):
            f.write(f"TMAUDIT RAW binary: {SBC.SHIPPED_PATH} sha256 {guest or sha256(built_binary)}\r\n")
        for status in shipped_set:
            f.write(f"TMAUDIT {status} shipped-set: 9 shipped files by the manifest\r\n")
        for ln in end_lines:
            f.write(ln + "\r\n")
    return img, con


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cc", required=True)
    ap.add_argument("--readelf", default="readelf")
    ap.add_argument("--objdump", default="objdump")
    t = ap.parse_args()
    bad = []
    with tempfile.TemporaryDirectory(prefix="shipped-check-") as d:
        fx = build_fixtures(t.cc, d)

        def args(binary, experiment=None, image=None, sqlite="sqlite3.o", source=None, readelf=None):
            a = ["--binary", fx[binary], "--experiment", fx[experiment or "experiment"], "--sqlite-obj", fx[sqlite],
                 "--source", source or SOURCE, "--readelf", readelf or t.readelf, "--objdump", t.objdump]
            if image:
                a += ["--image-dir", image[0], "--console", image[1]]
            return a

        clean = fx["clean"]
        cases = [
            # name, argv, exit, {tag: [texts]}
            ("clean", args("clean"), 0, {}),
            ("no-secpol", args("no-secpol"), 1,
             {"gate": ["does not import secpol_resmgr_attach", "imports resmgr_attach: a node attached that way"]}),
            ("no-ability", args("no-ability"), 1, {"gate": ["does not import procmgr_ability_create"]}),
            ("no-able", args("no-able"), 1, {"gate": ["does not import iofunc_client_info_able"]}),
            ("shim-link", args("shim-link"), 1,
             {"shim": ["needs the test-only shim: NEEDED ['statvfs_shim_qnx.so']", "its bytes hold 'statvfs_shim'"]}),
            ("shim-name", args("shim-name"), 1, {"shim": ["its bytes hold 'TRUSTMEM_TEST_STATVFS'"]}),
            ("guard-fstatvfs", args("guard-fstatvfs"), 1,
             {"type-read": ["fstatvfs reads the file-system type outside SQLite, from refuse_shared_fs",
                            "the guard refuse_shared_fs must read the type through statvfs alone; it calls fstatvfs, "
                            "and statvfs is not imported"]}),
            ("guard-statfs", args("guard-statfs"), 1,
             {"type-read": ["statfs reads the file-system type outside SQLite, from refuse_shared_fs",
                            "it calls statfs, statvfs"]}),
            ("render", args("render"), 1, {"render": [f"holds the experiment build's text {n}"
                                                      for n in SBC.RENDER_CONSTANTS]}),
            ("render-control", args("clean", experiment="clean"), 1,
             {"render-control": [f"{n} (" for n in SBC.RENDER_CONSTANTS]}),
            ("guard-none", args("guard-none"), 1,
             {"type-read": ["statvfs is not called from the guard refuse_shared_fs: callers main",
                            "it calls none, and statvfs is imported"]}),
            ("guard-devctl", args("guard-devctl"), 1,
             {"type-read": ["the guard refuse_shared_fs calls devctl, a second way to read the type"]}),
            ("take-statfs", args("take-statfs"), 1,
             {"type-read": ["statfs is imported but no direct call site was found",
                            "the address of statfs is taken (R_"]}),
            ("guard-address", args("guard-address"), 1, {"type-read": ["the address of fstatvfs is taken (R_"]}),
            ("guard-devctl-address", args("guard-devctl-address"), 1,
             {"type-read": ["the address of devctl is taken (R_"]}),
            # A pointer in data: its relocation is not a GOT entry's (R_X86_64_64 here).
            ("static-pointer", args("static-pointer"), 1, {"type-read": ["the address of fstatvfs is taken (R_"]}),
            ("import-value", args("clean", readelf=readelf_wrapper(d, t.readelf, "value-fstatvfs")), 1,
             {"type-read": ["the address of fstatvfs is taken (its import has value 0x401030"]}),
            ("relocs-control", args("clean", readelf=readelf_wrapper(d, t.readelf, "no-relocs")), 1,
             {"type-read-control": [f"{n} is imported but no dynamic relocation names it"
                                    for n in ("statvfs", "fstatvfs", "devctl")]}),
            ("needed-control", args("no-ort"), 1, {"needed-control": ["libonnxruntime is not among NEEDED"]}),
            # The controls: each broken input must fail the check with the control's own text.
            ("needed-control-secpol", args("no-libsecpol"), 1, {"needed-control": ["libsecpol is not among NEEDED"]}),
            ("imports-control", args("few-imports"), 1, {"imports-control": ["imported names listed, so the listing "
                                                                             "proves nothing"]}),
            # Stripped, nothing can be tied to a function, so the type-read refusals fire too.
            ("functions-control", args("stripped"), 1,
             {"type-read-control": ["objdump listed only", "functions are functions of the binary, so it is not the "
                                    "object linked in"],
              "type-read": ["statvfs is not called from the guard refuse_shared_fs"]}),
            ("pie-control", args("no-pie"), 1,
             {"type-read-control": ["the binary is not position-independent (ELF type EXEC)"]}),
            ("sqlite-small", args("small-sqlite", sqlite="small-sqlite.o"), 1,
             {"type-read-control": ["SQLite's object defines only 6 functions"]}),
            ("sqlite-no-open", args("no-open", sqlite="no-open-sqlite.o"), 1,
             {"type-read-control": ["does not define sqlite3_open_v2, so it is not SQLite's"]}),
            ("sqlite-other-object", args("clean", sqlite="other-sqlite.o"), 1,
             {"type-read-control": [f"only 3 of the object's {N_SQLITE + 3} functions are functions of the binary"]}),
            ("sqlite-mixed-object", args("clean", sqlite="mixed-sqlite.o"), 1,
             {"type-read-control": ["defines main, refuse_shared_fs, trustmem's own code"]}),
            ("render-control-source", args("clean", source=fx["no-warning.cpp"]), 1,
             {"render-control": ["does not give the experiment's kWarning"]}),
            ("image-clean", args("clean", image=make_image(d, "clean", clean, clean)), 0, {}),
            ("image-secure-test", args("clean", image=make_image(d, "kind", clean, clean, kind="secure-test")), 1,
             {"stamp": ["the image's stamp kind is secure-test, not secure: a secure-test image never ships"]}),
            ("image-develop", args("clean", image=make_image(d, "develop", clean, clean, kind="develop")), 1,
             {"stamp": ["the image's stamp kind is develop, not secure"]}),
            ("image-variant", args("clean", image=make_image(d, "variant", clean, clean, variant="demo-g")), 1,
             {"stamp": ["the image's variant is demo-g, not demo"]}),
            ("image-secpol", args("clean", image=make_image(d, "secpol", clean, clean, secpol_ok=False)), 1,
             {"stamp": ["secpol.bin sha256"]}),
            ("image-stamp-words", args("clean", image=make_image(d, "words", clean, clean, stamp_extra=" extra")), 1,
             {"stamp": ["not KIND HASH VARIANT"]}),
            ("image-packs-none", args("clean", image=make_image(d, "packs0", clean, clean, packs=0)), 1,
             {"image-binary": ["system.build packs libexec/trustmem/trustmem 0 times, not once"]}),
            ("image-packs-twice", args("clean", image=make_image(d, "packs2", clean, clean, packs=2)), 1,
             {"image-binary": ["system.build packs libexec/trustmem/trustmem 2 times, not once"]}),
            ("console-other-policy", args("clean", image=make_image(d, "conpol", clean, clean,
                                                                     console_policy="c" * 64)), 1,
             {"console": [f"booted secpol.bin sha256 {'c' * 64}, not this image's stamped"]}),
            ("console-no-policy-line", args("clean", image=make_image(d, "connopol", clean, clean, policy_lines=0)), 1,
             {"console": ["the console log has 0 audit lines with the booted secpol.bin's sha256"]}),
            ("console-two-policy-lines", args("clean", image=make_image(d, "contwopol", clean, clean,
                                                                         policy_lines=2)), 1,
             {"console": ["the console log has 2 audit lines with the booted secpol.bin's sha256"]}),
            ("console-other-variant", args("clean", image=make_image(d, "convar", clean, clean,
                                                                      console_variant="demo-m")), 1,
             {"console": ["the console log's audit ran on variant demo-m, not this image's demo"]}),
            ("console-no-start-line", args("clean", image=make_image(d, "constart", clean, clean, start_lines=0)), 1,
             {"console": ["the console log has 0 lines with the audit's start, not exactly 1"]}),
            ("console-start-no-prompt", args("clean", image=make_image(d, "conbare", clean, clean, start_prefix="")), 0,
             {}),
            ("console-start-other-prefix", args("clean", image=make_image(d, "conjunk", clean, clean,
                                                                           start_prefix="junk ")), 1,
             {"console": ["the console log has 1 lines with the audit's start, not exactly 1 of the form"]}),
            ("console-two-start-lines", args("clean", image=make_image(d, "contwo", clean, clean, start_lines=2)), 1,
             {"console": ["the console log has 2 lines with the audit's start, not exactly 1"]}),
            # The audit's END line (pre-public plan, A item 1): a boot whose audit failed, ran no check, or whose END
            # line is missing, doubled or of another form vouches for no image.
            ("console-end-fail", args("clean", image=make_image(d, "conendfail", clean, clean,
                                                                 end_lines=("TMAUDIT END pass=12 fail=1",))), 1,
             {"console": ["the console log's audit ended with fail=1, not fail=0"]}),
            ("console-end-no-check", args("clean", image=make_image(d, "conendzero", clean, clean,
                                                                     end_lines=("TMAUDIT END pass=0 fail=0",))), 1,
             {"console": ["the console log's audit ended with pass=0"]}),
            ("console-no-end", args("clean", image=make_image(d, "connoend", clean, clean, end_lines=())), 1,
             {"console": ["the console log has 0 lines with the audit's end, not exactly 1"]}),
            ("console-two-end", args("clean", image=make_image(d, "contwoend", clean, clean,
                                                                end_lines=("TMAUDIT END pass=12 fail=1",
                                                                           "TMAUDIT END pass=13 fail=0"))), 1,
             {"console": ["the console log has 2 lines with the audit's end, not exactly 1"]}),
            # The passing END line first: a check that read only the first END line would pass this log.
            ("console-two-end-pass-first",
             args("clean", image=make_image(d, "contwoendp", clean, clean,
                                            end_lines=("TMAUDIT END pass=13 fail=0", "TMAUDIT END pass=12 fail=1"))), 1,
             {"console": ["the console log has 2 lines with the audit's end, not exactly 1"]}),
            ("console-end-other-form", args("clean", image=make_image(d, "conendjunk", clean, clean,
                                                                       end_lines=("$ TMAUDIT END pass=13 fail=0",))), 1,
             {"console": ["the console log has 1 lines with the audit's end, not exactly 1 of the form"]}),
            ("image-packed-other", args("clean", image=make_image(d, "packed", fx["no-able"], clean)), 1,
             {"image-binary": ["the image packs a libexec/trustmem/trustmem with sha256",
                               "the shipped manifest lists /system/libexec/trustmem/trustmem as"]}),
            ("image-manifest-other", args("clean", image=make_image(d, "manifest", clean, clean,
                                                                     manifest_binary=fx["no-able"])), 1,
             {"image-binary": ["the shipped manifest lists /system/libexec/trustmem/trustmem as"]}),
            ("guest-other", args("clean", image=make_image(d, "guest", clean, clean, guest="e" * 64)), 1,
             {"guest-binary": [f"the guest's {SBC.SHIPPED_PATH} has sha256 {'e' * 64}"]}),
            ("guest-no-line", args("clean", image=make_image(d, "noline", clean, clean, raw_lines=0)), 1,
             {"guest-binary": ["the console log has 0 audit lines"]}),
            ("guest-two-lines", args("clean", image=make_image(d, "twolines", clean, clean, raw_lines=2)), 1,
             {"guest-binary": ["the console log has 2 audit lines"]}),
            ("guest-shipped-set-fail", args("clean", image=make_image(d, "setfail", clean, clean,
                                                                       shipped_set=("FAIL",))), 1,
             {"guest-binary": ["the audit's shipped-set check did not pass once"]}),
            ("guest-no-shipped-set", args("clean", image=make_image(d, "setnone", clean, clean, shipped_set=())), 1,
             {"guest-binary": ["the audit's shipped-set check did not pass once: []"]}),
            ("guest-two-shipped-set", args("clean", image=make_image(d, "settwo", clean, clean,
                                                                      shipped_set=("PASS", "FAIL"))), 1,
             {"guest-binary": ["the audit's shipped-set check did not pass once"]}),
        ]
        ran = 0
        for name, argv, want, tags in cases:
            p = subprocess.run([sys.executable, "-I", CHECKER, *argv], capture_output=True, text=True)
            ran += 1
            fails = [ln[len("FAIL: "):] for ln in p.stdout.splitlines() if ln.startswith("FAIL: ")]
            got_tags = {re.match(r"\[([a-z-]+)\]", f).group(1) for f in fails if re.match(r"\[([a-z-]+)\]", f)}
            problems = []
            if p.returncode != want:
                problems.append(f"exit {p.returncode}, must be {want}")
            if got_tags != set(tags):
                problems.append(f"FAIL tags {sorted(got_tags)}, must be {sorted(tags)}")
            for tag, texts in tags.items():
                for text in texts:
                    if not any(f.startswith(f"[{tag}] ") and text in f for f in fails):
                        problems.append(f"no [{tag}] line with {text!r}")
            end = "SHIPPED BINARY CHECK PASS" if want == 0 else "SHIPPED BINARY CHECK FAIL"
            if not any(ln.startswith(end) for ln in p.stdout.splitlines()):
                problems.append(f"no {end!r} line")
            if p.stderr:
                problems.append(f"stderr: {p.stderr[-300:]!r}")
            print(f"{'ok' if not problems else 'WRONG'}   {name}: exit {p.returncode}; FAIL tags {sorted(got_tags)}"
                  + (f"; {'; '.join(problems)}" if problems else ""))
            if problems:
                for ln in p.stdout.splitlines()[-12:]:
                    print(f"        {ln}")
                bad.append(name)
        # A missing file stops the check (exit 2), never a pass or an ordinary FAIL.
        a = args("clean")
        a[a.index("--sqlite-obj") + 1] = os.path.join(d, "no-such.o")
        p = subprocess.run([sys.executable, "-I", CHECKER, *a], capture_output=True, text=True)
        ran += 1
        ok = p.returncode == 2 and "SHIPPED BINARY CHECK ERROR" in p.stdout
        print(f"{'ok' if ok else 'WRONG'}   missing-file: exit {p.returncode} (must be 2)")
        if not ok:
            bad.append("missing-file")
    if ran == 0:
        print("SHIPPED BINARY CHECK TEST FAIL: no case ran")
        return 1
    if bad:
        print(f"SHIPPED BINARY CHECK TEST FAIL: {len(bad)} of {ran} cases wrong: {', '.join(bad)}")
        return 1
    print(f"SHIPPED BINARY CHECK TEST PASS: {ran} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
