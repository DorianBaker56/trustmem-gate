#!/usr/bin/env python3
"""qnx/harden.py's anchors: every edit of mkqnximage's generated build files finds its lines by their SHA-256, and a
changed, missing or doubled anchor line, or one that is only part of a longer line, stops the whole edit with no
output/build/harden.ok, the marker qnx/make-image.sh requires before it stamps an image.

    python3 -I tests/test_harden_anchors.py

The generated files are QNX's and are not in this repository, so this test holds none of their lines. It runs
harden.py's own postgen, unchanged, on a stand-in build folder: each digest in harden.ANCHORS is swapped for the digest
of a stand-in line, written into the file the anchor names. Cases:
  table               every anchor names one of the generated files, 1 or 2 lines and a SHA-256; no digest twice
  clean/<conf>        every anchor once: exit 0, and every file and harden.ok exactly as the oracle below expects
                      (demo: the demo image's settings; test: sshd's log and G19's broken profile; p8: P8)
  <anchor>/changed    that anchor's first line with its last character changed: exit 1, "found 0"
  <anchor>/doubled    that anchor's lines twice: exit 1, "found 2"
  <anchor>/prefixed   that anchor's first line at the end of a longer line: exit 1, "found 0"
  <anchor>/suffixed   that anchor's first line at the start of a longer line: exit 1, "found 0"
Each failing case must print "HARDEN FAIL: <file>: expected exactly one anchor <name>" and leave no harden.ok, though
one was there before it ran.
  edge/<case>         the search's edges, through harden.py's own Edits on one small file each: an anchor of one or
                      two lines as the file's first or last whole lines is found and edited; a copy on a last line
                      with no newline after it is counted (two copies stop the edit) but never edited, whether it is
                      a one-line anchor or the second line of a two-line one; a line that differs from the anchor only
                      by a space before or after is not the anchor; a block with no body line or two, or whose "}" is
                      the file's last whole line, is removed through its own "}" only; a block whose "}" is missing,
                      or is a last line with no newline after it, stops the edit. A stopped edit leaves the file as
                      it was.
Exit 0 only if every case holds.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("harden", os.path.join(ROOT, "qnx", "harden.py"))
harden = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harden)
REAL = dict(harden.ANCHORS)
FILES = ("startup.sh", "system.build", "ifs.build", "passwd", "group", "data.build")
PAM_LINES = ["owner:trustmem_owner_t", "agent:user_agent_t"]

# The oracle: what postgen does with each anchor's lines (written here, not read from harden.py).
REMOVED = {"console-root-shell", "qconn-start", "qconn-binary", "setuid-login", "setuid-su", "setuid-passwd",
           "setuid-ping", "setuid-traceroute", "setuid-traceroute6", "launcher-pidin-link", "splsh-link",
           "secpollaunch-binary", "passwd-prerootish", "passwd-rootish", "tokens-dir", "prerootish-home",
           "prerootish-ssh", "rootish-home"}
BLOCKS = {"rootish-allowed-file", "pam-map-file", "secpollaunch-rootish-cfg", "secpollaunch-prerootish-cfg",
          "tokens-rootish-file", "rootish-profile-file"}
CONFS = {
    "demo": dict(HARDEN="yes", BREAK="none", SSHD_LOG="no", ROOT_LOGIN="no", ALLOW_USERS="agent", EXTRA_KEYS="",
                 MUTABLE="no", VARIANT="stand-in"),
    "test": dict(HARDEN="yes", BREAK="G19", SSHD_LOG="yes", ROOT_LOGIN="prohibit-password",
                 ALLOW_USERS="agent agenttest", EXTRA_KEYS="", MUTABLE="no", VARIANT="stand-in"),
    "p8": dict(HARDEN="yes", BREAK="P8", SSHD_LOG="no", ROOT_LOGIN="no", ALLOW_USERS="agent", EXTRA_KEYS="",
               MUTABLE="no", VARIANT="stand-in"),
}
EDITS = {"demo": 32, "test": 34, "p8": 32}


def standin(key):
    if key == "sshd-start":
        return ["stand-in sshd-start -f config"]
    return [f"stand-in {key} line {j + 1}" for j in range(REAL[key][1])]


def digest(lines):
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def keys_of(name):
    return [k for k in REAL if REAL[k][0] == name]


def write_input(root, change=None):
    """The stand-in build folder; change(key, lines) may return other lines for one anchor's stand-in."""
    build = os.path.join(root, "output", "build")
    os.makedirs(build)
    for name in FILES:
        lines = [f"# stand-in {name}"]
        for key in keys_of(name):
            s = standin(key)
            if change:
                s = change(key, s)
            lines += s + [f"body of {key}", "}"]
        with open(os.path.join(build, name), "w") as f:
            f.write("\n".join(lines + [f"# end of {name}"]) + "\n")
    with open(os.path.join(build, "shadow"), "w") as f:
        f.write("root:stand-in\nrootish:stand-in\nowner:stand-in\n")
    with open(os.path.join(root, "pam-map.txt"), "w") as f:
        f.write("# the map\n" + "\n".join(PAM_LINES) + "\n")
    return build


def expected(conf):
    out = {}
    for name in FILES:
        lines = [f"# stand-in {name}"]
        for key in keys_of(name):
            s, body = standin(key), [f"body of {key}", "}"]
            if key in REMOVED:
                lines += body
            elif key in BLOCKS:
                pass
            elif key == "pam-heading":
                lines += s + [standin("pam-map-file")[0]] + PAM_LINES + ["}"] + body
            elif key == "passwd-agent":
                lines += s + ["trustmem:x:1010:1010:trustmem:/data/trustmem:/bin/false"] + body
            elif key == "group-agent":
                lines += s + ["trustmem::1010:", "tmowner::1011:owner"] + body
            elif key == "authorized-keys-file":
                lines += (s if conf["BREAK"] == "P8" else ["AuthorizedKeysFile /system/etc/ssh/keys/%u"]) + body
            elif key == "permit-user-environment":
                lines += ["PermitUserEnvironment no"] + body
            elif key == "permit-root-login":
                lines += [f"PermitRootLogin {conf['ROOT_LOGIN']}"] + body
            elif key == "sshd-config-end":
                lines += [s[0], f"AllowUsers {conf['ALLOW_USERS']}", "AuthenticationMethods publickey",
                          "KbdInteractiveAuthentication no", "PermitUserRC no", "DisableForwarding yes"]
                if conf["BREAK"] != "P8":
                    lines += ["Match User agent", "\tForceCommand /system/bin/trustmem serve --via /dev/trustmem"]
                lines += [s[1]] + body
            elif key == "profile-file":
                lines += (["[perms=0666] " + s[0]] if conf["BREAK"] == "G19" else s) + body
            elif key == "sshd-start":
                lines += (["stand-in sshd-start -D -e -f config &"] if conf["SSHD_LOG"] == "yes" else s) + body
            else:
                raise KeyError(f"no oracle for the anchor {key}: add one to this test")
        out[name] = "\n".join(lines + [f"# end of {name}"]) + "\n"
    out["shadow"] = "root:stand-in\nowner:stand-in\n"
    return out


def run_postgen(root, conf):
    """harden.postgen in root, with the stand-in digests; returns (exit code, what it printed)."""
    fake = {k: (name, n, digest(standin(k))) for k, (name, n, _) in REAL.items()}
    here, out, saved = os.getcwd(), io.StringIO(), harden.ANCHORS
    harden.ANCHORS = fake
    os.chdir(root)
    try:
        with contextlib.redirect_stdout(out):
            harden.postgen(dict(conf, PAM_MAP=os.path.join(root, "pam-map.txt")))
        code = 0
    except SystemExit as e:
        code = e.code
    finally:
        os.chdir(here)
        harden.ANCHORS = saved
    return code, out.getvalue()


def edge_cases(tmp, record):
    """The search's edges (see the docstring), each on a file named edge in a folder of its own."""
    a, pair = "stand-in edge anchor", ["stand-in edge pair 1", "stand-in edge pair 2"]
    one = ("one", lambda e: e.edit_at("edge", 1, digest([a]), "anchor edge", lambda old: ["edited"], "an edge"))
    two = ("two", lambda e: e.edit_at("edge", 2, digest(pair), "anchor edge", lambda old: ["edited"], "an edge"))
    block = ("block", lambda e: e.remove_block("edge-block", "a block"))
    p = "\n".join(pair)
    found = "HARDEN FAIL: edge: expected exactly one anchor edge (an edge), found {}"
    bfound = "HARDEN FAIL: edge: expected exactly one anchor edge-block (a block), found {}"
    last = "HARDEN FAIL: edge: the anchor edge (an edge) is the file's last line, with no newline after it"
    brace = "HARDEN FAIL: edge: no closing '}' after anchor edge-block"
    # name: (call, the file, the file wanted after it, or None and the message wanted)
    cases = {
        "first-line": (one, f"{a}\nnext\n", "edited\nnext\n"),
        "last-line": (one, f"first\n{a}\n", "first\nedited\n"),
        "only-line": (one, f"{a}\n", "edited\n"),
        "first-two-lines": (two, f"{p}\nnext\n", "edited\nnext\n"),
        "last-two-lines": (two, f"first\n{p}\n", "first\nedited\n"),
        "doubled-first-last": (one, f"{a}\nmiddle\n{a}\n", None, found.format(2)),
        "doubled-unterminated": (one, f"first\n{a}\nmiddle\n{a}", None, found.format(2)),
        "only-unterminated": (one, f"first\n{a}", None, last),
        "pair-only-unterminated": (two, f"first\n{p}", None, last),
        "pair-doubled-unterminated": (two, f"{p}\nmiddle\n{p}", None, found.format(2)),
        "trailing-space": (one, f"first\n{a} \nnext\n", None, found.format(0)),
        "leading-space": (one, f"first\n {a}\nnext\n", None, found.format(0)),
        "block-no-body": (block, f"first\n{a}\n}}\nnext\n}}\n", "first\nnext\n}\n"),
        "block-two-body": (block, f"first\n{a}\nbody 1\nbody 2\n}}\nnext\n}}\n", "first\nnext\n}\n"),
        "block-brace-last-line": (block, f"first\n{a}\nbody\n}}\n", "first\n"),
        "block-doubled": (block, f"{a}\n}}\n{a}\n}}\n", None, bfound.format(2)),
        "block-no-brace": (block, f"first\n{a}\nbody\n", None, brace),
        "block-brace-unterminated": (block, f"first\n{a}\nbody\n}}", None, brace),
    }
    saved = harden.ANCHORS
    harden.ANCHORS = {"edge-block": ("edge", 1, digest([a]))}
    try:
        for name, (call, text, want, *msg) in cases.items():
            build = os.path.join(tmp, "edge-" + name)
            os.makedirs(build)
            path = os.path.join(build, "edge")
            with open(path, "w") as f:
                f.write(text)
            out, code = io.StringIO(), 0
            with contextlib.redirect_stdout(out):
                try:
                    call[1](harden.Edits(build))
                except SystemExit as e:
                    code = e.code
            with open(path) as f:
                got = f.read()
            problems = []
            if want is not None:
                if code != 0:
                    problems.append(f"exit {code}: {out.getvalue().strip()[-200:]!r}")
                elif got != want:
                    problems.append(f"the file is {got!r}, not {want!r}")
            else:
                if code != 1:
                    problems.append(f"exit {code}")
                if msg[0] not in out.getvalue():
                    problems.append(f"no {msg[0]!r} in {out.getvalue().strip()[-200:]!r}")
                if got != text:
                    problems.append(f"the file changed to {got!r}")
            record(f"edge/{name}", problems)
    finally:
        harden.ANCHORS = saved


def main():
    results = []

    def record(name, problems):
        results.append((name, problems))
        print(f"ok      {name}" if not problems else f"WRONG   {name}: {'; '.join(problems)}")

    problems = []
    if not REAL:
        problems.append("harden.ANCHORS is empty")
    for key, (name, n, d) in REAL.items():
        if name not in FILES or n not in (1, 2) or not re.fullmatch(r"[0-9a-f]{64}", d):
            problems.append(f"{key}: {name!r}, {n!r}, {d!r} is not (generated file, 1 or 2 lines, SHA-256)")
    for name in FILES:
        ds = [REAL[k][2] for k in keys_of(name)]
        if len(ds) != len(set(ds)):
            problems.append(f"{name}: a digest is given twice")
    record("table", problems)

    with tempfile.TemporaryDirectory() as tmp:
        for cname, conf in CONFS.items():
            root = os.path.join(tmp, "clean-" + cname)
            build = write_input(root)
            code, out = run_postgen(root, conf)
            problems = [] if code == 0 else [f"exit {code}: {out.strip()[-300:]}"]
            if not problems:
                for name, text in expected(conf).items():
                    with open(os.path.join(build, name)) as f:
                        got = f.read()
                    if got != text:
                        problems.append(f"{name} differs from the oracle")
                with open(os.path.join(build, "harden.ok")) as f:
                    ok_lines = f.read().split("\n")
                edits = [x for x in ok_lines if x.startswith("edit ")]
                if ok_lines[0] != "variant stand-in" or len(edits) != EDITS[cname]:
                    problems.append(f"harden.ok has {ok_lines[0]!r} and {len(edits)} edits, not {EDITS[cname]}")
                if f"HARDEN OK: {EDITS[cname]} edits for stand-in" not in out:
                    problems.append(f"no 'HARDEN OK: {EDITS[cname]} edits' in {out.strip()[-200:]!r}")
            record(f"clean/{cname}", problems)

        def changed(s):
            return [s[0][:-1] + ("X" if s[0][-1] != "X" else "Y")] + s[1:]

        forms = {"changed": (changed, 0), "doubled": (lambda s: s + ["body of a copy", "}"] + s, 2),
                 "prefixed": (lambda s: ["# " + s[0]] + s[1:], 0), "suffixed": (lambda s: [s[0] + " #"] + s[1:], 0)}
        for key in REAL:
            for form, (fn, found) in forms.items():
                root = os.path.join(tmp, f"{key}-{form}")
                build = write_input(root, change=lambda k, s: fn(s) if k == key else s)
                with open(os.path.join(build, "harden.ok"), "w") as f:
                    f.write("variant stale\n")
                code, out = run_postgen(root, CONFS["test"])
                problems = []
                if code != 1:
                    problems.append(f"exit {code}")
                want = f"HARDEN FAIL: {REAL[key][0]}: expected exactly one anchor {key} ("
                if want not in out or f"), found {found}" not in out:
                    problems.append(f"no {want!r}...found {found} in {out.strip()[-200:]!r}")
                if os.path.exists(os.path.join(build, "harden.ok")):
                    problems.append("harden.ok is there")
                record(f"{key}/{form}", problems)

        edge_cases(tmp, record)

    wrong = [n for n, p in results if p]
    if wrong:
        print(f"HARDEN ANCHORS TEST FAIL: {len(wrong)} of {len(results)} cases wrong")
        return 1
    print(f"HARDEN ANCHORS TEST PASS: {len(results)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
