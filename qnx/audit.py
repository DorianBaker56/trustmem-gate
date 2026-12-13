"""QNX phase 2, S5: the booted image's audit, one check per item of docs/QNX-PHASE2-PLAN.md 2.6.

  python3 -I /system/etc/trustmem/audit.py /system/etc/trustmem/audit.conf

Run as root by the startup script (post_startup.sh) after the services, the store daemon, the owner's console and the
second secpolpush. Every line it prints starts with TMAUDIT and goes to the console, so QEMU's console log keeps it:
  TMAUDIT PASS <check>: <what was seen>
  TMAUDIT FAIL <check>: <what was seen>
  TMAUDIT RAW <check>: <a line of the raw output the check read>
  TMAUDIT END pass=N fail=M
A check that cannot run (a command missing or refused) is a FAIL with the reason, never a pass (CLAUDE.md rule 4).
Every expectation is the demo image's, fixed here, never read from the image (the manager's condition 4): the demo
image must pass every check, and a test variant's own differences (a root key, agenttest, the test payload, the daemon
not started) show up as FAILs. audit.conf (the image's trustmem.conf) is read only to print the variant's name and to
know which outcome the second secpolpush is meant to have (PUSH2: refused on the demo image, accepted on the mutable
positive control).
"""
import hashlib
import os
import shutil
import stat
import subprocess
import sys

COUNT = {"PASS": 0, "FAIL": 0}
CHILDREN = set()  # the audit's own child processes (pidin, sshd -T, ...): not counted as the image's processes
STORE = "/data/trustmem"
LOGDIR = "/data/var/trustmem"
KEYS_DIR = "/system/etc/ssh/keys"
RELAY = "/system/bin/trustmem serve --via /dev/trustmem"
SHIPPED_EXTRA = {"/system/etc/trustmem/manifest.txt", "/system/etc/trustmem/audit.conf"}
SHIPPED_BINARY = "/system/libexec/trustmem/trustmem"


def out(kind, check, text):
    for i, line in enumerate(str(text).split("\n") or [""]):
        if kind == "RAW" or i == 0:
            print(f"TMAUDIT {kind} {check}: {line}", flush=True)
        else:
            print(f"TMAUDIT {kind} {check}:   {line}", flush=True)


def result(ok, check, text):
    kind = "PASS" if ok else "FAIL"
    COUNT[kind] += 1
    out(kind, check, text)


def run(argv):
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        CHILDREN.add(p.pid)
        text, _ = p.communicate(timeout=60)
        return p.returncode, text
    except (OSError, subprocess.SubprocessError) as e:
        return None, f"{type(e).__name__}: {e}"


def read_conf(path):
    conf = {}
    with open(path) as f:
        for line in f:
            k, sep, v = line.rstrip("\n").partition("=")
            if sep and not k.startswith("#"):
                conf[k] = v
    return conf


def read_lines(path):
    with open(path) as f:
        return [x for x in f.read().split("\n") if x]


# ---------------------------------------------------------------------------------------------------------------------

def processes():
    """[(pid, type, name)] from pidin, or raises."""
    rc, text = run(["pidin", "-f", "a_n"])
    if rc != 0:
        raise RuntimeError(f"pidin exited {rc}: {text[:300]}")
    rows = []
    for line in text.split("\n")[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit():
            rows.append((int(parts[0]), parts[1], parts[2]))
    return rows, text


# The services mkqnximage's startup starts (startup.sh, post_startup.sh), each by the end of its path, and trustmem's.
SERVICES = ["proc/boot/slogger2", "proc/boot/pci-server", "proc/boot/devc-ser8250", "proc/boot/fsevmgr",
            "proc/boot/devb-eide", "system/bin/random", "system/bin/pipe", "system/bin/devc-pty", "system/bin/dumper",
            "system/bin/io-sock", "system/bin/dhcpcd", "system/bin/sshd", "system/bin/mqueue"]


def check_processes(conf, mine):
    try:
        rows, text = processes()
    except RuntimeError as e:
        result(False, "processes", str(e))
        result(False, "types", str(e))
        return
    for line in text.rstrip("\n").split("\n"):
        out("RAW", "pidin", line.rstrip())
    names = [n.lstrip("/") for _, _, n in rows]
    expected = list(SERVICES) + ["system/libexec/trustmem/trustmem", "proc/boot/ksh"]
    missing = [x for x in expected if x not in names]
    present = [x for x in ("system/bin/qconn",) if x in names]
    result(not missing and not present, "processes",
           f"expected {len(expected)} services, missing {missing or 'none'}; qconn running: {bool(present)}")
    # Every process typed (pid 1, procnto itself, has no type) and the roles' types.
    mine = mine | CHILDREN
    untyped = [(p, t, n) for p, t, n in rows if p != 1 and p not in mine and t in ("-", "", "?")]
    console = [(p, t) for p, t, n in rows if n.lstrip("/") == "proc/boot/ksh" and p not in mine]
    daemon = [(p, t) for p, t, n in rows if n.lstrip("/") == "system/libexec/trustmem/trustmem"]
    console_ok = len(console) >= 1 and all(t == "trustmem_owner_t" for _, t in console)
    daemon_ok = len(daemon) == 1 and daemon[0][1] == "trustmem_t"
    own = [(p, t, n) for p, t, n in rows if p in mine]
    result(not untyped and console_ok and daemon_ok, "types",
           f"untyped: {untyped or 'none'}; console shells (ksh not the startup's): {console}; daemon: {daemon}; "
           f"the startup's own processes (not counted): {own}")


def check_accounts(conf, sshd_t):
    try:
        passwd = [x.split(":") for x in read_lines("/etc/passwd")]
        groups = read_lines("/etc/group")
        shadow = {x.split(":")[0]: x for x in read_lines("/etc/shadow")}
        pam = read_lines("/system/etc/pam/pam_secpol_users")
    except OSError as e:
        result(False, "accounts", f"cannot read the account files: {e}")
        return
    users = [p[0] for p in passwd]
    allowed = {"root", "sshd", "owner", "agent", "trustmem"}
    extra = sorted(set(users) - allowed)
    shells = sorted(p[0] for p in passwd if len(p) >= 7 and not p[6].endswith("/false"))
    root_shadow = shadow.get("root")
    # An empty password field means no password, not a locked one (review, 2026-12-06).
    root_locked = root_shadow is None or root_shadow.split(":")[1][:1] in ("*", "!")
    try:
        keys = sorted(os.listdir(KEYS_DIR))
    except OSError as e:
        keys = [f"(cannot list: {e})"]
    allow = sshd_t.get("allowusers", "").split()
    programs = [p for p in ("/system/bin/login", "/system/bin/su", "/system/bin/passwd", "/proc/boot/login",
                            "/proc/boot/su", "/proc/boot/passwd") if os.path.lexists(p)]
    ssh_logins = sorted(set(allow) & set(keys) & set(shells))
    pam_users = sorted(x.split(":")[0] for x in pam if ":" in x and not x.startswith("#"))
    pam_rows = [x.strip() for x in pam if x.strip() and not x.strip().startswith("#")]
    for line in [f"passwd: {u}" for u in [':'.join(p) for p in passwd]] + [f"group: {g}" for g in groups] + \
            [f"pam_secpol_users: {x}" for x in pam] + [f"keys folder: {keys}", f"shadow names: {sorted(shadow)}"]:
        out("RAW", "accounts", line)
    ok = (not extra and shells == ["agent", "owner", "root"] and root_locked and keys == ["agent"] and
          allow == ["agent"] and not programs and ssh_logins == ["agent"] and
          pam_rows == ["agent:user_agent_t", "*:-"])
    result(ok, "accounts",
           f"accounts that can log in: ssh {ssh_logins} (AllowUsers {allow}, keys {keys}), console: owner "
           f"(the startup script's line); other accounts {extra or 'none'}; users with a shell {shells}; root's "
           f"password {'none or locked' if root_locked else 'SET'}; local login programs {programs or 'none'}; "
           f"PAM map users {pam_users}")


SSHD_WANT = {
    "permitrootlogin": "no", "allowusers": "agent", "authenticationmethods": "publickey",
    "kbdinteractiveauthentication": "no", "passwordauthentication": "no", "permituserenvironment": "no",
    "permituserrc": "no", "authorizedkeysfile": f"{KEYS_DIR}/%u", "disableforwarding": "yes", "usepam": "yes",
}


def sshd_settings(user):
    rc, text = run(["/system/bin/sshd", "-T", "-f", "/system/etc/ssh/sshd_config",
                    "-C", f"user={user},host=localhost,addr=127.0.0.1"])
    got = {}
    for line in text.split("\n"):
        k, _, v = line.partition(" ")
        if k:
            # sshd -T prints a list setting (AllowUsers) as one line per value: every value counts, in order.
            k = k.lower()
            got[k] = f"{got[k]} {v.strip()}" if k in got else v.strip()
    return rc, text, got


def check_sshd(conf):
    rc, text, got = sshd_settings("agent")
    if rc != 0:
        result(False, "sshd", f"sshd -T exited {rc}: {text[:400]}")
        return got
    rc2, _, other = sshd_settings("owner")
    want = dict(SSHD_WANT)
    seen = {k: got.get(k) for k in want}
    bad = {k: (seen[k], want[k]) for k in want if seen[k] != want[k]}
    fc_agent, fc_owner = got.get("forcecommand"), other.get("forcecommand")
    for k in sorted(want) + ["forcecommand"]:
        out("RAW", "sshd", f"{k} {got.get(k)}")
    out("RAW", "sshd", f"forcecommand for user=owner: {fc_owner}")
    result(not bad and fc_agent == RELAY and rc2 == 0, "sshd",
           f"sshd -T: {seen}; ForceCommand for agent: {fc_agent!r}; differences {bad or 'none'}")
    # Password logins: sshd's own setting and every method but publickey off (the live refusal is the run's).
    result(got.get("passwordauthentication") == "no" and got.get("kbdinteractiveauthentication") == "no" and
           got.get("authenticationmethods") == "publickey", "password-logins",
           f"passwordauthentication {got.get('passwordauthentication')}, kbdinteractiveauthentication "
           f"{got.get('kbdinteractiveauthentication')}, authenticationmethods {got.get('authenticationmethods')}")
    return got


def walk_files(top, skip=()):
    for d, dirs, files in os.walk(top, followlinks=False):
        dirs[:] = [x for x in dirs if os.path.join(d, x) not in skip]
        for x in dirs + files:
            yield os.path.join(d, x)


def check_qconn_rootish():
    found = []
    for p in ("/system/bin/qconn", "/proc/boot/qconn", "/proc/boot/secpollaunch", "/system/bin/splsh",
              "/system/launcher/pidin", "/system/bin/rootish_allowed", "/data/home/rootish",
              "/data/home/prerootish", "/data/var/tokens", "/proc/boot/secpollaunch-rootish_t.cfg",
              "/proc/boot/secpollaunch-pre_rootish_t.cfg"):
        if os.path.lexists(p):
            found.append(p)
    try:
        with open("/etc/passwd") as f:
            if "rootish" in f.read():
                found.append("/etc/passwd names rootish")
        with open("/system/etc/pam/pam_secpol_users") as f:
            if "rootish" in f.read():
                found.append("the PAM map names rootish")
    except OSError as e:
        found.append(f"cannot read: {e}")
    rows = []
    try:
        rows, _ = processes()
    except RuntimeError as e:
        found.append(str(e))
    found += [f"process {n}" for _, _, n in rows if n.endswith("qconn") or "secpollaunch" in n]
    result(not found, "qconn-rootish", f"qconn, rootish, its token script and secpollaunch: {found or 'none found'}")


def check_setuid():
    bad, n = [], 0
    for top, skip in (("/", ("/proc", "/dev")), ("/proc/boot", ())):
        for p in walk_files(top, skip):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            n += 1
            if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                bad.append(f"{p} {oct(st.st_mode)}")
    result(not bad and n > 100, "setuid", f"{n} files and folders read; setuid or setgid files: {bad or 'none'}")


def check_noexec():
    rc, text = run(["mount"])
    for line in text.split("\n"):
        if line.strip():
            out("RAW", "mount", line)
    probe = os.path.join(LOGDIR, "exec-probe")
    try:
        shutil.copy("/proc/boot/ksh", probe)
        os.chmod(probe, 0o755)
    except OSError as e:
        result(False, "data-noexec", f"cannot place the probe {probe}: {e}")
        return
    try:
        r = subprocess.run([probe, "-c", "exit 0"], capture_output=True, text=True, timeout=30)
        seen = f"ran, exit {r.returncode}"
        refused = False
    except PermissionError as e:
        seen, refused = f"refused: {e}", True
    except OSError as e:
        seen, refused = f"failed otherwise: {type(e).__name__}: {e}", False
    finally:
        try:
            os.remove(probe)
        except OSError:
            pass
    data_line = [x for x in text.split("\n") if " on /data " in x or x.rstrip().endswith(" /data")]
    result(refused, "data-noexec", f"a copy of ksh on /data, mode 0755: {seen}; mount: {data_line}")


def check_pathtrust():
    try:
        cfg = read_lines("/proc/config")
    except OSError as e:
        result(False, "pathtrust", f"cannot read /proc/config: {e}")
        return
    line = [x for x in cfg if x.startswith("pathtrust:")]
    result(line == ["pathtrust:1"], "pathtrust", f"/proc/config: {line}")


def owner_check(path, bad):
    try:
        st = os.lstat(path)
    except OSError as e:
        bad.append(f"{path}: {e}")
        return
    if st.st_uid != 0 or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022):
        bad.append(f"{path} uid {st.st_uid} mode {oct(st.st_mode & 0o7777)}")


def with_parents(path):
    parts, p = [], path
    while True:
        parts.append(p)
        if p == "/":
            return parts
        p = os.path.dirname(p)


def check_start_paths():
    """Every file and folder on the console shell's and the daemon's start paths: root's, not writable by group or
    others (2.6). The owner's own dotfiles count as the owner's, so the owner's home folder itself is not listed."""
    paths = ["/proc/boot/ksh", "/proc/boot/ldqnx-64.so.2", "/etc/profile", "/system/etc/profile",
             "/proc/boot", "/system/bin", "/system/lib", "/system/lib/dll", "/data/home",
             "/system/bin/trustmem", "/system/libexec/trustmem/trustmem", "/system/share/trustmem/model",
             "/system/etc/ssh/sshd_config", KEYS_DIR, "/system/etc/pam/pam_secpol_users", "/system/etc/pam/sshd"]
    # /bin/sh runs the wrapper /system/bin/trustmem (#!/bin/sh); the libraries the console shell and the daemon load
    # sit in /system/lib (review, 2026-12-06: the folder alone was listed, not the files in it).
    paths += ["/bin/sh"]
    for d in ("/system/lib/trustmem", "/system/share/trustmem/model", KEYS_DIR, "/system/lib"):
        try:
            paths += [os.path.join(d, x) for x in os.listdir(d)]
        except OSError as e:
            paths.append(f"{d} (cannot list: {e})")
    for lib in ("libc.so.6", "libc.so"):
        if os.path.exists(f"/proc/boot/{lib}"):
            paths.append(f"/proc/boot/{lib}")
    bad, seen = [], set()
    for p in paths:
        chain = with_parents(p)
        if os.path.islink(p):
            chain += with_parents(os.path.realpath(p))
        for c in chain:
            if c not in seen:
                seen.add(c)
                owner_check(c, bad)
    result(not bad, "start-paths", f"{len(seen)} files and folders, with every parent: not root's or writable by "
                                   f"group or others: {bad or 'none'}")


def is_trustmem_name(name):
    n = name.lower()
    return ("trustmem" in n or "gate_probe" in n or "statfs_shim" in n or n == "probe" or n.endswith(".secpol")
            or n == "tm-test" or n == "agenttest")


def check_shipped_set():
    # S6: the guest's own digest of the shipped binary, for qnx/shipped_binary_check.py's [guest-binary] (it compares
    # this line with the binary the build made; the manifest below is the image's own copy, so it cannot show that).
    try:
        with open(SHIPPED_BINARY, "rb") as f:
            out("RAW", "binary", f"{SHIPPED_BINARY} sha256 {hashlib.sha256(f.read()).hexdigest()}")
    except OSError as e:
        out("RAW", "binary", f"{SHIPPED_BINARY}: {e}")
    try:
        manifest = {}
        for line in read_lines("/system/etc/trustmem/manifest.txt"):
            h, _, p = line.partition("  ")
            manifest[p] = h
    except OSError as e:
        result(False, "shipped-set", f"cannot read the manifest: {e}")
        return
    found = set()
    for top, skip in (("/system", ()), ("/proc/boot", ()), ("/data", (STORE, LOGDIR))):
        for p in walk_files(top, skip):
            if is_trustmem_name(os.path.basename(p)) or p.startswith(("/system/lib/trustmem/",
                                                                       "/system/share/trustmem/",
                                                                       "/system/etc/trustmem/",
                                                                       "/system/libexec/trustmem/")):
                if not os.path.isdir(p) or os.path.basename(p) == "tm-test":
                    found.add(p)
    want = set(manifest) | SHIPPED_EXTRA
    extra, missing = sorted(found - want), sorted(want - found)
    wrong = []
    for p, h in manifest.items():
        try:
            with open(p, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != h:
                    wrong.append(p)
        except OSError as e:
            wrong.append(f"{p}: {e}")
    result(not extra and not missing and not wrong, "shipped-set",
           f"{len(manifest)} shipped files by the manifest; not shipped but present: {extra or 'none'}; missing: "
           f"{missing or 'none'}; hash differs: {wrong or 'none'}")


def check_policy(conf):
    """The pushed policy: its hash (the run compares it with the stamp of the image build), and the second push."""
    try:
        with open("/proc/boot/secpol.bin", "rb") as f:
            h = hashlib.sha256(f.read()).hexdigest()
        out("RAW", "policy", f"/proc/boot/secpol.bin sha256 {h}")
    except OSError as e:
        out("RAW", "policy", f"/proc/boot/secpol.bin: {e}")
    want = conf.get("PUSH2")
    if want not in ("refused", "accepted"):
        result(False, "secpolpush-again", f"no second push made (PUSH2={want}); the demo image's must be refused")
        return
    try:
        lines = read_lines(os.path.join(LOGDIR, "push2.txt"))
    except OSError as e:
        result(False, "secpolpush-again", f"no record of the second push: {e}")
        return
    for line in lines:
        out("RAW", "secpolpush-again", line)
    last = lines[-1] if lines else ""
    if not last.startswith("secpolpush exit "):
        result(False, "secpolpush-again", f"no exit status recorded: {lines}")
        return
    code = last.split()[-1]
    msg = " | ".join(lines[:-1]) or "(no message)"
    if want == "refused":
        # Refused by secpolpush itself: its own message, and an exit status that is not the shell's "not found" or
        # "cannot run" (127, 126), which would otherwise read as a refusal (review, 2026-12-06).
        ok = code not in ("0", "126", "127") and any("secpolpush: failed to push policy" in x for x in lines[:-1])
        result(ok, "secpolpush-again", f"refused: exit {code}, message: {msg}")
    else:
        result(code == "0", "secpolpush-again", f"accepted (positive control): exit {code}, output: {msg}")


def check_node_and_daemon(conf):
    try:
        st = os.stat("/dev/trustmem")
        node = f"/dev/trustmem uid {st.st_uid} gid {st.st_gid} mode {oct(st.st_mode & 0o777)}"
        ok = st.st_uid == 1010 and st.st_mode & 0o777 == 0o666
    except OSError as e:
        node, ok = f"/dev/trustmem: {e}", False
    try:
        log = read_lines(os.path.join(LOGDIR, "stored.log"))
    except OSError as e:
        log = [f"cannot read the daemon's log: {e}"]
    for line in log[-12:]:
        out("RAW", "daemon", line)
    try:
        st = os.stat(STORE)
        store = f"{STORE} uid {st.st_uid} gid {st.st_gid} mode {oct(st.st_mode & 0o777)}"
        ok = ok and st.st_uid == 1010 and st.st_gid == 1011 and st.st_mode & 0o777 == 0o750
    except OSError as e:
        store, ok = f"{STORE}: {e}", False
    serving = any("serving" in x for x in log)
    result(ok and serving, "daemon", f"{node}; {store}; the daemon's log says serving: {serving}")


def main():
    conf = read_conf(sys.argv[1])
    mine = {os.getpid(), os.getppid()} | {int(x) for x in sys.argv[2:] if x.isdigit()}
    out("RAW", "start", f"variant {conf.get('VARIANT')} harden {conf.get('HARDEN')}; audit pid {os.getpid()}, "
                        f"startup pids {sorted(mine)}")
    check_processes(conf, mine)
    sshd_t = check_sshd(conf)
    check_accounts(conf, sshd_t)
    check_qconn_rootish()
    check_setuid()
    check_noexec()
    check_pathtrust()
    check_start_paths()
    check_shipped_set()
    check_node_and_daemon(conf)
    check_policy(conf)
    print(f"TMAUDIT END pass={COUNT['PASS']} fail={COUNT['FAIL']}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 - an audit that dies must say so on the console, not pass by silence
        print(f"TMAUDIT FAIL audit: {type(e).__name__}: {e}", flush=True)
        print(f"TMAUDIT END pass={COUNT['PASS']} fail={COUNT['FAIL'] + 1}", flush=True)
        sys.exit(1)
