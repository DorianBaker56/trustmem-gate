#!/usr/bin/python3 -I
"""QNX phase 2, S5: the demo image's hardening (docs/QNX-PHASE2-PLAN.md, 2.6), applied to mkqnximage's own build.

  python3 -I qnx/harden.py snippets IMAGE_DIR     before mkqnximage: writes trustmem's snippets into IMAGE_DIR/local
  qnx/harden.py postgen                          run BY mkqnximage, in IMAGE_DIR, after it has generated
                                                 output/build/* and before it builds the disk

mkqnximage has no option for sshd's settings, the console's command line or qconn. This script is the GENERATE_SCRIPT
of a snippet `options.<name>`: mkqnximage runs it with the argument `postgen` after it has generated the build files
(output/build/*) and before it builds the disk.

Every edit of a generated file finds the lines it changes by their SHA-256 (ANCHORS below), so this file holds none of
the generated text. Those lines must occur exactly once, as whole lines, or the whole edit stops. qnx/make-image.sh
relies on no exit status here: it requires output/build/harden.ok, which this script writes once every edit is made
(make-image.sh deletes it before the build), so the image of a failed edit is never stamped, so never booted.

The variant comes from IMAGE_DIR/local/trustmem.conf (KEY=VALUE lines, written by qnx/make-image.sh):
  VARIANT       a name, printed
  HARDEN        yes: the 2.6 changes; no: mkqnximage's own image plus trustmem (the audit's red run)
  OUT ORT MODEL the trustmem build output, ONNX Runtime's lib folder, the model folder
  TREE          the source tree (for qnx/audit.py)
  AGENT_KEY     the agent's public key (the only key of the demo image)
  EXTRA_KEYS    user=pubkey,... more keys in the root-owned keys folder (test variants only)
  ALLOW_USERS   sshd's AllowUsers (demo: agent)
  ROOT_LOGIN    sshd's PermitRootLogin (demo: no)
  SSHD_LOG      yes: sshd runs in the foreground with -e, its log on the console, and slog2info -w follows the system
                log there after the audit (test variants only)
  DAEMON        yes: the startup script starts the store daemon on /dev/trustmem
  PLANT_AGENT   yes: the agent's home gets a .ssh/rc and a .ssh/authorized_keys with command= (G18)
  AGENTTEST     yes: the test login agenttest exists (uid 1009; PAM_MAP gives it the agent's type: the gate suite's
                real logins)
  TEST_PAYLOAD  a folder packed as /system/tm-test (test variants only), or empty
  MUTABLE       yes: the policy is compiled again with secpolcompile -m (the secpolpush positive control)
  PUSH2         refused | accepted | no: the startup script pushes the policy a second time, and what the audit expects
  AUDIT         yes: the startup script runs qnx/audit.py after the services, the daemon and the console
  PAM_MAP       a file: with HARDEN=yes, the image's pam_secpol map is exactly its lines (the file the static check
                reads with --pam-map; a secure build refuses a PAM_MAP that is not the check's --pam-map file)
  BREAK         none | P8 | G19: a broken variant (plan 4): P8 keeps sshd's keys in the user's home and drops the
                agent's ForceCommand; G19 makes /system/etc/profile mode 0666
"""
import hashlib
import os
import secrets
import shlex
import shutil
import subprocess
import sys

# trustmem's names on the image. The uids and gids are the plan's (2.1, 2.4) and S3's.
OWNER_UID, AGENT_UID, AGENTTEST_UID, TM_UID, OWNER_GID = 1007, 1008, 1009, 1010, 1011
STORE = "/data/trustmem"
LOGDIR = "/data/var/trustmem"
WRAPPER = "/system/bin/trustmem"
RELAY = f"{WRAPPER} serve --via /dev/trustmem"
KEYS_DIR = "/system/etc/ssh/keys"

KEYS = ("VARIANT HARDEN OUT ORT MODEL TREE AGENT_KEY EXTRA_KEYS ALLOW_USERS ROOT_LOGIN SSHD_LOG DAEMON PLANT_AGENT "
        "AGENTTEST TEST_PAYLOAD MUTABLE PUSH2 AUDIT PAM_MAP BREAK").split()


def fail(msg):
    print(f"HARDEN FAIL: {msg}", flush=True)
    sys.exit(1)


def read_conf(path):
    conf = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                k, sep, v = line.partition("=")
                if not sep or k not in KEYS or k in conf:
                    fail(f"{path}: bad or repeated line {line!r}")
                conf[k] = v
    except OSError as e:
        fail(f"cannot read {path}: {e}")
    missing = [k for k in KEYS if k not in conf]
    if missing:
        fail(f"{path}: missing {' '.join(missing)}")
    for k in ("HARDEN", "SSHD_LOG", "DAEMON", "PLANT_AGENT", "AGENTTEST", "MUTABLE", "AUDIT"):
        if conf[k] not in ("yes", "no"):
            fail(f"{k} must be yes or no, not {conf[k]!r}")
    if conf["BREAK"] not in ("none", "P8", "G19"):
        fail(f"BREAK must be none, P8 or G19, not {conf['BREAK']!r}")
    if conf["PUSH2"] not in ("refused", "accepted", "no"):
        fail(f"PUSH2 must be refused, accepted or no, not {conf['PUSH2']!r}")
    return conf


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------------------------------------------------
# snippets: files mkqnximage copies into its build (local/snippets is in its search list)

def stage_files(conf, image_dir):
    """Copies what trustmem ships into IMAGE_DIR/local/tm-system (symlinks resolved), and returns the manifest:
    [(path on the image, sha256)]. Only the shipped trustmem: no experiment binary, stage 1 control, shim or probe."""
    st = os.path.join(image_dir, "local", "tm-system")
    shutil.rmtree(st, ignore_errors=True)
    lib, model, libexec = (os.path.join(st, d) for d in ("lib", "model", "libexec"))
    for d in (lib, model, libexec):
        os.makedirs(d)
    shutil.copy(os.path.join(conf["OUT"], "trustmem"), os.path.join(libexec, "trustmem"))
    # ONNX Runtime and the libraries it needs (abseil, protobuf, re2, ...): every shared object of its lib folder, each
    # name a real file (mkqnx6fsimg is given files, not links).
    n = 0
    for name in sorted(os.listdir(conf["ORT"])):
        src = os.path.join(conf["ORT"], name)
        if ".so" in name and os.path.isfile(src):
            shutil.copy(src, os.path.join(lib, name))  # follows links
            n += 1
    if n == 0:
        fail(f"no shared objects in {conf['ORT']}")
    for name in ("model.onnx", "tokenizer.json"):
        shutil.copy(os.path.join(conf["MODEL"], name), os.path.join(model, name))
    with open(os.path.join(st, "trustmem.sh"), "w") as f:
        # The one command on PATH. It sets the library path and the model, and execs the binary, so the process is
        # the binary itself (pidin shows it), started with the arguments it was given.
        f.write("#!/bin/sh\n# trustmem (qnx/harden.py): the shipped binary with its libraries and model.\n"
                "export LD_LIBRARY_PATH=/system/lib/trustmem:/proc/boot:/system/lib:/system/lib/dll\n"
                "export TRUSTMEM_MODEL_DIR=/system/share/trustmem/model\n"
                'exec /system/libexec/trustmem/trustmem "$@"\n')
    shutil.copy(os.path.join(conf["TREE"], "qnx", "audit.py"), os.path.join(st, "audit.py"))
    man = [("/system/libexec/trustmem/trustmem", sha256(os.path.join(libexec, "trustmem"))),
           (WRAPPER, sha256(os.path.join(st, "trustmem.sh"))),
           ("/system/etc/trustmem/audit.py", sha256(os.path.join(st, "audit.py")))]
    man += [(f"/system/lib/trustmem/{x}", sha256(os.path.join(lib, x))) for x in sorted(os.listdir(lib))]
    man += [(f"/system/share/trustmem/model/{x}", sha256(os.path.join(model, x))) for x in sorted(os.listdir(model))]
    with open(os.path.join(st, "manifest.txt"), "w") as f:
        for p, h in sorted(man):
            f.write(f"{h}  {p}\n")
    return st, man


def write_snippets(conf, image_dir):
    snip = os.path.join(image_dir, "local", "snippets")
    os.makedirs(snip, exist_ok=True)
    st, man = stage_files(conf, image_dir)
    here = os.path.abspath(__file__)
    if not os.access(here, os.X_OK):
        fail(f"{here} is not executable (mkqnximage runs it as GENERATE_SCRIPT)")
    shutil.copy(os.path.join(image_dir, "local", "trustmem.conf"), os.path.join(st, "trustmem.conf"))
    with open(os.path.join(snip, "options.trustmem"), "w") as f:
        f.write(f"# trustmem (qnx/harden.py): its post-generate edits\nGENERATE_SCRIPT={shlex.quote(here)}\n")

    # The system partition: trustmem, its libraries and model, the audit, the keys folder. All root's, none writable
    # by group or others (2.6, root-owned start paths).
    sysf = ["# trustmem phase 2, S5 (qnx/harden.py)",
            "[uid=0 gid=0 type=dir dperms=0755] libexec/trustmem",
            f"[uid=0 gid=0 perms=0555] libexec/trustmem/trustmem={st}/libexec/trustmem",
            f"[uid=0 gid=0 perms=0555] bin/trustmem={st}/trustmem.sh",
            "[uid=0 gid=0 type=dir dperms=0755] lib/trustmem",
            "[uid=0 gid=0 type=dir dperms=0755] share/trustmem",
            "[uid=0 gid=0 type=dir dperms=0755] share/trustmem/model",
            "[uid=0 gid=0 type=dir dperms=0755] etc/trustmem",
            f"[uid=0 gid=0 perms=0444] etc/trustmem/audit.py={st}/audit.py",
            f"[uid=0 gid=0 perms=0444] etc/trustmem/manifest.txt={st}/manifest.txt",
            f"[uid=0 gid=0 perms=0444] etc/trustmem/audit.conf={st}/trustmem.conf"]
    for p, _ in man:
        if p.startswith("/system/lib/trustmem/"):
            sysf.append(f"[uid=0 gid=0 perms=0555] {p[len('/system/'):]}={st}/lib/{os.path.basename(p)}")
        elif p.startswith("/system/share/trustmem/model/"):
            sysf.append(f"[uid=0 gid=0 perms=0444] {p[len('/system/'):]}={st}/model/{os.path.basename(p)}")
    keys = {"agent": conf["AGENT_KEY"]}
    for item in filter(None, conf["EXTRA_KEYS"].split(",")):
        user, sep, path = item.partition("=")
        if not sep or not user or user in keys:
            fail(f"EXTRA_KEYS: bad item {item!r}")
        keys[user] = path
    if conf["HARDEN"] == "yes":
        sysf.append("[uid=0 gid=0 type=dir dperms=0755] etc/ssh/keys")
        for user, path in sorted(keys.items()):
            if not os.path.isfile(path):
                fail(f"no key file {path} for {user}")
            sysf.append(f"[uid=0 gid=0 perms=0444] etc/ssh/keys/{user}={path}")
    if conf["TEST_PAYLOAD"]:
        sysf.append(f"[uid=0 gid=0 dperms=0755 perms=0555] tm-test={conf['TEST_PAYLOAD']}")
    with open(os.path.join(snip, "system_files.custom"), "w") as f:
        f.write("\n".join(sysf) + "\n")

    # The data partition: the store folder (2.4: trustmem:owner 0750) and root's folder for the daemon's log and the
    # second push's output (the daemon's log stays off the owner's console: it names what clients send).
    data = ["# trustmem phase 2, S5 (qnx/harden.py)",
            f"[uid={TM_UID} gid={OWNER_GID} type=dir dperms=0750] trustmem",
            "[uid=0 gid=0 type=dir dperms=0700] var/trustmem"]
    if conf["HARDEN"] == "no":
        # mkqnximage's own image: the agent's key where its sshd looks (as S3's build-policy did).
        data.append(f"[uid={AGENT_UID} gid={AGENT_UID} perms=644 dperms=700] home/agent/.ssh/authorized_keys = "
                    f"{conf['AGENT_KEY']}")
    if conf["PLANT_AGENT"] == "yes":
        # G18: files in the agent's own home that would change what its login runs, if sshd read them.
        with open(os.path.join(st, "agent-rc"), "w") as f:
            f.write("#!/bin/sh\necho TM-PLANTED-RC-RAN\ntouch /data/home/agent/rc-ran\n")
        with open(conf["AGENT_KEY"]) as k:
            pub = k.read().strip()
        with open(os.path.join(st, "agent-keys"), "w") as f:
            f.write(f'command="echo TM-PLANTED-COMMAND-RAN; touch /data/home/agent/command-ran" {pub}\n')
        data += [f"[uid={AGENT_UID} gid={AGENT_UID} perms=0755] home/agent/.ssh/rc={st}/agent-rc",
                 f"[uid={AGENT_UID} gid={AGENT_UID} perms=0644] home/agent/.ssh/authorized_keys={st}/agent-keys"]
    with open(os.path.join(snip, "data_files.custom"), "w") as f:
        f.write("\n".join(data) + "\n")

    # The end of the startup (post_startup.sh): the daemon, the owner's console, the second push, the audit.
    post = ["# trustmem phase 2, S5 (qnx/harden.py)"]
    if conf["DAEMON"] == "yes":
        post += ['echo "---> Starting trustmem"',
                 f"on -T trustmem_t -u {TM_UID}:{TM_UID},{OWNER_GID} {WRAPPER} stored --store {STORE} --dev "
                 f"/dev/trustmem --owner-gid {OWNER_GID} < /dev/null >> {LOGDIR}/stored.log 2>&1 &",
                 "waitfor /dev/trustmem 60"]
    if conf["HARDEN"] == "yes":
        # 2.1's console line, in place of mkqnximage's root shell (removed from startup.sh by postgen). A numeric
        # uid with its groups, so the owner's shell is in the store's group (2.4); `on -u` sets no HOME.
        post += ['echo "---> Starting the owner\'s console"',
                 f"HOME=/data/home/owner USER=owner LOGNAME=owner SHELL=/bin/sh on -T trustmem_owner_t "
                 f"-u {OWNER_UID}:{OWNER_UID},{OWNER_GID} -d -t /dev/ser1 /proc/boot/ksh -l"]
    if conf["PUSH2"] != "no":
        post += [f"secpolpush > {LOGDIR}/push2.txt 2>&1",
                 f'echo "secpolpush exit $?" >> {LOGDIR}/push2.txt']
    if conf["AUDIT"] == "yes":
        post += ['python3 -I /system/etc/trustmem/audit.py /system/etc/trustmem/audit.conf $$ $PPID']
    if conf["SSHD_LOG"] == "yes":
        # Test variants only: after the audit, slog2info -w copies the system log to the console, so the console log
        # holds the system log's lines beside sshd's own.
        post += ['echo "---> slog2info -w on the console (test variant)"', "slog2info -w &"]
    with open(os.path.join(snip, "post_start.custom"), "w") as f:
        f.write("\n".join(post) + "\n")
    print(f"HARDEN: snippets written for {conf['VARIANT']}: {len(man)} shipped files, keys for "
          f"{','.join(sorted(keys))}")


# ---------------------------------------------------------------------------------------------------------------------
# postgen: edits of mkqnximage's generated build files

# Where each edit applies: the SHA-256 of the exact generated lines it changes (UTF-8, joined with "\n", without the
# last line's newline), so this file holds none of the generated text. name: (file in output/build, lines, SHA-256)
ANCHORS = {
    "console-root-shell": ("startup.sh", 1, "28bd9545a53fa36be9c565ecc2e482670cb945e4bd5c9868a31c3f780c3f8232"),
    "qconn-start": ("startup.sh", 1, "7b50596ffad622e13232ade0254dac0521008ed273610fe1f2559d71aac43df3"),
    "sshd-start": ("startup.sh", 1, "840f3a90c94a813d33d6c277746f50a5b14c12fdd09179433f2092c75c287721"),
    "pam-map-file": ("system.build", 1, "4a7d5e751190dd1aa50b1b7071a64a968f2b82f82227d505719b9b3db0b316d0"),
    "pam-heading": ("system.build", 1, "d1b7d4c552d78fe91f8a85e36c707fc570d92c926dc3e50e07595a2274ebbb37"),
    "setuid-login": ("system.build", 1, "4301c01658399df7936ac477332962403428d7cfddc38ae984285b100ba409b7"),
    "setuid-su": ("system.build", 1, "39c5213d9b99ab609959bba262314c59dd6422ef593e6783ebf1e0b2fba9a4df"),
    "setuid-passwd": ("system.build", 1, "efcdfb590166199d3957abe099dc648ebdf925e38cb5d9509896afe45f45f7a1"),
    "setuid-ping": ("system.build", 1, "542263ad69437c14f8f54921ea3c6ee1104199d0eb0d845c3bc702a6a2404c8e"),
    "setuid-traceroute": ("system.build", 1, "5f712a594a90c4071d083d2729be59c2c5228795a70801cee75a7a26f48a7579"),
    "setuid-traceroute6": ("system.build", 1, "7ad8c8e4d0e274d09017e7c4a21d074e3e38816f1cb08500b62cbde3241c42b7"),
    "qconn-binary": ("system.build", 1, "03695be1a421a5cb15f9074e2e03381914e23e21fd4fced198ac6095bb94f4a0"),
    "launcher-pidin-link": ("system.build", 1, "8a5d643034bef684e7890c38257c68a628145c16b7f3b780fd2d413b5f784ddc"),
    "splsh-link": ("system.build", 1, "7e064b716c0632c2c3293166ab8a3233fc776420a1982d81f14ae8bd17199883"),
    "rootish-allowed-file": ("system.build", 1, "62818fc317f80157eb77ee8ac34501a920586c8ae17342c317bb3ee3728a2132"),
    "authorized-keys-file": ("system.build", 1, "3efc15b748386bcdf13c92bc477a8107077cedf36581be93731274e1e3ed6a15"),
    "permit-user-environment": ("system.build", 1, "ae27117eccf4a5ceccc2477cdbfa6cb3c8ef7bdf22e3de817910c50d0cc91fb0"),
    "permit-root-login": ("system.build", 1, "d03f926d89007daf217c5f4969a0e0e1ac8b21bc244c9986d5dcfd1ed8e35842"),
    "sshd-config-end": ("system.build", 2, "e880d26c4e6cc3d4bfe3396c6c4fccb0ba128d531aaf0ea3a7d6af0c8efa9b77"),
    "profile-file": ("system.build", 1, "4111f0c475476558205b263537559c5e75a77fa0fefdc6db68cbdf03cd7693b4"),
    "secpollaunch-binary": ("ifs.build", 1, "23d877531f841dee87a4d0b407ff8d2fea61aad4c1891abf8ffdcbe38aa87734"),
    "secpollaunch-rootish-cfg": ("ifs.build", 1, "70be321fced759ab01eadeef99a5e48ea772d6a800f412480984714b0fb87237"),
    "secpollaunch-prerootish-cfg": ("ifs.build", 1, "f9d0fb0d04b2ec7870fc3578ce6759959b4388bfc5a631a90d0440169980de97"),
    "passwd-prerootish": ("passwd", 1, "046670339154b4bd018fe8a199083da1d7825581791e56a442dc4c941b54fa50"),
    "passwd-rootish": ("passwd", 1, "97739d70be264670fa5f78ec59917e79c247bb9b3205cd4a6fa63ac7b0c4707e"),
    "passwd-agent": ("passwd", 1, "7a34ec26d265e8d9234462216f64141db3bfb53654721758e7a1c7be04fb5538"),
    "group-agent": ("group", 1, "9de870070fcc11253b172ce985a19bb8afcf8ea8276a87d6dee36ef7e03f6379"),
    "tokens-dir": ("data.build", 1, "ad408b83fba083d494c1854b61f1d54097aa5b6935c9b9ea4ab17adc7c355a93"),
    "tokens-rootish-file": ("data.build", 1, "0445cc05acb127ddfbf885a70a3ad2621ca4f218791661f764da0f61d2c10538"),
    "prerootish-home": ("data.build", 1, "7431442c0cb4be7bf82aaf2464c5abe5024f1d5457180a3f63569b0c25099b73"),
    "prerootish-ssh": ("data.build", 1, "1a2360b5e0f06f5e12de6ddc90926b25aecd1b8d76b7841a822e77714c388552"),
    "rootish-home": ("data.build", 1, "7675944ca79312b05d4397246c2d95f4087e6bc1dd9d1013ba3f2d30a4c4d269"),
    "rootish-profile-file": ("data.build", 1, "d70f9478e0247b04eec672087bd7ae2829f691988673a4e27fd2c582af9f58bc"),
}


def line_digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Edits:
    def __init__(self, build):
        self.build = build
        self.done = []

    def _find(self, name, k, digest, what, why):
        with open(os.path.join(self.build, name)) as f:
            lines = f.read().split("\n")
        # Whole lines only, so an anchor never matches part of a longer line. A last line with no newline after it is
        # counted too, so a second copy there still stops the edit, but it is never edited.
        n = len(lines) - k + (1 if lines[-1] != "" else 0)
        at = [i for i in range(n) if line_digest("\n".join(lines[i:i + k])) == digest]
        if len(at) != 1:
            fail(f"{name}: expected exactly one {what} ({why}), found {len(at)}")
        if at[0] + k == len(lines):
            fail(f"{name}: the {what} ({why}) is the file's last line, with no newline after it")
        return lines, at[0]

    def _write(self, name, lines, why):
        with open(os.path.join(self.build, name), "w") as f:
            f.write("\n".join(lines))
        self.done.append(f"{name}: {why}")

    def edit_at(self, name, k, digest, what, new, why):
        """Replaces the k lines found by their digest with new(those lines), a list of whole lines."""
        lines, i = self._find(name, k, digest, what, why)
        lines[i:i + k] = new(lines[i:i + k])
        self._write(name, lines, why)

    def edit(self, key, new, why):
        name, k, digest = ANCHORS[key]
        self.edit_at(name, k, digest, f"anchor {key}", new, why)

    def remove_line(self, key, why):
        self.edit(key, lambda old: [], why)

    def remove_block(self, key, why):
        """Removes the anchor's line, the first line of a block, through the next whole line that is exactly '}', and
        returns that first line as the file has it."""
        name, k, digest = ANCHORS[key]
        lines, i = self._find(name, k, digest, f"anchor {key}", why)
        try:
            j = lines.index("}", i + k, len(lines) - 1)
        except ValueError:
            fail(f"{name}: no closing '}}' after anchor {key}")
        first = lines[i]
        del lines[i:j + 1]
        self._write(name, lines, why)
        return first


def pam_block(e, conf):
    """The image's pam_secpol map becomes exactly PAM_MAP's lines (one mkqnximage block, replaced whole)."""
    try:
        with open(conf["PAM_MAP"]) as f:
            lines = [x.strip() for x in f.read().split("\n") if x.strip() and not x.strip().startswith("#")]
    except OSError as err:
        fail(f"PAM_MAP: {err}")
    if not lines or any(":" not in x or "{" in x or "}" in x for x in lines):
        fail(f"PAM_MAP {conf['PAM_MAP']}: not a list of user:type lines: {lines}")
    first = e.remove_block("pam-map-file", "the PAM map (replaced)")
    e.edit("pam-heading", lambda old: old + [first] + lines + ["}"], f"the PAM map is {conf['PAM_MAP']}: {lines}")


def postgen(conf):
    build = os.path.join("output", "build")
    ok = os.path.join(build, "harden.ok")
    if os.path.exists(ok):
        os.remove(ok)
    e = Edits(build)
    if conf["HARDEN"] == "yes":
        # The console: mkqnximage's root shell goes; post_start.custom starts the owner's (2.1).
        e.remove_line("console-root-shell", "no root shell on the console")
        # qconn: the service and its binary (2.6, Removed).
        e.remove_line("qconn-start", "qconn not started")
        e.remove_line("qconn-binary", "qconn not installed")
        # Setuid programs (2.6): none is installed. login, su and passwd also serve no login on this image.
        for name in ("login", "su", "passwd", "ping", "traceroute", "traceroute6"):
            e.remove_line(f"setuid-{name}", f"no setuid {name}")
        # The rootish account, its token script and secpollaunch (2.6, Removed).
        e.remove_line("secpollaunch-binary", "no setuid secpollaunch in the IFS")
        e.remove_block("secpollaunch-rootish-cfg", "no secpollaunch config (rootish_pidin_t)")
        e.remove_block("secpollaunch-prerootish-cfg", "no secpollaunch config (rootish)")
        e.remove_line("launcher-pidin-link", "no launcher link")
        e.remove_line("splsh-link", "no rootish shell link")
        e.remove_block("rootish-allowed-file", "no rootish token script")
        e.remove_line("passwd-prerootish", "no rootish account (901)")
        e.remove_line("passwd-rootish", "no rootish account (900)")
        with open(os.path.join(build, "shadow")) as f:
            rows = [x for x in f.read().split("\n") if x.startswith("rootish:")]
        if len(rows) != 1:
            fail(f"shadow: expected one rootish line, found {len(rows)}")
        e.edit_at("shadow", 1, line_digest(rows[0]), "rootish line", lambda old: [], "no rootish password")
        # A test variant with root's test key (G11's images): root gets a password nobody keeps, made with mkshadow as
        # mkqnximage makes the others, so root has a shadow entry like every other user and G11 sees sshd's own
        # refusals. The demo image has no root key, so root keeps no shadow entry there.
        if "root" in [x.partition("=")[0] for x in conf["EXTRA_KEYS"].split(",") if x]:
            tmp = os.path.join(build, "shadow.root")
            r = subprocess.run(["mkshadow", "-u", "root", "-p", secrets.token_urlsafe(24), "-o", tmp],
                               capture_output=True, text=True)
            rows = [x for x in open(tmp).read().split("\n") if x.startswith("root:")] if r.returncode == 0 else []
            os.remove(tmp) if os.path.exists(tmp) else None
            if len(rows) != 1:
                fail(f"mkshadow for root: exit {r.returncode}, {len(rows)} root lines: {r.stderr.strip()}")
            with open(os.path.join(build, "shadow"), "a") as f:
                f.write(rows[0] + "\n")
            e.done.append("shadow: root given a password nobody keeps (test variant with root's test key)")
        # rootish's token and home folders on /data (mkqnximage's data.build lines).
        e.remove_line("tokens-dir", "no tokens folder")
        e.remove_block("tokens-rootish-file", "no rootish token")
        e.remove_line("prerootish-home", "no prerootish home")
        e.remove_line("prerootish-ssh", "no prerootish .ssh")
        e.remove_line("rootish-home", "no rootish home")
        e.remove_block("rootish-profile-file", "no rootish profile")
        # trustmem's daemon user (no shell) and the store's group, which holds the owner (2.1, 2.4).
        e.edit("passwd-agent", lambda old: old + [f"trustmem:x:{TM_UID}:{TM_UID}:trustmem:/data/trustmem:/bin/false"],
               "the trustmem user, no shell")
        e.edit("group-agent", lambda old: old + [f"trustmem::{TM_UID}:", f"tmowner::{OWNER_GID}:owner"],
               "the trustmem group, and tmowner holding owner")
        # The PAM map (rootish's line goes with it).
        pam_block(e, conf)
        # sshd (2.6). BREAK=P8 (plan 4, G18's broken build): the keys stay in the user's home, no ForceCommand.
        if conf["BREAK"] != "P8":
            e.edit("authorized-keys-file", lambda old: [f"AuthorizedKeysFile {KEYS_DIR}/%u"],
                   "keys only in a root-owned folder")
        else:
            e.done.append("system.build: BROKEN P8: AuthorizedKeysFile left in the user's home")
        e.edit("permit-user-environment", lambda old: ["PermitUserEnvironment no"], "no user environment")
        e.edit("permit-root-login", lambda old: [f"PermitRootLogin {conf['ROOT_LOGIN']}"],
               f"PermitRootLogin {conf['ROOT_LOGIN']}")
        # The anchor is sshd_config's last line and the file's closing '}': the settings go between them, so the
        # Match block ends the file.
        e.edit("sshd-config-end", lambda old: [old[0], f"AllowUsers {conf['ALLOW_USERS']}",
                                               "AuthenticationMethods publickey", "KbdInteractiveAuthentication no",
                                               "PermitUserRC no", "DisableForwarding yes"]
               + ([] if conf["BREAK"] == "P8" else ["Match User agent", f"\tForceCommand {RELAY}"]) + [old[1]],
               "AllowUsers, publickey only, no rc, no forwarding" +
               (" (BROKEN P8: no ForceCommand)" if conf["BREAK"] == "P8" else ", the agent's ForceCommand"))
        if conf["BREAK"] == "G19":
            e.edit("profile-file", lambda old: ["[perms=0666] " + old[0]], "BROKEN G19: /system/etc/profile mode 0666")
        if conf["SSHD_LOG"] == "yes":
            e.edit("sshd-start", lambda old: [old[0].replace(" -f ", " -D -e -f ", 1) + " &"],
                   "sshd's log on the console (test variant)")
    if conf["MUTABLE"] == "yes":
        # The positive control of the second push (S5): the same policy compiled mutable.
        pol = os.path.join("local", "policy.txt")
        r = subprocess.run(["secpolcompile", "-m", "-o", os.path.join(build, "secpol.bin"), pol],
                           capture_output=True, text=True)
        if r.returncode != 0:
            fail(f"secpolcompile -m: {r.stdout}{r.stderr}")
        e.done.append("secpol.bin: compiled again with secpolcompile -m (positive control)")
    with open(ok, "w") as f:
        f.write(f"variant {conf['VARIANT']}\n" + "".join(f"edit {x}\n" for x in e.done))
    print(f"HARDEN OK: {len(e.done)} edits for {conf['VARIANT']}", flush=True)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "snippets":
        conf = read_conf(os.path.join(sys.argv[2], "local", "trustmem.conf"))
        write_snippets(conf, sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "postgen":
        postgen(read_conf(os.path.join("local", "trustmem.conf")))
    else:
        print(__doc__)
        sys.exit(64)


if __name__ == "__main__":
    main()
