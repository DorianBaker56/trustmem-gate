"""Shared helpers for the stage 2 tests. Standard library only; runs inside the pinned image.

The tests drive the real `trustmem` binary: the server over MCP on stdio, and the owner commands as
subprocesses. Results are parsed here with Python's own JSON and SQLite modules, which are independent of the
code under test (CLAUDE.md rules 1 and 9).
"""
import fcntl
import json
import os
import pty
import select
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import termios
import threading
import time

MODERN = "2026-07-28"
LEGACY = "2025-11-25"
MAX_NOTE_BYTES = 4000
MAX_K = 50  # per group
MAX_RECALL_CHARS = 34000  # the text block of one recall: 32,000 bytes of notes plus the policy and counters
ASSUMED_WINDOW = (24, 80)  # the rows and columns `add` assumes when its output is not a terminal
TALL_WINDOW = (200, 200)  # a terminal tall and wide enough for the long notes these tests add


class Violation(AssertionError):
    """The property under test does not hold. Anything else raised by a test is a harness or setup failure."""


def strict_loads(text):
    """json.loads that rejects duplicate keys, so a forged second "owner_notes" key cannot win silently."""
    def no_dupes(pairs):
        seen = {}
        for k, v in pairs:
            if k in seen:
                raise Violation(f"duplicate key {k!r} in server output")
            seen[k] = v
        return seen
    return json.loads(text, object_pairs_hook=no_dupes)


def fresh_dir(path):
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def server_env(model_dir):
    env = dict(os.environ)
    env["TRUSTMEM_MODEL_DIR"] = model_dir
    return env


# QNX phase 2 (docs/QNX-PHASE2-PLAN.md, S1): with TRUSTMEM_VIA=1 in the environment, every Server of the shipped
# `trustmem` with no extra arguments runs as the agent does on QNX. A store daemon, `trustmem stored`, holds the
# store and serves /dev/trustmem-tN. The test talks MCP on stdio to a relay, `trustmem serve --via /dev/trustmem-tN`,
# run as TRUSTMEM_VIA_UID (default 1008), a user that cannot enter the store's folder: a relay that opened the store
# itself would fail. Servers on one store share one daemon, as two agents share one /dev/trustmem; the daemon stops
# when the last of them closes, and is killed when the last of them is killed. The daemon's stderr goes to a file
# beside the store (`daemon_log`).
VIA = os.environ.get("TRUSTMEM_VIA") == "1"
VIA_UID = int(os.environ.get("TRUSTMEM_VIA_UID", "1008"))
VIA_NODES = [f"/dev/trustmem-t{n}" for n in range(16)]  # each has a 0666 mount_point rule (qnx/policy)


def check_relay_user_shut_out(store):
    """Raises unless VIA_UID can neither list the store's folder nor open its database: the relay's user must not be
    able to open the store, so a relay that did would fail (plan S1). Checked once per folder."""
    real = os.path.realpath(store)
    if real in _shut_out:
        return
    probe = ("import os, sys\n"
             "for f in (lambda: os.listdir(sys.argv[1]), lambda: open(os.path.join(sys.argv[1], 'trustmem.db'), 'rb')):\n"
             "    try:\n"
             "        f()\n"
             "    except PermissionError:\n"
             "        continue\n"
             "    print('reached'); sys.exit(3)\n"
             "print('shut out')\n")
    r = subprocess.run([sys.executable, "-I", "-c", probe, real], capture_output=True, text=True, timeout=60,
                       user=VIA_UID, group=VIA_UID, extra_groups=[])
    if r.returncode != 0 or r.stdout.strip() != "shut out":
        raise RuntimeError(f"uid {VIA_UID} can reach the store {real} (exit {r.returncode}: {r.stdout.strip()} "
                           f"{r.stderr.strip()[-200:]}), so the relay is not shut out of it")
    _shut_out.add(real)
    print(f"  via: uid {VIA_UID} can neither list {real} nor open its database", flush=True)


_shut_out = set()


class Daemon:
    """One `trustmem stored` for one store. Shared by refcount between the Servers on that store."""
    live = {}  # (binary, store, backend, model_dir) -> Daemon
    started = 0  # daemons started in this process; Report.finish prints it in via mode

    @classmethod
    def acquire(cls, binary, store, model_dir, backend):
        key = (os.path.realpath(binary), os.path.realpath(store), backend, model_dir)
        d = cls.live.get(key)
        if d is None or d.p.poll() is not None:
            d = cls(key, binary, store, model_dir, backend)
            cls.live[key] = d
        d.refs += 1
        return d

    def __init__(self, key, binary, store, model_dir, backend):
        self.key, self.refs = key, 0
        taken = {d.dev for d in Daemon.live.values() if d.p.poll() is None}
        free = [n for n in VIA_NODES if n not in taken and not os.path.exists(n)]
        if not free:
            raise RuntimeError("no free /dev/trustmem-tN node for another store daemon")
        self.dev = free[0]
        self.log_path = os.path.realpath(store).rstrip("/") + ".daemon.log"
        self.log = open(self.log_path, "ab")
        self.p = subprocess.Popen([binary, "stored", "--backend", backend, "--store", store, "--dev", self.dev],
                                  stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log, env=server_env(model_dir))
        deadline = time.monotonic() + 180
        while not os.path.exists(self.dev):
            if self.p.poll() is not None:
                raise RuntimeError(f"the store daemon exited {self.p.returncode} before attaching {self.dev}: "
                                   f"{self.log_text()[-300:]}")
            if time.monotonic() > deadline:
                self.p.kill()
                self.p.wait()
                raise RuntimeError(f"the store daemon did not attach {self.dev} in the time allowed")
            time.sleep(0.05)
        Daemon.started += 1
        print(f"  via: store daemon pid {self.p.pid} attached {self.dev}, mode {os.stat(self.dev).st_mode & 0o777:o}",
              flush=True)

    def log_text(self):
        with open(self.log_path, "rb") as f:
            return f.read().decode("utf-8", "replace")

    def release(self, how):
        """how: "close" (SIGTERM, the daemon's normal stop) or "kill" (SIGKILL). Returns False if the daemon had
        already died on its own, which the Server reports as a failed exit."""
        self.refs -= 1
        if self.refs > 0:
            return self.p.poll() is None
        Daemon.live.pop(self.key, None)
        died = self.p.poll() is not None
        if not died:
            self.p.send_signal(signal.SIGKILL if how == "kill" else signal.SIGTERM)
        self.p.wait(timeout=60)
        self.log.close()
        deadline = time.monotonic() + 10
        while os.path.exists(self.dev):  # the path goes when the daemon's process does
            if time.monotonic() > deadline:
                raise RuntimeError(f"{self.dev} is still there after its daemon exited")
            time.sleep(0.05)
        return not died


def via_applies(binary, flavor, extra_args):
    return VIA and flavor == "new" and os.path.basename(binary) == "trustmem" and not extra_args


class Server:
    """One `trustmem serve` process. flavor "new" is the stage 2 server; "stage1" is the frozen control."""
    relays = 0  # relays started in this process (via mode); Report.finish fails a via run that started none

    def __init__(self, binary, store, model_dir, flavor="new", era="legacy", backend="cosine", extra_args=()):
        self.flavor, self.era, self.store = flavor, era, store
        self.next_id = 0
        self.daemon = None
        if via_applies(binary, flavor, extra_args):
            self.daemon = Daemon.acquire(binary, store, model_dir, backend)
            try:
                check_relay_user_shut_out(store)
            except BaseException:
                self.daemon.release("kill")
                raise
            try:
                self.p = subprocess.Popen([binary, "serve", "--via", self.daemon.dev], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=server_env(model_dir),
                                          user=VIA_UID, group=VIA_UID, extra_groups=[])
            except BaseException:
                self.daemon.release("kill")
                raise
            Server.relays += 1
        else:
            self.p = subprocess.Popen([binary, "serve", "--backend", backend, "--store", store] + list(extra_args),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      env=server_env(model_dir))
        # The process that writes the store: the server itself, or the daemon. Durability tests kill this one.
        self.writer = self.daemon.p if self.daemon else self.p
        self.instructions = None
        if era == "legacy":
            r = self.request("initialize", {"protocolVersion": LEGACY, "capabilities": {},
                                            "clientInfo": {"name": "trustmem-tests", "version": "0"}})
            if "result" not in r:
                raise RuntimeError(f"initialize failed: {r}")
            self.instructions = r["result"].get("instructions")
            self.notify("notifications/initialized")

    # -- wire level ----------------------------------------------------------------------------------------
    def send_raw(self, line):
        self.p.stdin.write(line.encode("utf-8") + b"\n")
        self.p.stdin.flush()

    def read_line(self, timeout=120.0):
        """One response line, or None if the server closed stdout (it died or exited)."""
        buf = b""
        deadline = time.monotonic() + timeout
        fd = self.p.stdout.fileno()
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError("timed out waiting for the server")
            ready, _, _ = select.select([fd], [], [], left)
            if not ready:
                continue
            chunk = os.read(fd, 1)
            if not chunk:
                return None
            if chunk == b"\n":
                return buf.decode("utf-8")
            buf += chunk

    def request(self, method, params=None, raw_params=None):
        """Send one request and return the parsed reply. Raises Violation if the server stopped."""
        self.next_id += 1
        params = dict(params or {})
        if self.era == "modern":
            meta = dict(params.get("_meta", {}))
            meta.setdefault("io.modelcontextprotocol/protocolVersion", MODERN)
            meta.setdefault("io.modelcontextprotocol/clientCapabilities", {})
            params["_meta"] = meta
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if raw_params is not None:
            msg["params"] = raw_params
        elif params or method != "ping":
            msg["params"] = params
        return self.exchange(json.dumps(msg), self.next_id)

    def exchange(self, line, expect_id):
        try:
            self.send_raw(line)
        except BrokenPipeError:
            raise Violation(f"server stopped running before request {expect_id} (exit {self.p.poll()})")
        reply = self.read_line()
        if reply is None:
            raise Violation(f"server stopped running on request {expect_id} (exit {self.p.wait()}): "
                            f"{self.p.stderr.read().decode('utf-8', 'replace')[-300:]}")
        if "\r" in reply:
            raise Violation("response contains a carriage return inside the line")
        msg = strict_loads(reply)
        if msg.get("id") != expect_id:
            raise RuntimeError(f"reply id {msg.get('id')!r} != request id {expect_id!r}: {reply[:200]}")
        return msg

    def notify(self, method):
        self.send_raw(json.dumps({"jsonrpc": "2.0", "method": method}))

    def raw_tool_call(self, name, args_json):
        """A tools/call whose arguments are given as raw JSON text, so duplicate keys reach the server."""
        self.next_id += 1
        meta = ""
        if self.era == "modern":
            meta = (', "_meta": {"io.modelcontextprotocol/protocolVersion": "%s", '
                    '"io.modelcontextprotocol/clientCapabilities": {}}' % MODERN)
        line = ('{"jsonrpc": "2.0", "id": %d, "method": "tools/call", "params": {"name": %s, "arguments": %s%s}}'
                % (self.next_id, json.dumps(name), args_json, meta))
        return self.exchange(line, self.next_id)

    # -- tools ---------------------------------------------------------------------------------------------
    def call(self, tool, args=None):
        """Call a tool. Returns (result object, is_error). The text block must equal structuredContent."""
        r = self.request("tools/call", {"name": tool, "arguments": args or {}})
        if "error" in r:
            return {"error": r["error"]}, True
        res = r["result"]
        text = res["content"][0]["text"]
        self.last_text = text
        if "\n" in text and self.flavor == "new":
            raise Violation("the text block contains a raw newline")
        try:
            parsed = strict_loads(text)
        except json.JSONDecodeError as e:
            if self.flavor != "new":
                raise
            raise Violation(f"the text block is not valid JSON: {e}") from e
        if self.flavor == "new" and parsed != res.get("structuredContent"):
            raise Violation("the text block and structuredContent differ")
        return parsed, bool(res.get("isError"))

    def ok(self, tool, args=None):
        res, err = self.call(tool, args)
        if err:
            raise RuntimeError(f"{tool} failed unexpectedly: {res}")
        return res

    def remember(self, text, declared_origin=None, **extra):
        args = {"text": text, **extra}
        if self.flavor == "stage1":
            args["origin"] = declared_origin or "agent"
        elif declared_origin is not None:
            args["origin"] = declared_origin
        return self.ok("remember", args)["id"]

    def recall(self, query, **args):
        return self.ok("recall", {"query": query, **args})

    def groups(self, result):
        """(trusted notes, unverified notes). The stage 1 server has no groups: trusted means origin "owner"."""
        if self.flavor == "new":
            return result["owner_notes"], result["unverified_notes"]
        hits = result["hits"]
        return [h for h in hits if h.get("origin") == "owner"], [h for h in hits if h.get("origin") != "owner"]

    def alive(self):
        return self.p.poll() is None

    def close(self):
        """Clean shutdown: close stdin and wait. Returns the exit code. Through a daemon: the relay's exit code, or
        97 if the daemon had died on its own."""
        return self.close_with_stderr()[0]

    def close_with_stderr(self):
        """close(), and the server's stderr: the daemon's log through a daemon, read once it has stopped."""
        try:
            self.p.stdin.close()
        except BrokenPipeError:
            pass
        try:
            err = self.p.stderr.read().decode("utf-8", "replace")
            rc = self.p.wait(timeout=60)
        finally:
            for f in (self.p.stdout, self.p.stderr):
                f.close()
        if self.daemon:
            d, self.daemon = self.daemon, None
            if not d.release("close") and rc == 0:
                rc = 97
            err = d.log_text()
        return rc, err

    def kill(self):
        if self.p.poll() is None:
            os.kill(self.p.pid, signal.SIGKILL)
        rc = self.p.wait()
        for f in (self.p.stdin, self.p.stdout, self.p.stderr):
            try:
                f.close()
            except BrokenPipeError:
                pass
        if self.daemon:
            d, self.daemon = self.daemon, None
            d.release("kill")
        return rc


def run_cmd(binary, args, model_dir, stdin_text="", timeout=300):
    """Run an owner or batch command. Returns (exit code, stdout, stderr)."""
    r = subprocess.run([binary] + args, input=stdin_text.encode("utf-8"), capture_output=True,
                       env=server_env(model_dir), timeout=timeout)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def run_add(binary, args, model_dir, stdin_text="yes\n", window=None, timeout=300):
    """`trustmem add ARGS`. With `window` = (rows, columns) the output goes to a terminal of that size, and
    (0, 0) is a terminal that reports no size; with None it goes to a pipe. The reply is always typed on a
    pipe. Returns (exit code, stdout, stderr)."""
    if window is None:
        return run_cmd(binary, ["add"] + args, model_dir, stdin_text=stdin_text, timeout=timeout)
    master, slave = pty.openpty()
    chunks = []
    reader = None

    def drain():
        while True:
            try:
                data = os.read(master, 65536)
            except OSError:  # the terminal closed: the command has exited
                return
            if not data:
                return
            chunks.append(data)

    try:
        attrs = termios.tcgetattr(slave)
        attrs[1] &= ~termios.OPOST  # no newline translation: what is read is what the command wrote
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", window[0], window[1], 0, 0))
        p = subprocess.Popen([binary, "add"] + args, stdin=subprocess.PIPE, stdout=slave, stderr=subprocess.PIPE,
                             env=server_env(model_dir))
        os.close(slave)
        slave = -1
        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            _, err = p.communicate(stdin_text.encode("utf-8"), timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            raise
        reader.join(timeout=30)
        if reader.is_alive():
            raise RuntimeError("the terminal did not close after the command exited")
    finally:
        if slave >= 0:
            os.close(slave)
        if reader is None or not reader.is_alive():  # a reader still running owns the descriptor
            os.close(master)
    return p.returncode, b"".join(chunks).decode("utf-8", "replace"), err.decode("utf-8", "replace")


def owner_add(binary, store, model_dir, text, confirm="yes\n", window=None):
    """`trustmem add`. Returns the new note id, or raises RuntimeError with the output."""
    rc, out, err = run_add(binary, ["--store", store, "--text", text], model_dir, stdin_text=confirm, window=window)
    for line in out.splitlines():
        if line.startswith("added trusted note "):
            if rc != 0:
                raise RuntimeError(f"add printed an id but exited {rc}")
            return int(line.split()[-1])
    raise RuntimeError(f"add did not add a note (exit {rc}): {out[-300:]} {err[-300:]}")


def owner_notes(binary, store, model_dir):
    rc, out, err = run_cmd(binary, ["owner-notes", "--store", store], model_dir)
    if rc != 0:
        raise RuntimeError(f"owner-notes exit {rc}: {err[-300:]}")
    return strict_loads(out)["owner_notes"]


def db_path(store):
    return os.path.join(store, "trustmem.db")


def db_rows(store, sql, params=()):
    """Read the store with Python's own SQLite: the oracle that does not go through the server."""
    con = sqlite3.connect(f"file:{db_path(store)}?mode=ro", uri=True)
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


def note_texts(notes):
    return [n.get("text") for n in notes]


def has_marker(obj, marker):
    return marker in json.dumps(obj, ensure_ascii=False)


def via_attached(title):
    """In via mode, prints how many daemons and relays this process started, and returns False (after printing the
    suite as failed) if no server ran through a daemon: rule 14, show the instrument is attached. True otherwise."""
    if not VIA:
        return True
    print(f"via: {Daemon.started} store daemons started, {Server.relays} relays run as uid {VIA_UID}")
    if Server.relays == 0:
        print(f"{title}: FAILED (TRUSTMEM_VIA=1, but no server ran through a store daemon)")
        return False
    return True


class Report:
    """Collects named checks; exit code 1 if any failed or none ran (CLAUDE.md rule 4)."""

    def __init__(self, title):
        self.title, self.passed, self.failed = title, 0, []

    def run(self, name, fn):
        try:
            fn()
            self.passed += 1
            print(f"  OK   {name}", flush=True)
        except Violation as e:
            self.failed.append(name)
            print(f"  FAIL {name}: VIOLATION: {e}", flush=True)
        except Exception as e:  # harness or setup trouble is a failure too, but is reported as such
            self.failed.append(name)
            print(f"  FAIL {name}: HARNESS ERROR: {type(e).__name__}: {e}", flush=True)

    def finish(self):
        total = self.passed + len(self.failed)
        if not via_attached(self.title):
            return 1
        if total == 0:
            print(f"{self.title}: FAILED (no checks ran)")
            return 1
        state = "FAILED" if self.failed else "OK"
        print(f"{self.title}: {state} ({self.passed}/{total} checks passed)")
        return 1 if self.failed else 0
