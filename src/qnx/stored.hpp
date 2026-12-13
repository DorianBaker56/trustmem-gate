// SPDX-License-Identifier: Apache-2.0
// QNX phase 2: the store daemon, `trustmem stored`, and the agent's relay, `trustmem serve --via DEV`. Only
// qnx/build-trustmem.sh builds it: src/trustmem.cpp includes it under `#if defined(__QNX__) &&
// !defined(TRUSTMEM_EXPERIMENT)`, in its anonymous namespace's scope (it uses Server, answer_line and Line from there).
//
// The daemon is a resource manager at DEV (default /dev/trustmem), attached with secpol_resmgr_attach(), so a
// policy's mount_point rule sets the node's owner and mode; the code's own mode is 0600 (plan 2.4). It is the only
// process that opens the store. Each open of DEV is one MCP session with its own Server (protocol era, O8's update
// window, session id); the store and the receipt log are shared and written only by the one dispatch thread.
//
// Message protocol on DEV (plan 2.2): the client writes bytes; each complete line is one MCP request, answered with
// the same Server code and the same bytes as `trustmem serve` on stdio (answer_line). A write stops right after the
// first line that has a reply (a short write) and the reply waits to be read; while it waits, writes fail with
// EAGAIN. So the daemon holds at most one request line (capped at kMaxRequestBytes, like read_request) and one reply
// per connection. A read returns queued reply bytes, or 0 when none are queued.
//
// The owner's requests (plan 2.2 and 2.3, src/qnx/owner_proto.h) are devctl() on any open of DEV: ADD and RETIRE
// need the custom ability trustmem/owner_add, checked on every request against the process that sent it (never at
// open), with the shipped iofunc_client_info_able(); OWNER_NOTES needs nothing. The daemon creates the ability at
// start, before it attaches DEV, and refuses to start if that fails. --owner-gid GID names the group of receipts.log
// and receipts.head: started non-root, the daemon must already be in that group; started as root, it needs --drop-to
// UID:GID, and gives up root for good, keeping only that group, before it opens the store (plan 2.4).
// IOFUNC_OCB_T must be defined, and <sys/iofunc.h> included, before anything includes <sys/resmgr.h>: that header
// sets RESMGR_OCB_T (the handlers' OCB type) to void unless iofunc.h has set it first. Included at file scope.
#if defined(__IOFUNC_H_INCLUDED) || defined(__RESMGR_H_INCLUDED)
#error "src/qnx/stored.hpp must be included before anything includes <sys/iofunc.h> or <sys/resmgr.h>"
#endif
#define IOFUNC_OCB_T struct tm_ocb
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>
#include <secpol/secpol.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>

#include "qnx/owner_proto.h"

static_assert(TRUSTMEM_ADD_MAX == kMaxNoteBytes, "the ADD bound must be the note limit of `trustmem add`");

struct tm_ocb {
    iofunc_ocb_t base;     // first: the iofunc library treats the pointer as an iofunc_ocb_t
    std::uint64_t conn;    // the connection's number in stored::g_conns
};

namespace {
namespace stored {

constexpr int kMaxConnsPerUser = 8;  // plan 2.2: a user's 9th open gets EBUSY

struct Conn {
    std::uint64_t id = 0;
    uid_t uid = 0;
    std::unique_ptr<Server> server;
    std::string in;          // the request line so far, at most kMaxRequestBytes
    bool too_long = false;   // bytes of this line were dropped past kMaxRequestBytes
    std::string out;         // the queued reply, with its newline
    std::size_t out_at = 0;  // how much of `out` has been read
    bool broken = false;     // a request threw: every later read and write fails with EIO
};

std::string g_backend;
fs::path g_store;
std::map<std::uint64_t, Conn> g_conns;
std::map<uid_t, int> g_per_uid;
std::uint64_t g_next_conn = 1;
std::uint64_t g_requests = 0;
resmgr_connect_funcs_t g_cf;
resmgr_io_funcs_t g_io;
iofunc_attr_t g_attr;
int g_ability = -1;              // the id of trustmem/owner_add, from procmgr_ability_create at start
std::unique_ptr<Store> g_owner;  // the owner's requests' own handle on the store, opened after the drop

// The log names connections, users, sizes and outcomes; never a request's or a reply's content.
void logline(const std::string& m) {
    std::fprintf(stderr, "trustmem stored: %s %s\n", utc_now().c_str(), m.c_str());
    std::fflush(stderr);
}

Conn* find(tm_ocb* ocb) {
    const auto it = g_conns.find(ocb->conn);
    return it == g_conns.end() ? nullptr : &it->second;
}

// Does the process that sent this message hold trustmem/owner_add now? Asked of the sender of each request.
bool holds_ability(resmgr_context_t* ctp) {
    struct _client_able able = {static_cast<std::uint32_t>(g_ability), 0, 0, INT_MAX};
    struct _client_info* info = nullptr;
    const int rc = iofunc_client_info_able(ctp, 0, &info, _NTO_CLIENTINFO_GETTYPEID, &able, 1);
    const bool ok = rc == EOK && info != nullptr && able.flags == 1 && !(info->flags & _NTO_CI_UNABLE);
    if (info != nullptr) iofunc_client_info_ext_free(&info);
    return ok;
}

int io_open(resmgr_context_t* ctp, io_open_t* msg, RESMGR_HANDLE_T* handle, void* /*extra*/) {
    struct _client_info* info = nullptr;
    if (iofunc_client_info_ext(ctp, 0, &info, IOFUNC_CLIENTINFO_GETGROUPS) != EOK || info == nullptr) {
        if (info != nullptr) iofunc_client_info_ext_free(&info);
        logline("open refused: no client info");
        return EACCES;
    }
    const uid_t uid = static_cast<uid_t>(info->cred.euid);
    int status = EOK;
    const auto held = g_per_uid.find(uid);  // find, not []: a refused uid leaves no entry
    if (held != g_per_uid.end() && held->second >= kMaxConnsPerUser) {
        status = EBUSY;
    } else {
        status = iofunc_open(ctp, msg, handle, nullptr, info);  // the node's owner and mode decide
    }
    iofunc_client_info_ext_free(&info);
    if (status != EOK) {
        logline("open refused: uid " + std::to_string(uid) + ", " + std::strerror(status));
        return status;
    }
    auto* ocb = static_cast<tm_ocb*>(std::calloc(1, sizeof(tm_ocb)));
    if (ocb == nullptr) return ENOMEM;
    const std::uint64_t id = g_next_conn++;
    ocb->conn = id;
    Conn c;
    c.id = id;
    c.uid = uid;
    try {
        c.server = std::make_unique<Server>(g_backend, g_store,
                                            "s-" + utc_now() + "-" + std::to_string(getpid()) + "-c" + std::to_string(id));
    } catch (const std::exception& ex) {
        std::free(ocb);
        logline("open failed: connection " + std::to_string(id) + ": " + ex.what());
        return EIO;
    }
    status = iofunc_ocb_attach(ctp, msg, &ocb->base, handle, &g_io);
    if (status != EOK) {
        std::free(ocb);
        logline("open failed: connection " + std::to_string(id) + ": ocb attach: " + std::strerror(status));
        return status;
    }
    g_conns.emplace(id, std::move(c));
    ++g_per_uid[uid];
    logline("open: connection " + std::to_string(id) + ", uid " + std::to_string(uid) + ", " +
        std::to_string(g_per_uid[uid]) + " open for this uid");
    return EOK;
}

int io_close_ocb(resmgr_context_t* ctp, void* reserved, tm_ocb* ocb) {
    if (Conn* c = find(ocb)) {
        logline("close: connection " + std::to_string(c->id) + ", uid " + std::to_string(c->uid));
        if (--g_per_uid[c->uid] <= 0) g_per_uid.erase(c->uid);
        g_conns.erase(ocb->conn);
    }
    return iofunc_close_ocb_default(ctp, reserved, &ocb->base);  // frees the OCB (calloc'd above)
}

// One complete line: answer it as `trustmem serve` would and queue the reply. Returns true if a reply was queued.
bool answer(Conn& c) {
    const Line got = c.too_long ? Line::TooLong : Line::Ok;
    const std::size_t bytes = c.in.size();
    const std::uint64_t n = ++g_requests;
    std::optional<std::string> out;
    try {
        out = answer_line(*c.server, got, c.in);
    } catch (const std::exception& ex) {
        c.broken = true;
        logline("request " + std::to_string(n) + ", connection " + std::to_string(c.id) + ": failed: " + ex.what());
        c.in.clear();
        c.too_long = false;
        return false;
    }
    c.in.clear();
    c.too_long = false;
    logline("request " + std::to_string(n) + ", connection " + std::to_string(c.id) + ", uid " + std::to_string(c.uid) +
        ", " + std::to_string(bytes) + (got == Line::TooLong ? "+ bytes (too long)" : " bytes") +
        (out ? ", reply " + std::to_string(out->size() + 1) + " bytes" : ", no reply"));
    if (!out) return false;
    c.out = std::move(*out);
    c.out.push_back('\n');
    c.out_at = 0;
    return true;
}

int io_write(resmgr_context_t* ctp, io_write_t* msg, tm_ocb* ocb) {
    int status = iofunc_write_verify(ctp, msg, &ocb->base, nullptr);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;
    Conn* c = find(ocb);
    if (c == nullptr) return EBADF;
    if (c->broken) return EIO;
    if (c->out_at < c->out.size()) return EAGAIN;  // read the waiting reply first
    const std::size_t n = msg->i.nbytes;
    std::size_t done = 0;
    char buf[16384];
    bool replied = false;
    while (done < n && !replied) {
        const std::size_t want = std::min(sizeof buf, n - done);
        const ssize_t got = resmgr_msgread(ctp, buf, want, sizeof(msg->i) + done);
        if (got <= 0) {
            // Every byte before `done` is already taken into c->in or answered: report them as written, so a retry
            // does not send them again. Only a failure on the first chunk is an error.
            if (done > 0) break;
            return got < 0 ? errno : EFAULT;
        }
        std::size_t i = 0;
        for (; i < static_cast<std::size_t>(got); ++i) {
            const char ch = buf[i];
            if (ch == '\n') {
                if (answer(*c)) {
                    replied = true;
                    ++i;
                    break;
                }
                if (c->broken) return EIO;
            } else if (c->in.size() < kMaxRequestBytes) {
                c->in.push_back(ch);
            } else {
                c->too_long = true;
            }
        }
        done += i;
    }
    _IO_SET_WRITE_NBYTES(ctp, done);
    return _RESMGR_NPARTS(0);
}

int io_read(resmgr_context_t* ctp, io_read_t* msg, tm_ocb* ocb) {
    int status = iofunc_read_verify(ctp, msg, &ocb->base, nullptr);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;
    Conn* c = find(ocb);
    if (c == nullptr) return EBADF;
    if (c->broken) return EIO;
    const std::size_t left = c->out.size() - c->out_at;
    const std::size_t n = std::min<std::size_t>(left, msg->i.nbytes);
    MsgReply(ctp->rcvid, static_cast<long>(n), c->out.data() + c->out_at, n);
    c->out_at += n;
    if (c->out_at >= c->out.size()) {
        c->out.clear();
        c->out_at = 0;
    }
    return _RESMGR_NOREPLY;
}

// ── the owner's requests (devctl) ───────────────────────────────────────────────────────────────────────────

// Reply to a devctl with devctl status EOK, then struct trustmem_rep and DATA (owner_proto.h). msg->i and msg->o
// share memory, so every field of msg->i must have been read before this is called.
int reply_devctl(resmgr_context_t* ctp, io_devctl_t* msg, int status, const std::string& data) {
    trustmem_rep rep = {static_cast<std::int32_t>(status), static_cast<std::uint32_t>(data.size())};
    std::memset(&msg->o, 0, sizeof msg->o);
    msg->o.nbytes = static_cast<std::uint32_t>(sizeof rep + data.size());
    iov_t iov[3];
    SETIOV(&iov[0], &msg->o, sizeof msg->o);
    SETIOV(&iov[1], &rep, sizeof rep);
    SETIOV(&iov[2], const_cast<char*>(data.data()), data.size());  // SETIOV takes void*; the kernel only reads it
    MsgReplyv(ctp->rcvid, EOK, iov, data.empty() ? 2 : 3);
    return _RESMGR_NOREPLY;
}

int io_devctl(resmgr_context_t* ctp, io_devctl_t* msg, tm_ocb* ocb) {
    const int deflt = iofunc_devctl_default(ctp, msg, &ocb->base);
    if (deflt != _RESMGR_DEFAULT) return deflt;
    const unsigned dcmd = static_cast<unsigned>(msg->i.dcmd);
    const char* what = dcmd == static_cast<unsigned>(DCMD_TRUSTMEM_ADD)           ? "ADD"
                       : dcmd == static_cast<unsigned>(DCMD_TRUSTMEM_RETIRE)      ? "RETIRE"
                       : dcmd == static_cast<unsigned>(DCMD_TRUSTMEM_OWNER_NOTES) ? "OWNER_NOTES"
                                                                                  : nullptr;
    if (what == nullptr) return ENOSYS;
    const std::string who = "devctl " + std::string(what) + " from pid " + std::to_string(ctp->info.pid) +
                            " on connection " + std::to_string(ocb->conn);
    const auto answer = [&](int status, const std::string& m, const std::string& data) {
        logline(who + ": " + (status == EOK ? "done" : std::string(std::strerror(status))) + (m.empty() ? "" : ": " + m));
        return reply_devctl(ctp, msg, status, data);
    };
    // The header is read from the sender's message, never trusted from nbytes: devctlv may report its reply size.
    trustmem_req req = {0, 0};
    if (resmgr_msgread(ctp, &req, sizeof req, sizeof(msg->i)) != static_cast<ssize_t>(sizeof req))
        return answer(EINVAL, "no header", "malformed request");
    const bool is_retire = std::string(what) == "RETIRE";
    if (req.flags != 0 && !(is_retire && req.flags == TRUSTMEM_RETIRE_CHECK))
        return answer(EINVAL, "flags " + std::to_string(req.flags), "malformed request");
    const std::uint32_t max = std::string(what) == "ADD" ? TRUSTMEM_ADD_MAX : is_retire ? TRUSTMEM_RETIRE_MAX : 0u;
    if (req.len > max) {
        const std::string m = "payload of " + std::to_string(req.len) + " bytes is over the limit of " + std::to_string(max);
        return answer(EMSGSIZE, m, m);
    }
    if (std::string(what) != "OWNER_NOTES" && !holds_ability(ctp))
        return answer(EACCES, "refused: the sender does not hold " TRUSTMEM_ABILITY, TRUSTMEM_REFUSED);
    std::string payload(req.len, '\0');
    if (req.len > 0 && resmgr_msgread(ctp, payload.data(), req.len, sizeof(msg->i) + sizeof req) !=
                           static_cast<ssize_t>(req.len))
        return answer(EINVAL, "payload shorter than its header says", "malformed request");
    try {
        if (std::string(what) == "ADD") {
            // The same rules as `trustmem add`, which the console has already checked; checked here again because
            // the daemon is what writes the note.
            std::string bad = note_text_error(payload);
            if (bad.empty()) bad = owner_text_error(payload);
            if (!bad.empty()) return answer(EINVAL, "text refused", bad);
            const std::int64_t id = g_owner->add_trusted(payload);
            return answer(EOK, "note " + std::to_string(id), "added trusted note " + std::to_string(id));
        }
        if (is_retire) {
            if (payload.empty() || payload.find_first_not_of("0123456789") != std::string::npos)
                return answer(EINVAL, "bad id", "malformed request");
            const std::int64_t id = std::stoll(payload);
            const std::string ids = std::to_string(id);
            const auto n = g_owner->get(id);
            if (!n) return answer(EINVAL, "no note " + ids, "there is no note " + ids);
            if (n->label != "trusted") return answer(EINVAL, "note " + ids + " not an owner note", "note " + ids + " is not an owner note");
            if (n->valid_to) return answer(EINVAL, "note " + ids + " already retired", "note " + ids + " is already retired");
            if (req.flags == TRUSTMEM_RETIRE_CHECK) return answer(EOK, "check of note " + ids, n->text);
            g_owner->end_note(id, utc_now(), "retired by the owner");
            return answer(EOK, "note " + ids, "retired note " + ids);
        }
        const std::string notes = dump(owner_notes_json(*g_owner));
        return answer(EOK, std::to_string(notes.size()) + " bytes", notes);
    } catch (const std::exception& ex) {
        return answer(EIO, std::string("the store failed: ") + ex.what(), "the store failed; see the daemon's log");
    }
}

// --drop-to UID:GID: give up root for good, keeping only the group OWNER_GID (none if it is -1). Anything short of
// exactly that is fatal: the daemon must never serve as root by mistake.
// The spec is checked by drop_spec() at start, before the attach.
struct DropSpec {
    uid_t uid;
    gid_t gid;
};

DropSpec drop_spec(const std::string& spec) {
    const auto colon = spec.find(':');
    const std::string us = spec.substr(0, colon);
    const std::string gs = colon == std::string::npos ? "" : spec.substr(colon + 1);
    const auto number = [](const std::string& t) {
        return !t.empty() && t.size() <= 9 && t.find_first_not_of("0123456789") == std::string::npos;
    };
    if (!number(us) || !number(gs)) die("--drop-to needs UID:GID, such as 1010:1010");
    const uid_t uid = static_cast<uid_t>(std::stoul(us));
    const gid_t gid = static_cast<gid_t>(std::stoul(gs));
    if (uid == 0) die("--drop-to cannot drop to uid 0");
    if (gid == 0) die("--drop-to cannot drop to gid 0");
    return DropSpec{uid, gid};
}

void drop_to(const std::string& spec, long owner_gid) {
    const auto [uid, gid] = drop_spec(spec);
    const std::string us = std::to_string(uid);
    const std::string gs = std::to_string(gid);
    const gid_t extra = static_cast<gid_t>(owner_gid);
    if (setgroups(owner_gid < 0 ? 0 : 1, owner_gid < 0 ? nullptr : &extra) != 0)
        die(std::string("cannot set the groups: ") + std::strerror(errno));
    if (setgid(gid) != 0) die(std::string("cannot set gid: ") + std::strerror(errno));
    if (setuid(uid) != 0) die(std::string("cannot set uid: ") + std::strerror(errno));
    gid_t got[NGROUPS_MAX];
    const int ng = getgroups(NGROUPS_MAX, got);
    const bool groups_ok = owner_gid < 0 ? ng == 0 : (ng == 1 && got[0] == extra);
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid || !groups_ok)
        die("the drop to " + spec + " did not take");
    if (setuid(0) == 0) die("the drop to " + spec + " can be undone");
    logline("dropped to uid " + us + ", gid " + gs + ", groups " + (owner_gid < 0 ? "none" : std::to_string(owner_gid)));
}

int run(const std::string& backend, const fs::path& store, const std::string& dev, const std::string& drop,
        const std::string& owner_gid_arg) {
    umask(077);  // plan 2.4: every file the daemon creates starts owner-only
    long owner_gid = -1;
    if (!owner_gid_arg.empty()) {
        if (owner_gid_arg.size() > 9 || owner_gid_arg.find_first_not_of("0123456789") != std::string::npos)
            die("--owner-gid needs a group number");
        owner_gid = std::stol(owner_gid_arg);
    }
    if (owner_gid >= 0 && drop.empty()) {
        // QNX phase 2, S3 (manager, 2026-12-03; plan 2.1 and 2.4): under the policy the daemon starts non-root, with
        // the owner's group already among its groups (on -u UID:GID,OWNERGID), and gives its receipt files that group.
        // Started as root it must still drop (fallback F), so there --owner-gid without --drop-to stays refused.
        if (getuid() == 0 || geteuid() == 0) die("--owner-gid needs --drop-to");
        const std::string gs = std::to_string(owner_gid);
        if (owner_gid == 0)
            die("--owner-gid " + gs + " without --drop-to: group 0 is never the owner's group; refusing to start");
        gid_t got[NGROUPS_MAX];
        const int ng = getgroups(NGROUPS_MAX, got);
        if (ng < 0) die(std::string("cannot read this process's groups: ") + std::strerror(errno));
        if (std::find(got, got + ng, static_cast<gid_t>(owner_gid)) == got + ng)
            die("--owner-gid " + gs + " without --drop-to: this process is not in group " + gs + "; refusing to start");
    }
    if (owner_gid == 0) die("--owner-gid cannot be group 0");
    if (!drop.empty()) (void)drop_spec(drop);  // a bad --drop-to stops the daemon here, before the ability and the node
    g_backend = backend;
    g_store = store;
    // The daemon creates the ability before it attaches DEV: with root as its holder when it will drop to another
    // user (the root console), and with no holder otherwise. If the create fails, for any reason, the daemon stops
    // here, before it attaches DEV; the create's result is the ability's id, which the daemon keeps in g_ability for
    // its checks.
    const int ab = procmgr_ability_create(TRUSTMEM_ABILITY, drop.empty() ? 0 : PROCMGR_ADN_ROOT);
    if (ab < 0) die(std::string("cannot create the ability " TRUSTMEM_ABILITY ": ") + std::strerror(-ab) + "; refusing to start");
    g_ability = ab;
    (void)embedder();  // load and check the model before the node appears
    dispatch_t* dpp = dispatch_create();
    if (dpp == nullptr) die(std::string("stored: dispatch_create: ") + std::strerror(errno));
    resmgr_attr_t rattr;
    std::memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 3;
    rattr.msg_max_size = 4096;  // a write's data and a devctl's payload are read with resmgr_msgread
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_cf, _RESMGR_IO_NFUNCS, &g_io);
    g_cf.open = io_open;
    g_io.read = io_read;
    g_io.write = io_write;
    g_io.devctl = io_devctl;
    g_io.close_ocb = io_close_ocb;
    iofunc_attr_init(&g_attr, S_IFCHR | 0600, nullptr, nullptr);
    g_attr.uid = geteuid();
    g_attr.gid = getegid();
    bool perms_set = false;
    const int id = secpol_resmgr_attach(nullptr, dpp, &rattr, dev.c_str(), _FTYPE_ANY, 0, &g_cf, &g_io, &g_attr, &perms_set);
    if (id == -1) die("stored: secpol_resmgr_attach(" + dev + "): " + std::strerror(errno));
    char mode[8];
    std::snprintf(mode, sizeof mode, "0%o", static_cast<unsigned>(g_attr.mode & 07777));
    logline("attached " + dev + ": perms_set=" + std::to_string(perms_set ? 1 : 0) + " mode=" + mode + " uid=" +
        std::to_string(g_attr.uid) + " gid=" + std::to_string(g_attr.gid) + "; pid " + std::to_string(getpid()) +
        ", uid " + std::to_string(getuid()) + ", euid " + std::to_string(geteuid()) + "; store " + store.string() +
        "; ability " TRUSTMEM_ABILITY " id " + std::to_string(g_ability));
    if (!drop.empty()) drop_to(drop, owner_gid);
    g_receipt_gid = owner_gid;  // plan 2.4: receipts.log and receipts.head go to the owner's group, 0640
    {
        // At start, as serve() does: finish a receipt step a crash cut off. After the drop, so that every file the
        // daemon makes is its user's.
        Server anchor(backend, store, "s-" + utc_now() + "-" + std::to_string(getpid()) + "-start");
        anchor.settle_receipts();
    }
    g_owner = std::make_unique<Store>(store, backend_is_hybrid(backend));
    logline("serving " + dev);
    dispatch_context_t* ctp = dispatch_context_alloc(dpp);
    if (ctp == nullptr) die(std::string("stored: dispatch_context_alloc: ") + std::strerror(errno));
    for (;;) {
        ctp = dispatch_block(ctp);
        if (ctp == nullptr) die(std::string("stored: dispatch_block: ") + std::strerror(errno));
        dispatch_handler(ctp);
    }
}

// ── the relay ───────────────────────────────────────────────────────────────────────────────────────────────
// `trustmem serve --via DEV`: stdin's lines go to DEV, the replies come back to stdout. It never opens the store.

bool write_all(int fd, const char* p, std::size_t n) {
    while (n > 0) {
        const ssize_t w = ::write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        p += w;
        n -= static_cast<std::size_t>(w);
    }
    return true;
}

[[noreturn]] void relay_fail(const std::string& dev, const char* what) {
    std::fprintf(stderr, "trustmem: %s %s: %s\n", what, dev.c_str(), std::strerror(errno));
    std::exit(1);
}

// Read the queued reply, if any, until the daemon has none left, and pass it to stdout.
void drain(int fd, const std::string& dev) {
    char buf[65536];
    for (;;) {
        const ssize_t r = ::read(fd, buf, sizeof buf);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) relay_fail(dev, "cannot read from");
        if (r == 0) return;
        if (!write_all(1, buf, static_cast<std::size_t>(r))) std::exit(0);  // stdout closed: the client has gone
    }
}

int relay(const std::string& dev) {
    const int fd = ::open(dev.c_str(), O_RDWR);
    if (fd < 0) relay_fail(dev, "cannot open");
    char buf[65536];
    bool partial = false;  // bytes of a line have been sent without its newline
    for (;;) {
        const ssize_t r = ::read(0, buf, sizeof buf);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) {
            std::fprintf(stderr, "trustmem: cannot read stdin: %s\n", std::strerror(errno));
            return 1;
        }
        if (r == 0) break;
        // One line per write: the daemon answers it during the write, so its reply is queued when the write returns.
        const char* p = buf;
        const char* end = buf + r;
        while (p < end) {
            const char* nl = static_cast<const char*>(std::memchr(p, '\n', static_cast<std::size_t>(end - p)));
            const char* stop = nl ? nl + 1 : end;
            if (!write_all(fd, p, static_cast<std::size_t>(stop - p))) relay_fail(dev, "cannot write to");
            partial = (nl == nullptr);
            if (nl) drain(fd, dev);
            p = stop;
        }
    }
    // At end of input a last line without its newline is still a request, as on stdio (read_request).
    if (partial) {
        if (!write_all(fd, "\n", 1)) relay_fail(dev, "cannot write to");
        drain(fd, dev);
    }
    ::close(fd);
    return 0;
}

}  // namespace stored
}  // namespace
