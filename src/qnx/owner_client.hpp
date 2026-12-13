// SPDX-License-Identifier: Apache-2.0
// QNX phase 2 (docs/QNX-PHASE2-PLAN.md, 2.3): the owner's console commands through the store daemon:
//   trustmem add --via DEV --text "..." | --file F
//   trustmem retire --via DEV --id N
//   trustmem owner-notes --via DEV
//
// Each opens DEV and sends one devctl (src/qnx/owner_proto.h); the daemon checks that the sender holds
// trustmem/owner_add, applies the same rules as `--store`, and writes. The console never opens the store. What the
// owner sees and answers is what `add --store` and `retire --store` show (tests/test_qnx_gate.py holds them equal).
//
// Included by src/trustmem.cpp inside its anonymous namespace, after the owner commands, on QNX only. It adds no
// system headers of its own: stored.hpp, included earlier at file scope, brings devctl.h, sys/neutrino.h and the
// protocol header.
#ifndef TRUSTMEM_QNX_OWNER_PROTO_H
#error "include src/qnx/stored.hpp (which includes qnx/owner_proto.h) before qnx/owner_client.hpp"
#endif

namespace owner_via {

int open_dev(const std::string& dev) {
    const int fd = ::open(dev.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) die("cannot open " + dev + ": " + std::strerror(errno));
    return fd;
}

struct Reply {
    int status = -1;
    std::string data;
};

constexpr std::size_t kFirstBuffer = 64 * 1024;       // every reply but a long OWNER_NOTES fits
constexpr std::size_t kMaxBuffer = 64 * 1024 * 1024;  // the largest OWNER_NOTES reply the console will take

// One request: struct trustmem_req and PAYLOAD out; struct trustmem_rep and its data back. Any failure to get a
// whole reply is fatal: the console never guesses what the daemon did.
Reply send(int fd, const std::string& dev, int dcmd, std::uint32_t flags, const std::string& payload) {
    trustmem_req req = {static_cast<std::uint32_t>(payload.size()), flags};
    std::size_t cap = kFirstBuffer;
    for (int attempt = 0; attempt < 2; ++attempt) {
        trustmem_rep rep = {-1, 0};
        std::string buf(cap, '\0');
        iov_t sv[2];
        iov_t rv[2];
        SETIOV(&sv[0], &req, sizeof req);
        SETIOV(&sv[1], const_cast<char*>(payload.data()), payload.size());  // a send buffer: only read
        SETIOV(&rv[0], &rep, sizeof rep);
        SETIOV(&rv[1], buf.data(), buf.size());
        int info = 0;
        const int rc = devctlv(fd, dcmd, payload.empty() ? 1 : 2, 2, sv, rv, &info);
        if (rc != EOK) die("the request to " + dev + " failed: " + std::strerror(rc));
        if (rep.status == -1) die("no answer from " + dev);
        if (rep.len <= cap) {
            buf.resize(rep.len);
            return Reply{rep.status, buf};
        }
        // Only OWNER_NOTES may be longer than the first buffer, and only once: the daemon's other replies are short.
        if (dcmd != static_cast<int>(DCMD_TRUSTMEM_OWNER_NOTES) || rep.len > kMaxBuffer || attempt > 0)
            die("the answer from " + dev + " is " + std::to_string(rep.len) + " bytes, more than expected");
        cap = rep.len;
    }
    die("no answer from " + dev);
}

// As `add` in src/trustmem.cpp, word for word up to the store: the same checks, the same screen, the same question.
// (A copy rather than a shared function: add()'s lines are anchors of the broken builds in scripts/mutants.py.)
int add_via(const std::string& dev, const std::string& text) {
    const std::string bad = note_text_error(text);
    if (!bad.empty()) die(bad);
    const std::string hidden = owner_text_error(text);
    if (!hidden.empty()) die(hidden);
    const std::string question = "A trusted note is shown to the model as coming from you.";
    const std::string shown = "About to add this as a TRUSTED owner note:\n----\n" + text + "\n----\n" + owner_note_summary(text) + "\n";
    const std::string fits = window_error(shown + question + "\n" + kConfirmPrompt, output_window());
    if (!fits.empty()) die(fits);
    const int fd = open_dev(dev);
    std::fputs(shown.c_str(), stdout);
    if (!confirmed(question)) {
        ::close(fd);
        std::printf("not added\n");
        return 1;
    }
    const Reply r = send(fd, dev, DCMD_TRUSTMEM_ADD, 0, text);
    ::close(fd);
    if (r.status != 0) die(r.data);
    std::printf("%s\n", r.data.c_str());
    std::fflush(stdout);
    return 0;
}

// As `retire` in src/trustmem.cpp: a check-only request first (the same ability and rules; it returns the note's
// text), the same screen and question, then the retire itself, which the daemon checks again.
int retire_via(const std::string& dev, std::int64_t id) {
    const int fd = open_dev(dev);
    const std::string ids = std::to_string(id);
    const Reply check = send(fd, dev, DCMD_TRUSTMEM_RETIRE, TRUSTMEM_RETIRE_CHECK, ids);
    if (check.status != 0) {
        ::close(fd);
        die(check.data);
    }
    std::printf("About to retire owner note %lld:\n----\n%s\n----\n", static_cast<long long>(id), check.data.c_str());
    if (!confirmed("A retired note is kept in the store but is never shown again.")) {
        ::close(fd);
        std::printf("not retired\n");
        return 1;
    }
    const Reply r = send(fd, dev, DCMD_TRUSTMEM_RETIRE, 0, ids);
    ::close(fd);
    if (r.status != 0) die(r.data);
    std::printf("%s\n", r.data.c_str());
    return 0;
}

int owner_notes_via(const std::string& dev) {
    const int fd = open_dev(dev);
    const Reply r = send(fd, dev, DCMD_TRUSTMEM_OWNER_NOTES, 0, "");
    ::close(fd);
    if (r.status != 0) die(r.data);
    std::printf("%s\n", r.data.c_str());
    return 0;
}

}  // namespace owner_via
