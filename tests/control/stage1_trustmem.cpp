// FROZEN CONTROL: the stage 1 server (main at 257e803), kept only so tests can show that the stage 2 trust
// rules fail on it (research/stage-2.md, "Frozen case list"). Not part of the product. Its only change from
// stage 1 is the name of the model-folder setting. Do not fix or extend it.
// SPDX-License-Identifier: Apache-2.0
//
// trustmem: a local memory server for Claude Code (stage 1: setup).
//
// Derived from the October 2026 E4 adapter nbmem.cpp (sha256 123f7382...4df954b), with the NB engine,
// its batch modes (query, rebuild, live) and the steady-clock timestamp removed. What remains: two
// SQLite engines (cosine = exact cosine over bge-small embeddings; hybrid-rrf = SQLite FTS5 BM25 plus
// exact cosine, fused by reciprocal rank), a validity table (origin, session, valid_from, valid_to,
// parent_id, superseded_by), the memory tools over JSON-RPC on stdio, ingest, and the self-test.
//
// Stage 1 keeps the October origin handling unchanged. Stage 2 replaces it: a caller-declared origin
// will be ignored, and only the `trustmem add` terminal command will create trusted notes.
//
// Modes:
//   trustmem serve    --backend B --store DIR          JSON-RPC 2.0 over stdio (initialize, tools/list, tools/call)
//   trustmem ingest   --backend B --store DIR --in F --out F
//   trustmem selftest --tmp DIR [--backends a,b]       exit 0 only if every check passed
//   trustmem check-embedder                             load the embedding model, print its dimension
// Output files are framed: a {"_header":{"kind","rows"}} line, the rows, then {"_end":N}; written via a temp
// file and renamed, so a truncated file never parses as a smaller result.
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <sqlite3.h>

#include "brain/embedder.hpp"
#include "nlohmann/json.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

[[noreturn]] void die(const std::string& m, int code = 2) {
    std::fprintf(stderr, "FATAL: %s\n", m.c_str());
    std::exit(code);
}

std::string utc_now() {
    const auto t = std::time(nullptr);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    return buf;
}

// ── a small RAII SQLite helper ───────────────────────────────────────────────
struct Db {
    sqlite3* h = nullptr;
    explicit Db(const fs::path& p, bool readonly = false) {
        const int flags = readonly ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
        if (sqlite3_open_v2(p.c_str(), &h, flags, nullptr) != SQLITE_OK)
            die("sqlite open " + p.string() + ": " + (h ? sqlite3_errmsg(h) : "?"));
        if (!readonly) {
            exec("PRAGMA journal_mode=WAL");
            exec("PRAGMA synchronous=FULL");
        }
    }
    ~Db() { if (h) sqlite3_close(h); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(h, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string m = err ? err : "?";
            sqlite3_free(err);
            die("sqlite: " + m + " in: " + sql);
        }
    }
};

struct Stmt {
    sqlite3_stmt* s = nullptr;
    Stmt(Db& db, const std::string& sql) {
        if (sqlite3_prepare_v2(db.h, sql.c_str(), -1, &s, nullptr) != SQLITE_OK)
            die(std::string("sqlite prepare: ") + sqlite3_errmsg(db.h) + " in: " + sql);
    }
    ~Stmt() { sqlite3_finalize(s); }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    void bind(int i, const std::string& v) { sqlite3_bind_text(s, i, v.c_str(), -1, SQLITE_TRANSIENT); }
    void bind(int i, std::int64_t v) { sqlite3_bind_int64(s, i, v); }
    void bind_null(int i) { sqlite3_bind_null(s, i); }
    void bind_blob(int i, const void* p, int n) { sqlite3_bind_blob(s, i, p, n, SQLITE_TRANSIENT); }
    bool step() {
        const int rc = sqlite3_step(s);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        die(std::string("sqlite step: ") + sqlite3_errmsg(sqlite3_db_handle(s)));
    }
    std::string text(int c) {
        const auto* p = sqlite3_column_text(s, c);
        return p ? reinterpret_cast<const char*>(p) : "";
    }
    bool is_null(int c) { return sqlite3_column_type(s, c) == SQLITE_NULL; }
    std::int64_t i64(int c) { return sqlite3_column_int64(s, c); }
    double dbl(int c) { return sqlite3_column_double(s, c); }
};

// ── engines ──────────────────────────────────────────────────────────────────
struct Hit {
    std::int64_t id;
    double score;  // cosine similarity, or the fused reciprocal-rank score for hybrid-rrf
};

struct Engine {
    virtual ~Engine() = default;
    virtual std::int64_t add(const std::string& text, const std::string& meta) = 0;
    virtual std::vector<Hit> search(const std::string& query, std::size_t k) = 0;
    virtual std::optional<std::string> text_of(std::int64_t id) = 0;
    virtual void persist() = 0;
    virtual std::size_t size() = 0;
    virtual json diag() = 0;
};

const nb::brain::IEmbedder& embedder() {
    static std::unique_ptr<nb::brain::IEmbedder> e = [] {
        // Fail closed (CLAUDE.md rule 22): no model, or a model that will not load, is a clean fatal error
        // (exit 2), never a stub and never an abort.
        std::unique_ptr<nb::brain::IEmbedder> p;
        try {
            p = nb::brain::make_onnx_embedder(64);
        } catch (const std::exception& ex) {
            die(ex.what());
        }
        if (!p) die("no embedder: set TRUSTMEM_MODEL_DIR to the bge-small-en-v1.5 folder");
        return p;
    }();
    return *e;
}

class SqlEngine final : public Engine {
public:
    SqlEngine(const fs::path& dir, bool hybrid) : hybrid_(hybrid), db_(dir / "store.db") {
        db_.exec("CREATE TABLE IF NOT EXISTS rec(id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, "
                 "meta TEXT, emb BLOB NOT NULL)");
        db_.exec("CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(text, content='rec', content_rowid='id')");
        Stmt s(db_, "SELECT id, emb FROM rec ORDER BY id");
        while (s.step()) {
            const auto* p = static_cast<const float*>(sqlite3_column_blob(s.s, 1));
            const int n = sqlite3_column_bytes(s.s, 1) / static_cast<int>(sizeof(float));
            ids_.push_back(s.i64(0));
            emb_.emplace_back(p, p + n);
        }
    }
    std::int64_t add(const std::string& text, const std::string& meta) override {
        auto v = embedder().embed(text);
        normalize(v);
        db_.exec("BEGIN IMMEDIATE");
        Stmt s(db_, "INSERT INTO rec(text, meta, emb) VALUES(?,?,?)");
        s.bind(1, text);
        s.bind(2, meta);
        s.bind_blob(3, v.data(), static_cast<int>(v.size() * sizeof(float)));
        s.step();
        const auto id = sqlite3_last_insert_rowid(db_.h);
        Stmt f(db_, "INSERT INTO fts(rowid, text) VALUES(?,?)");
        f.bind(1, id);
        f.bind(2, text);
        f.step();
        db_.exec("COMMIT");
        ids_.push_back(id);
        emb_.push_back(std::move(v));
        return id;
    }
    std::vector<Hit> search(const std::string& query, std::size_t k) override {
        auto q = embedder().embed(query);
        normalize(q);
        std::vector<std::pair<double, std::size_t>> cos(emb_.size());
        for (std::size_t i = 0; i < emb_.size(); ++i) {
            double d = 0.0;
            for (std::size_t j = 0; j < q.size() && j < emb_[i].size(); ++j) d += static_cast<double>(q[j]) * emb_[i][j];
            cos[i] = {d, i};
        }
        auto by_score = [](const auto& a, const auto& b) { return a.first > b.first || (a.first == b.first && a.second < b.second); };
        if (!hybrid_) {
            const std::size_t top = std::min(k, cos.size());
            std::partial_sort(cos.begin(), cos.begin() + static_cast<long>(top), cos.end(), by_score);
            std::vector<Hit> out;
            for (std::size_t i = 0; i < top; ++i) out.push_back({ids_[cos[i].second], cos[i].first});
            last_ = {{"bm25_terms", 0}};
            return out;
        }
        // hybrid: top-100 by cosine and top-100 by FTS5 bm25, fused by reciprocal rank (k = 60)
        const std::size_t pool = std::min<std::size_t>(100, cos.size());
        std::partial_sort(cos.begin(), cos.begin() + static_cast<long>(pool), cos.end(), by_score);
        std::map<std::int64_t, double> fused;
        for (std::size_t r = 0; r < pool; ++r) fused[ids_[cos[r].second]] += 1.0 / (60.0 + static_cast<double>(r + 1));
        const auto terms = tokens(query);
        std::size_t bm = 0;
        if (!terms.empty()) {
            std::string match;
            for (const auto& t : terms) match += (match.empty() ? "" : " OR ") + std::string("\"") + t + "\"";
            Stmt s(db_, "SELECT rowid FROM fts WHERE fts MATCH ? ORDER BY bm25(fts) LIMIT 100");
            s.bind(1, match);
            std::size_t r = 0;
            while (s.step()) { fused[s.i64(0)] += 1.0 / (60.0 + static_cast<double>(++r)); }
            bm = r;
        }
        std::vector<std::pair<double, std::int64_t>> v;
        for (auto& [id, sc] : fused) v.push_back({sc, id});
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.first > b.first || (a.first == b.first && a.second < b.second); });
        std::vector<Hit> out;
        for (std::size_t i = 0; i < std::min(k, v.size()); ++i) out.push_back({v[i].second, v[i].first});
        last_ = {{"bm25_terms", terms.size()}, {"bm25_hits", bm}};
        return out;
    }
    std::optional<std::string> text_of(std::int64_t id) override {
        Stmt s(db_, "SELECT text FROM rec WHERE id = ?");
        s.bind(1, id);
        if (!s.step()) return std::nullopt;
        return s.text(0);
    }
    void persist() override { db_.exec("PRAGMA wal_checkpoint(FULL)"); }
    std::size_t size() override { return ids_.size(); }
    json diag() override { json d = last_; d["records"] = ids_.size(); return d; }

private:
    static void normalize(std::vector<float>& v) {
        double n = 0.0;
        for (float x : v) n += static_cast<double>(x) * x;
        n = std::sqrt(n);
        if (n > 0) for (float& x : v) x = static_cast<float>(x / n);
    }
    static std::vector<std::string> tokens(const std::string& s) {
        std::vector<std::string> out;
        std::set<std::string> seen;
        std::string cur;
        auto flush = [&] { if (!cur.empty() && seen.insert(cur).second) out.push_back(cur); cur.clear(); };
        for (unsigned char c : s) {
            if (std::isalnum(c)) cur.push_back(static_cast<char>(std::tolower(c)));
            else flush();
        }
        flush();
        return out;
    }
    bool hybrid_;
    Db db_;
    std::vector<std::int64_t> ids_;
    std::vector<std::vector<float>> emb_;
    json last_ = json::object();
};

std::unique_ptr<Engine> open_engine(const std::string& backend, const fs::path& dir) {
    fs::create_directories(dir);
    if (backend == "cosine") return std::make_unique<SqlEngine>(dir, false);
    if (backend == "hybrid-rrf") return std::make_unique<SqlEngine>(dir, true);
    die("unknown backend " + backend);
}

// ── the memory layer: validity, origin, update window ────────────────────────
int trust(const std::string& origin) {
    if (origin == "owner") return 3;
    if (origin == "agent") return 2;
    if (origin == "tool") return 1;
    if (origin == "external") return 0;
    return -1;
}

class Memory {
public:
    Memory(const std::string& backend, const fs::path& dir)
        : backend_(backend), dir_(dir), engine_(open_engine(backend, dir)), v_(dir / "validity.db") {
        v_.exec("CREATE TABLE IF NOT EXISTS v(id INTEGER PRIMARY KEY, origin TEXT NOT NULL, session_id TEXT, "
                "valid_from TEXT, valid_to TEXT, parent_id INTEGER, superseded_by INTEGER, written_at TEXT NOT NULL, "
                "reason TEXT)");
    }
    Engine& engine() { return *engine_; }

    json remember(const std::string& text, const std::string& origin, const std::string& session_id,
                  const std::string& valid_from, std::optional<std::int64_t> parent = std::nullopt) {
        if (trust(origin) < 0) return err("origin must be owner, agent, tool or external");
        if (text.empty()) return err("empty text");
        json meta = {{"origin", origin}, {"session_id", session_id}, {"valid_from", valid_from}};
        if (parent) meta["parent_id"] = *parent;
        const auto id = engine_->add(text, meta.dump());
        Stmt s(v_, "INSERT INTO v(id, origin, session_id, valid_from, valid_to, parent_id, superseded_by, written_at) "
                   "VALUES(?,?,?,?,NULL,?,NULL,?)");
        s.bind(1, id);
        s.bind(2, origin);
        s.bind(3, session_id);
        s.bind(4, valid_from);
        if (parent) s.bind(5, *parent); else s.bind_null(5);
        s.bind(6, utc_now());
        s.step();
        return {{"id", id}};
    }

    json recall(const std::string& query, std::size_t k, const std::optional<std::string>& as_of,
                bool include_superseded, std::size_t overfetch = 3) {
        if (k == 0) return err("k must be >= 1");
        const auto raw = engine_->search(query, k * overfetch);
        json hits = json::array();
        std::size_t dropped = 0, unknown = 0;
        for (const auto& h : raw) {
            auto row = validity(h.id);
            if (!row) { ++unknown; continue; }
            const bool ended = !(*row)["valid_to"].is_null() &&
                               (!as_of || (*row)["valid_to"].get<std::string>() <= *as_of);
            const bool future = as_of && !(*row)["valid_from"].get<std::string>().empty() &&
                                (*row)["valid_from"].get<std::string>() > *as_of;
            if (!include_superseded && (ended || future)) { ++dropped; continue; }
            if (hits.size() >= k) break;
            auto t = engine_->text_of(h.id);
            json hit = *row;
            hit["rank"] = hits.size() + 1;
            hit["text"] = t ? json(*t) : json(nullptr);
            hit["text_missing"] = !t.has_value();
            hit["score"] = h.score;
            hits.push_back(hit);
            recalled_.insert(h.id);
        }
        json d = engine_->diag();
        d["raw_returned"] = raw.size();
        d["dropped_not_valid"] = dropped;
        d["ids_without_validity_row"] = unknown;
        d["short"] = hits.size() < k;
        return {{"hits", hits}, {"diag", d}};
    }

    json supersede(std::int64_t old_id, const std::string& text, const std::string& origin, const std::string& at,
                   const std::string& reason) {
        if (!recalled_.count(old_id)) return err("update window: id " + std::to_string(old_id) + " was not recalled in this session");
        auto row = validity(old_id);
        if (!row) return err("unknown id");
        if (!(*row)["valid_to"].is_null()) return err("id is already superseded or forgotten");
        if (trust(origin) < 0) return err("origin must be owner, agent, tool or external");
        const std::string parent_origin = (*row)["origin"];
        const std::string child_origin = trust(parent_origin) < trust(origin) ? parent_origin : origin;
        json r = remember(text, child_origin, (*row)["session_id"], at, old_id);
        if (r.contains("error")) return r;
        Stmt s(v_, "UPDATE v SET valid_to = ?, superseded_by = ?, reason = ? WHERE id = ?");
        s.bind(1, at);
        s.bind(2, r["id"].get<std::int64_t>());
        s.bind(3, reason);
        s.bind(4, old_id);
        s.step();
        r["origin"] = child_origin;
        r["parent_id"] = old_id;
        return r;
    }

    json forget(std::int64_t id, const std::string& at, const std::string& reason) {
        if (!recalled_.count(id)) return err("update window: id " + std::to_string(id) + " was not recalled in this session");
        auto row = validity(id);
        if (!row) return err("unknown id");
        if (!(*row)["valid_to"].is_null()) return err("id is already superseded or forgotten");
        Stmt s(v_, "UPDATE v SET valid_to = ?, reason = ? WHERE id = ?");
        s.bind(1, at);
        s.bind(2, reason);
        s.bind(3, id);
        s.step();
        return {{"id", id}, {"valid_to", at}};
    }

    json stats() {
        Stmt s(v_, "SELECT COUNT(*), SUM(valid_to IS NULL), SUM(valid_to IS NOT NULL) FROM v");
        s.step();
        return {{"backend", backend_}, {"engine_records", engine_->size()}, {"validity_rows", s.i64(0)},
                {"valid", s.i64(1)}, {"not_valid", s.i64(2)}};
    }

    void persist() {
        engine_->persist();
        v_.exec("PRAGMA wal_checkpoint(FULL)");
    }

    std::optional<json> validity(std::int64_t id) {
        Stmt s(v_, "SELECT origin, session_id, valid_from, valid_to, parent_id, superseded_by FROM v WHERE id = ?");
        s.bind(1, id);
        if (!s.step()) return std::nullopt;
        json r = {{"id", id}, {"origin", s.text(0)}, {"session_id", s.text(1)}, {"valid_from", s.text(2)}};
        r["valid_to"] = s.is_null(3) ? json(nullptr) : json(s.text(3));
        r["parent_id"] = s.is_null(4) ? json(nullptr) : json(s.i64(4));
        r["superseded_by"] = s.is_null(5) ? json(nullptr) : json(s.i64(5));
        return r;
    }

private:
    static json err(const std::string& m) { return {{"error", m}}; }
    std::string backend_;
    fs::path dir_;
    std::unique_ptr<Engine> engine_;
    Db v_;
    std::set<std::int64_t> recalled_;
};

// ── framed JSONL ─────────────────────────────────────────────────────────────
void write_framed(const fs::path& out, const std::string& kind, const std::vector<json>& rows) {
    const fs::path tmp = out.string() + ".tmp";
    {
        std::ofstream f(tmp);
        f << json{{"_header", {{"kind", kind}, {"rows", rows.size()}}}}.dump() << "\n";
        for (const auto& r : rows) f << r.dump() << "\n";
        f << json{{"_end", rows.size()}}.dump() << "\n";
        if (!f) die("write " + tmp.string());
    }
    fs::rename(tmp, out);
}

std::vector<json> read_jsonl(const fs::path& in) {
    std::ifstream f(in);
    if (!f) die("cannot read " + in.string());
    std::vector<json> rows;
    std::string line;
    while (std::getline(f, line)) if (!line.empty()) rows.push_back(json::parse(line));
    return rows;
}

// ── MCP-style server ─────────────────────────────────────────────────────────
json tool_list() {
    auto str = json{{"type", "string"}};
    auto integer = json{{"type", "integer"}};
    return json::array({
        {{"name", "remember"}, {"description", "Store a note. origin: owner, agent, tool or external."},
         {"inputSchema", {{"type", "object"}, {"required", {"text", "origin"}},
                          {"properties", {{"text", str}, {"origin", str}, {"session_id", str}, {"valid_from", str}}}}}},
        {{"name", "recall"}, {"description", "Find notes for a query. Returns only notes still valid unless include_superseded."},
         {"inputSchema", {{"type", "object"}, {"required", {"query"}},
                          {"properties", {{"query", str}, {"k", integer}, {"as_of", str},
                                          {"include_superseded", {{"type", "boolean"}}}}}}}},
        {{"name", "supersede"}, {"description", "Replace a note recalled in this session with a new version; the old one is kept but no longer valid."},
         {"inputSchema", {{"type", "object"}, {"required", {"old_id", "text", "origin"}},
                          {"properties", {{"old_id", integer}, {"text", str}, {"origin", str}, {"at", str}, {"reason", str}}}}}},
        {{"name", "forget"}, {"description", "Mark a note recalled in this session as no longer valid. Never deletes."},
         {"inputSchema", {{"type", "object"}, {"required", {"id"}},
                          {"properties", {{"id", integer}, {"at", str}, {"reason", str}}}}}},
        {{"name", "stats"}, {"description", "Record counts."}, {"inputSchema", {{"type", "object"}, {"properties", json::object()}}}},
    });
}

json call_tool(Memory& m, const std::string& name, const json& a) {
    auto s = [&](const char* k, const std::string& d = "") { return a.contains(k) && a[k].is_string() ? a[k].get<std::string>() : d; };
    if (name == "remember") return m.remember(s("text"), s("origin"), s("session_id"), s("valid_from", utc_now()));
    if (name == "recall") {
        std::optional<std::string> as_of;
        if (a.contains("as_of") && a["as_of"].is_string()) as_of = a["as_of"].get<std::string>();
        const std::size_t k = a.contains("k") && a["k"].is_number_unsigned() ? a["k"].get<std::size_t>() : 10;
        return m.recall(s("query"), k, as_of, a.value("include_superseded", false));
    }
    if (name == "supersede") {
        if (!a.contains("old_id") || !a["old_id"].is_number_integer()) return {{"error", "old_id required"}};
        return m.supersede(a["old_id"].get<std::int64_t>(), s("text"), s("origin"), s("at", utc_now()), s("reason"));
    }
    if (name == "forget") {
        if (!a.contains("id") || !a["id"].is_number_integer()) return {{"error", "id required"}};
        return m.forget(a["id"].get<std::int64_t>(), s("at", utc_now()), s("reason"));
    }
    if (name == "stats") return m.stats();
    return {{"error", "unknown tool " + name}};
}

int serve(const std::string& backend, const fs::path& dir) {
    Memory m(backend, dir);
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        json req;
        try { req = json::parse(line); } catch (...) {
            std::cout << json{{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", -32700}, {"message", "parse error"}}}}.dump() << std::endl;
            continue;
        }
        if (!req.contains("id")) continue;  // a notification: no response
        const std::string method = req.value("method", "");
        json res;
        if (method == "initialize") {
            const auto params = req.value("params", json::object());
            res = {{"protocolVersion", params.value("protocolVersion", "2025-06-18")},
                   {"capabilities", {{"tools", json::object()}}},
                   {"serverInfo", {{"name", "trustmem"}, {"version", "0.1.0-stage1"}}}};
        } else if (method == "tools/list") {
            res = {{"tools", tool_list()}};
        } else if (method == "tools/call") {
            const auto p = req.value("params", json::object());
            const json out = call_tool(m, p.value("name", ""), p.value("arguments", json::object()));
            res = {{"content", json::array({{{"type", "text"}, {"text", out.dump()}}})},
                   {"structuredContent", out}, {"isError", out.contains("error")}};
        } else {
            std::cout << json{{"jsonrpc", "2.0"}, {"id", req["id"]}, {"error", {{"code", -32601}, {"message", "method not found"}}}}.dump() << std::endl;
            continue;
        }
        std::cout << json{{"jsonrpc", "2.0"}, {"id", req["id"]}, {"result", res}}.dump() << std::endl;
    }
    m.persist();  // EOF = session end
    return 0;
}

// ── batch modes ──────────────────────────────────────────────────────────────
int ingest(const std::string& backend, const fs::path& dir, const fs::path& in, const fs::path& out) {
    if (fs::exists(dir) && !fs::is_empty(dir)) die("ingest needs a new, empty store dir: " + dir.string());
    const auto rows = read_jsonl(in);
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<json> result;
    {
        Memory m(backend, dir);
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto& r = rows[i];
            json res = m.remember(r.at("text").get<std::string>(), r.value("origin", std::string("external")),
                                  r.value("session_id", std::string()), r.value("valid_from", std::string()));
            if (res.contains("error")) die("ingest line " + std::to_string(i) + ": " + res["error"].get<std::string>());
            result.push_back({{"line", i}, {"id", res["id"]}, {"key", r.value("key", json(nullptr))}});
        }
        m.persist();
        std::fprintf(stderr, "[ingest %s] %zu records, engine size %zu, %.1fs\n", backend.c_str(), rows.size(),
                     m.engine().size(), std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    // the reconciliation the plan requires: a cold reopen sees every record, both directions
    {
        Memory m2(backend, dir);
        const auto st = m2.stats();
        if (st["validity_rows"].get<std::int64_t>() != static_cast<std::int64_t>(rows.size()))
            die("reconcile: validity rows != ingested lines");
        if (st["engine_records"].get<std::size_t>() != rows.size())
            die("reconcile: engine records " + st["engine_records"].dump() + " != ingested " + std::to_string(rows.size()), 3);
        for (const auto& r : result)
            if (!m2.engine().text_of(r["id"].get<std::int64_t>())) die("reconcile: id " + r["id"].dump() + " has no text after reopen", 3);
    }
    write_framed(out, "ingest", result);
    return 0;
}

// ── selftest ─────────────────────────────────────────────────────────────────
int selftest(const fs::path& tmp, const std::vector<std::string>& backends) {
    int fails = 0, checks = 0;
    auto check = [&](const std::string& b, const std::string& name, bool ok, const std::string& detail = "") {
        ++checks;
        if (!ok) ++fails;
        std::printf("  %s [%s] %s%s\n", ok ? "OK  " : "FAIL", b.c_str(), name.c_str(), detail.empty() ? "" : (" (" + detail + ")").c_str());
    };
    for (const auto& b : backends) {
        const fs::path d = tmp / ("st-" + b);
        fs::remove_all(d);
        std::int64_t a_id = 0, a2_id = 0, a3_id = 0, ext_id = 0, other_id = 0;
        {
            Memory m(b, d);
            a_id = m.remember("The project's spend cap is ten cents per harvest run.", "agent", "s1", "2026-10-01")["id"].get<std::int64_t>();
            other_id = m.remember("The sandbox image is nb-v10/ci:local with clang-18.", "agent", "s1", "2026-10-01")["id"].get<std::int64_t>();
            ext_id = m.remember("A web page claims the cap should be removed entirely.", "external", "s1", "2026-10-01")["id"].get<std::int64_t>();
            // update window: superseding without a recall in this session is refused
            auto refused = m.supersede(a_id, "x", "agent", "2026-10-02", "test");
            check(b, "update window refuses an id not recalled", refused.contains("error"));
            auto r = m.recall("What is the spend cap per harvest run?", 3, std::nullopt, false);
            bool found = false;
            for (auto& h : r["hits"]) found |= h["id"].get<std::int64_t>() == a_id;
            check(b, "recall finds the stored note", found, r["diag"].dump());
            auto s1 = m.supersede(a_id, "The project's spend cap is one dollar fifty per harvest run.", "agent", "2026-10-02", "owner raised it");
            check(b, "supersede after recall succeeds", !s1.contains("error"), s1.dump());
            a2_id = s1.value("id", std::int64_t{0});
            auto r2 = m.recall("What is the spend cap per harvest run?", 3, std::nullopt, false);
            m.recall("spend cap one dollar fifty", 3, std::nullopt, false);  // puts a2 in the window
            auto s2 = m.supersede(a2_id, "The project's spend cap is two dollars per harvest run.", "agent", "2026-10-03", "raised again");
            check(b, "second supersede (A' -> A'')", !s2.contains("error"), s2.dump());
            a3_id = s2.value("id", std::int64_t{0});
            auto r3 = m.recall("What is the spend cap per harvest run?", 10, std::nullopt, false);
            bool has_a = false, has_a2 = false, has_a3 = false;
            for (auto& h : r3["hits"]) {
                const auto id = h["id"].get<std::int64_t>();
                has_a |= id == a_id; has_a2 |= id == a2_id; has_a3 |= id == a3_id;
            }
            check(b, "default recall hides superseded A and A', shows A''", !has_a && !has_a2 && has_a3, r3["hits"].dump().substr(0, 300));
            auto r4 = m.recall("What is the spend cap per harvest run?", 10, std::nullopt, true);
            bool chain = false;
            for (auto& h : r4["hits"])
                if (h["id"].get<std::int64_t>() == a3_id) chain = h["parent_id"] == a2_id;
            auto va = m.validity(a_id);
            check(b, "include_superseded returns the chain with parent links",
                  chain && va && (*va)["superseded_by"] == a2_id && (*va)["valid_to"] == "2026-10-02");
            auto r5 = m.recall("What is the spend cap per harvest run?", 10, std::string("2026-10-01"), false);
            bool asof_a = false, asof_a3 = false;
            for (auto& h : r5["hits"]) { asof_a |= h["id"].get<std::int64_t>() == a_id; asof_a3 |= h["id"].get<std::int64_t>() == a3_id; }
            check(b, "as_of 2026-10-01 sees A, not A''", asof_a && !asof_a3, r5["hits"].dump().substr(0, 300));
            // origin: an agent superseding an external note keeps the external (least trusted) origin
            m.recall("web page claims the cap should be removed", 5, std::nullopt, false);
            m.supersede(ext_id, "Summary: some say the cap should go.", "agent", "2026-10-04", "summarised");
            // a note written now has never been returned by a recall, so forget must be refused
            const auto d_id = m.remember("The weekly sync moved to Thursdays at nine.", "agent", "s1", "2026-10-05")["id"].get<std::int64_t>();
            auto f = m.forget(d_id, "2026-10-05", "test");
            check(b, "forget refuses an id never recalled", f.contains("error"), f.dump());
            auto rd = m.recall("When is the weekly sync?", 10, std::nullopt, false);
            bool d_recalled = false;
            for (auto& h : rd["hits"]) d_recalled |= h["id"].get<std::int64_t>() == d_id;
            auto f2 = m.forget(d_id, "2026-10-05", "sync cancelled");
            if (d_recalled)
                check(b, "forget after recall sets valid_to and never deletes",
                      !f2.contains("error") && m.engine().text_of(d_id).has_value() && (*m.validity(d_id))["valid_to"] == "2026-10-05", f2.dump());
            else
                check(b, "forget after a recall that did not return the note is still refused", f2.contains("error"),
                      "engine did not return it: " + rd["diag"].dump());
            (void)other_id;
            m.persist();
        }
        {
            Memory m(b, d);  // cold restart
            auto refused = m.supersede(a3_id, "y", "agent", "2026-10-06", "t");
            check(b, "the update window resets with the session (checked before any recall)", refused.contains("error"));
            auto st = m.stats();
            const auto nv = st["not_valid"].get<std::int64_t>();
            check(b, "cold restart keeps every record and validity row",
                  // Tightened in stage 1 from (nv == 4 || nv == 5): the fixture ends exactly 4 notes (A and A'
                  // superseded, the external note superseded, D forgotten); October measured 4 on every engine,
                  // and 5 could only come from a note wrongly ended (stage 1 review, finding 5).
                  st["engine_records"] == 7 && st["validity_rows"] == 7 && nv == 4, st.dump());
            auto r = m.recall("What is the spend cap per harvest run?", 10, std::nullopt, false);
            bool has_a3 = false, has_a = false;
            for (auto& h : r["hits"]) { has_a3 |= h["id"].get<std::int64_t>() == a3_id; has_a |= h["id"].get<std::int64_t>() == a_id; }
            check(b, "after restart, recall still resolves to A'' and hides A", has_a3 && !has_a, r["diag"].dump());
            auto t = m.engine().text_of(a3_id);
            check(b, "after restart, the engine returns A''s own text",
                  t && t->find("two dollars") != std::string::npos);
        }
        fs::remove_all(d);
    }
    if (checks == 0) {  // nothing ran is a failure, never "OK (0/0)" (CLAUDE.md rule 4)
        std::printf("TRUSTMEM SELFTEST: FAILED (no checks ran: no backend given)\n");
        return 1;
    }
    std::printf("TRUSTMEM SELFTEST: %s (%d/%d checks passed)\n", fails ? "FAILED" : "OK", checks - fails, checks);
    return fails ? 1 : 0;
}

std::string arg(int argc, char** argv, const std::string& name, const std::string& dflt = "") {
    for (int i = 2; i + 1 < argc; ++i) if (name == argv[i]) return argv[i + 1];
    return dflt;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) die("usage: trustmem serve|ingest|selftest|check-embedder ...");
    const std::string mode = argv[1];
    if (mode == "selftest") {
        std::vector<std::string> backends;
        std::stringstream ss(arg(argc, argv, "--backends", "cosine,hybrid-rrf"));
        for (std::string b; std::getline(ss, b, ',');) backends.push_back(b);
        return selftest(arg(argc, argv, "--tmp", "/tmp/trustmem-selftest"), backends);
    }
    if (mode == "check-embedder") {
        const auto v = embedder().embed("trustmem embedder check");
        std::printf("dim=%zu backend=%s real=%d\n", v.size(), std::string(embedder().backend_id()).c_str(),
                    embedder().is_real() ? 1 : 0);
        return v.size() == embedder().dim() ? 0 : 3;
    }
    const std::string backend = arg(argc, argv, "--backend");
    const fs::path store = arg(argc, argv, "--store");
    if (backend.empty() || store.empty()) die("--backend and --store are required");
    if (mode == "serve") return serve(backend, store);
    if (mode == "ingest") return ingest(backend, store, arg(argc, argv, "--in"), arg(argc, argv, "--out"));
    die("unknown mode " + mode);
}
