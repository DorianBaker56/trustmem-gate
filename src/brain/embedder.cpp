// SPDX-License-Identifier: Apache-2.0
// trustmem: copied from NB-V12beta src/brain/embedder.cpp at commit 2d647a4 (author: the owner).
// trustmem changes (stage 1):
//   - the build always has NB_WITH_ONNX (compile error otherwise), so the no-ONNX branch and its helper are gone;
//   - the hash-based OfflineEmbedder, make_default_embedder (which fell back to it silently) and the hash function
//     offline_embed_impl are gone, so no code path can produce a stub embedder. The historical notes below
//     describe NB, not trustmem.
// See research/stage-1.md finding 7.
#ifndef NB_WITH_ONNX
#error "trustmem requires NB_WITH_ONNX: there is no build without the real embedder (CLAUDE.md rule 22)"
#endif
//
// NB-V10.1 — Phase 1 stub #1 (Decision 18): sentence embedder implementation.
//
// Two compile paths selected by NB_WITH_ONNX (mirrors src/tln/onnx_encoder.cpp
// and NB_WITH_FAISS):
//
//   NB_WITH_ONNX defined  => PRODUCTION. OnnxEmbedder wraps an Ort::Env +
//     Ort::Session running a small local sentence-embedding model
//     (bge-small-en-v1.5, 384-dim) with a WordPiece tokenizer, mean-pooling over
//     the last hidden state, and L2 normalization. The model + tokenizer are
//     resolved from $NB_EMBED_MODEL_DIR (vendored per the gate runbook). All work
//     is on-device and network-free.
//
//   NB_WITH_ONNX undefined => the sandbox/default build. make_onnx_embedder()
//     returns nullptr so make_default_embedder() falls back to OfflineEmbedder.
//     No ONNX header or symbol is referenced, keeping the in-sandbox include
//     graph and link surface free of the dependency.

#include "brain/embedder.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include <stdexcept>

#include "memory/sha256.hpp"

#ifdef NB_WITH_ONNX
#include <array>
#include <filesystem>
#include <stdexcept>
#include <onnxruntime_cxx_api.h>
#include "brain/wordpiece_tokenizer.hpp"
#endif

namespace nb::brain {

namespace {

// ── P3.4: the runtime inference-identity fingerprint (design §2) ─────────────
// SHA-256 over a canonical length-prefixed layout. Length prefixes mirror
// hash_kernel's no-collision discipline: no concatenation of fields can
// masquerade as another identity.
struct FingerprintBuilder {
    nb::memory::Sha256 h;
    void u8(std::uint8_t v) { h.update(&v, 1); }
    void u32(std::uint32_t v) {
        std::uint8_t b[4];
        for (int i = 0; i < 4; ++i) b[i] = static_cast<std::uint8_t>(v >> (8 * i));
        h.update(b, 4);
    }
    void str(std::string_view s) {
        std::uint8_t b[8];
        const auto n = static_cast<std::uint64_t>(s.size());
        for (int i = 0; i < 8; ++i) b[i] = static_cast<std::uint8_t>(n >> (8 * i));
        h.update(b, 8);
        h.update(s.data(), s.size());
    }
    void raw(const std::uint8_t* p, std::size_t n) { h.update(p, n); }
};

// The CPU architecture, one part of the embedder's fingerprint (below). trustmem
// computes the fingerprint at construction and never reads it, so the tag names
// the architecture alone.
std::string runtime_isa_tag() {
#if defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#else
    return "unknown-arch";
#endif
}

// SHA-256 of a file's bytes; empty-string sentinel folded in on failure so a
// missing/unreadable artifact yields a DISTINCT identity, never a collision
// with a real one. Used by the ONNX identity only (offline has no artifacts).
[[maybe_unused]] void hash_file_into(FingerprintBuilder& fb,
                                     const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        fb.str("unreadable:" + path);
        return;
    }
    nb::memory::Sha256 fh;
    char buf[1 << 16];
    while (in.read(buf, sizeof(buf)) || in.gcount() > 0) {
        fh.update(buf, static_cast<std::size_t>(in.gcount()));
        if (in.eof()) break;
    }
    const auto d = fh.finish();
    fb.raw(d.data(), d.size());
}

}  // namespace

#ifdef NB_WITH_ONNX

namespace {

// Resolve the embedding model directory. $NB_EMBED_MODEL_DIR is expected to hold
// model.onnx + tokenizer files (bge-small-en-v1.5). Empty/unset => not vendored
// => caller falls back to the offline stub.
std::string resolve_embed_model_dir() {
    // trustmem (stage 2): one setting only. NB's NB_EMBED_MODEL_DIR and NB_EMBED_MODEL are not read.
    if (const char* d = std::getenv("TRUSTMEM_MODEL_DIR"); d != nullptr && *d != '\0') {
        return std::string(d);
    }
    return {};
}

// bge-small-en-v1.5 emits a 384-dim sentence embedding (mean-pooled, L2-norm).
constexpr std::size_t kBgeSmallDim = 384;

// PRODUCTION embedder. The ONNX Runtime wiring below is written against the
// onnxruntime C++ API; it is compiled only on the gate machines where the
// headers + the vendored model exist. The structure (load session -> tokenize ->
// run -> mean-pool over the last hidden state -> L2-normalize) is the contract
// the gate runbook validates.
class OnnxEmbedder final : public IEmbedder {
public:
    explicit OnnxEmbedder(std::string model_dir, std::size_t /*fallback_dim*/)
        : model_dir_(std::move(model_dir)),
          env_(ORT_LOGGING_LEVEL_WARNING, "nb-embed") {
        Ort::SessionOptions opts;
        opts.SetIntraOpNumThreads(1);  // Brain runs one query at a time
        const std::string model_path = model_dir_ + "/model.onnx";
        if (!std::filesystem::exists(model_path)) {
            throw std::runtime_error("onnx embedder: missing " + model_path);
        }
        session_ = Ort::Session(env_, model_path.c_str(), opts);
        tokenizer_.load(model_dir_ + "/tokenizer.json");

        // Feed exactly the inputs the model declares (bge exports carry
        // input_ids / attention_mask / token_type_ids; stay robust to a
        // two-input export by matching on the declared names).
        Ort::AllocatorWithDefaultOptions alloc;
        const std::size_t n_in = session_.GetInputCount();
        for (std::size_t i = 0; i < n_in; ++i) {
            input_names_.emplace_back(
                session_.GetInputNameAllocated(i, alloc).get());
        }
        output_name_ = session_.GetOutputNameAllocated(0, alloc).get();

        // dim_ from the output shape's last axis (dynamic -1 falls back to the
        // documented bge-small width).
        const auto shape = session_.GetOutputTypeInfo(0)
                               .GetTensorTypeAndShapeInfo()
                               .GetShape();
        dim_ = (!shape.empty() && shape.back() > 0)
                   ? static_cast<std::size_t>(shape.back())
                   : kBgeSmallDim;
        compute_fingerprint_();  // P3.4: after dim_ resolves
    }

    [[nodiscard]] std::vector<float> embed(std::string_view text) const override {
        const auto enc = tokenizer_.encode(text);
        const auto len = static_cast<std::int64_t>(enc.ids.size());
        const std::array<std::int64_t, 2> dims{1, len};

        Ort::MemoryInfo mem =
            Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        std::vector<std::int64_t> ids   = enc.ids;
        std::vector<std::int64_t> mask  = enc.mask;
        std::vector<std::int64_t> types(enc.ids.size(), 0);

        std::vector<Ort::Value>  inputs;
        std::vector<const char*> names;
        inputs.reserve(input_names_.size());
        names.reserve(input_names_.size());
        for (const std::string& n : input_names_) {
            names.push_back(n.c_str());
            std::vector<std::int64_t>* src = nullptr;
            if (n.find("mask") != std::string::npos)      src = &mask;
            else if (n.find("type") != std::string::npos) src = &types;
            else                                          src = &ids;
            inputs.push_back(Ort::Value::CreateTensor<std::int64_t>(
                mem, src->data(), src->size(), dims.data(), dims.size()));
        }

        const char* out_names[] = {output_name_.c_str()};
        auto out = session_.Run(Ort::RunOptions{nullptr}, names.data(),
                                inputs.data(), inputs.size(), out_names, 1);

        // Masked mean-pool over the last hidden state [1, len, dim_].
        //
        // DO NOT "FIX" THIS TO CLS. bge-small-en-v1.5's sentence-transformers
        // config (1_Pooling/config.json, `pooling_mode_cls_token: true`)
        // specifies CLS, and that file is not among the vendored assets, so a
        // reader with the model card in hand will conclude NB is misconfigured.
        // It was measured both ways on the full 11,794-paragraph Gutenberg
        // corpus with 16 hand-authored queries (2026-07-28):
        //
        //     pooling          R@1     R@5   med rank  hubness  antihubs
        //     mean (this)     0.375   0.688     2.5      2.76      6.2%
        //     CLS (card)      0.312   0.438     9.5      3.54     12.3%
        //
        // Mean wins on every metric, and by 16x on measured corpus capacity
        // (3.1e4 vs 1.9e3 records before the noise floor swallows the signal).
        // Switching to CLS would be a substantial regression dressed as a
        // correction. n=16 cannot resolve a small difference, but this one is
        // not small and it is consistent across every metric measured.
        const float* hidden = out[0].GetTensorData<float>();
        std::vector<float> v(dim_, 0.0F);
        std::size_t counted = 0;
        for (std::int64_t t = 0; t < len; ++t) {
            if (mask[static_cast<std::size_t>(t)] == 0) continue;
            ++counted;
            const float* row = hidden + static_cast<std::size_t>(t) * dim_;
            for (std::size_t d = 0; d < dim_; ++d) v[d] += row[d];
        }
        if (counted > 0) {
            for (float& x : v) x /= static_cast<float>(counted);
        }
        // L2-normalize (D2: every tier assumes unit vectors).
        double norm = 0.0;
        for (float x : v) norm += static_cast<double>(x) * x;
        norm = std::sqrt(norm);
        if (norm > 1e-12) {
            for (float& x : v) x = static_cast<float>(x / norm);
        }
        return v;
    }

    // #68: the query-side instruction prefix bge-small was trained with.
    //
    // This is the whole implementation — prepend, then run the ordinary
    // document encoder. It is deliberately not a separate inference path: the
    // prefix is part of the TEXT the model sees, so pooling, normalization and
    // every downstream assumption are identical to embed() by construction.
    //
    // MEASURED (2026-07-28, 11,794 real Gutenberg paragraphs, 16 hand-authored
    // queries, exact cosine over the whole corpus — no index involved):
    //
    //     variant                   R@1     R@5    R@20    MRR   med rank
    //     cosine (NB today)        0.375   0.688   0.750  0.502     2.5
    //     + this prefix            0.375   0.750   0.750  0.524     2.0
    //     + prefix and CSLS k=10   0.500   0.688   0.875  0.620     1.5
    //
    // Wilcoxon on the paired ranks: 8 better, 3 worse, 5 tie, p = 0.228. The
    // effect size is large and the direction is consistent, and SIXTEEN QUERIES
    // CANNOT ESTABLISH IT — the 95% interval on R@1 at n=16 spans [0.142,
    // 0.556]. That is why this ships behind a default-OFF flag rather than as
    // a corrected default: the honest state is "measured hypothesis", not
    // "known improvement". Flipping the default needs the larger query set
    // (task #69), not another opinion.
    [[nodiscard]] std::vector<float> embed_query(
        std::string_view text) const override {
        std::string q;
        q.reserve(kBgeQueryInstruction.size() + text.size());
        q.append(kBgeQueryInstruction);
        q.append(text);
        return embed(q);
    }

    [[nodiscard]] std::size_t      dim() const noexcept override { return dim_; }
    [[nodiscard]] std::string_view backend_id() const noexcept override {
        return "onnx-bge-small-en-v1.5";
    }
    // Honesty fix (gate runbook flagged is_real()==true over a stub): the
    // constructor now either fully loads session + tokenizer or THROWS (the
    // factory then falls back to the offline stub, whose is_real() is false).
    // If this object exists, real inference is what embed() performs.
    [[nodiscard]] bool             is_real() const noexcept override { return true; }

    // P3.4 (design §2): identity = backend + dim + MODEL ARTIFACT BYTES
    // (model.onnx + tokenizer.json hashed at construction — backend_id alone
    // does not change on a weights update) + the ORT version REPORTED BY THE
    // LOADED RUNTIME + the CPU architecture + the thread pin. Computed once,
    // at construction.
    [[nodiscard]] std::array<std::uint8_t, 32> fingerprint_digest()
        const noexcept override {
        return fp_digest_;
    }

private:
    void compute_fingerprint_() {
        std::array<std::uint8_t, 32> artifact{};
        {
            FingerprintBuilder mfb;
            hash_file_into(mfb, model_dir_ + "/model.onnx");
            hash_file_into(mfb, model_dir_ + "/tokenizer.json");
            artifact = mfb.h.finish();
        }
        // R5/H4: mean-pooling + L2-norm run in embed() (this file), NOT in the
        // artifact bytes above — so pooling + pipeline_rev are folded in here.
        const std::string runtime_version =
            std::string("ort-") + OrtGetApiBase()->GetVersionString();
        fp_digest_ = compose_embed_fingerprint(
            backend_id(), static_cast<std::uint32_t>(dim_), artifact,
            runtime_version, runtime_isa_tag(), /*intra_op_threads=*/1,
            kEmbedPipelineRev, kPoolingMeanL2);
    }

    std::array<std::uint8_t, 32> fp_digest_{};
    std::string model_dir_;
    std::size_t dim_ = kBgeSmallDim;
    Ort::Env                 env_;
    mutable Ort::Session     session_{nullptr};
    WordPieceTokenizer       tokenizer_;
    std::vector<std::string> input_names_;
    std::string              output_name_;
};

}  // namespace

std::unique_ptr<IEmbedder> make_onnx_embedder(std::size_t fallback_dim) {
    const std::string dir = resolve_embed_model_dir();
    if (dir.empty()) return nullptr;  // nothing requested -> benign offline fallback
    try {
        return std::make_unique<OnnxEmbedder>(dir, fallback_dim);
    } catch (const std::exception& e) {
        // A model was EXPLICITLY requested and could not be loaded. Falling back
        // to the offline stub here would silently swap a semantic embedder for a
        // HASH: retrieval would still "work", returning plausible-looking but
        // far worse results, with nothing to tell the user their model never
        // loaded (a typo in NB_EMBED_MODEL_DIR is enough). That is precisely the
        // silent-quality-degradation this substrate exists to refuse. Fail loud.
        throw std::runtime_error(
            std::string("embedder: TRUSTMEM_MODEL_DIR names a "
                        "model at '") + dir + "' but it could not be loaded (" +
            e.what() + "). trustmem never falls back to a stub embedder. Point "
            "TRUSTMEM_MODEL_DIR at the bge-small-en-v1.5 folder.");
    }
}

#endif  // NB_WITH_ONNX

// R5/H4: the ONE place the inference-identity digest is composed. schema_version
// 2 folds in pipeline_rev + pooling on top of the v1 layout {backend_id, dim,
// artifact digest, runtime version, ISA, threads}. Length-prefixed via
// FingerprintBuilder so no field concatenation can masquerade as another
// identity. Pure and total — the completeness test exercises it directly.
std::array<std::uint8_t, 32> compose_embed_fingerprint(
    std::string_view backend_id, std::uint32_t dim,
    const std::array<std::uint8_t, 32>& artifact_digest,
    std::string_view runtime_version, std::string_view isa_tag,
    std::uint32_t intra_op_threads, std::string_view pipeline_rev,
    std::string_view pooling) noexcept {
    FingerprintBuilder fb;
    fb.u8(2);  // schema_version — R5/H4 (was 1; pipeline_rev + pooling added)
    fb.str(backend_id);
    fb.u32(dim);
    fb.raw(artifact_digest.data(), artifact_digest.size());
    fb.str(runtime_version);
    fb.str(isa_tag);
    fb.u32(intra_op_threads);
    fb.str(pipeline_rev);  // R5/H4: the embed-pipeline code revision
    fb.str(pooling);       // R5/H4: the pooling/readout, invisible to artifacts
    return fb.h.finish();
}

}  // namespace nb::brain
