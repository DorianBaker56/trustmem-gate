// SPDX-License-Identifier: Apache-2.0
// trustmem: copied from NB-V12beta src/brain/embedder.hpp at commit 2d647a4 (author: the owner).
// trustmem change (stage 1): make_default_embedder (the silent fallback to the hash OfflineEmbedder), the hash
// function offline_embed_impl and its pooling tag are removed.
// make_onnx_embedder returning null is a fatal error in trustmem. The notes below describe NB, not trustmem.
//
// NB-V10.1 — Phase 1 stub #1 (Decision 18): the sentence embedder.
//
// Pluggable embedder behind a tiny interface, mirroring the TLN encoder pattern
// (src/tln/onnx_encoder.{hpp,cpp} + NB_WITH_ONNX). Two backends:
//
//   OfflineEmbedder  — DEFAULT. Deterministic FNV-1a -> splitmix64 -> L2-norm
//                      (the same family as Brain::offline_embed). Zero deps, no
//                      model file; lets the whole stack build + pass the suite
//                      in-sandbox with NB_WITH_ONNX OFF.
//
//   OnnxEmbedder     — PRODUCTION, compiled only under NB_WITH_ONNX (mirrors
//                      NB_WITH_FAISS / the TLN ONNX gate). Runs a small local,
//                      network-free sentence-embedding model (bge-small-en-v1.5,
//                      384-dim, mean-pooled + L2-normalized) via ONNX Runtime.
//                      The model file is resolved from $NB_EMBED_MODEL_DIR (or
//                      $NB_EMBED_MODEL); if it is absent the factory falls back
//                      to the offline backend so the default build stays green.
//
// is_real() is what the --map flow map reads to label stage 2 EMBED [REAL] vs
// [STUB]: REAL iff a live on-device model backs the embedder this run.

#ifndef NB_BRAIN_EMBEDDER_HPP
#define NB_BRAIN_EMBEDDER_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nb::brain {

// The embedder contract. embed() returns an L2-normalized vector of length
// dim(); dim() is the model's native output width (64 for the offline stub, 384
// for bge-small). Deterministic: identical text yields an identical vector.
class IEmbedder {
public:
    virtual ~IEmbedder() = default;

    [[nodiscard]] virtual std::vector<float> embed(std::string_view text) const = 0;

    // ── ASYMMETRIC ENCODING: queries are not documents (#68) ────────────────
    // bge-small-en-v1.5 is trained with an INSTRUCTION PREFIX on the query side
    // only ("Represent this sentence for searching relevant passages: "), and
    // BAAI's model card specifies it for short-query-to-long-passage retrieval.
    // NB never applied it: `grep "Represent this sentence" src/` returned no
    // hits before this change.
    //
    // WHY THIS IS A SEPARATE METHOD AND NOT A FLAG ON embed(). embed() is the
    // DOCUMENT encoder and it must stay exactly as it is, because three callers
    // depend on reproducing a STORED vector bit-for-bit:
    //   * memory_subsystem.cpp regen_embedder_.embed() re-embeds a husk's text
    //     to regenerate a dropped embedding;
    //   * the same path verifies that regeneration against a stored digest;
    //   * brain.cpp remember() produced the stored vector with plain embed().
    // Prefixing there would make every regenerated vector disagree with the one
    // it is supposed to reproduce — the honesty spine would start refusing
    // correct records, or worse, serving vectors that verify against the wrong
    // identity. So documents keep embed(); only the QUERY side gets the prefix.
    //
    // FINGERPRINT CONSEQUENCE, stated because it looks like a violation of the
    // R5/H4 rule above and is not: the identity digest claims that two equal
    // digests produce bit-identical embed() output for identical text. embed()
    // is untouched by this change, so that claim still holds and stored husks
    // stay valid. embed_query() output is transient — never stored, never
    // hashed, never regenerated — so it is outside the identity contract. Do
    // NOT bump kEmbedPipelineRev for this; doing so would invalidate every
    // existing regenerable record for a change that cannot affect them.
    //
    // The default is the identity, so every existing IEmbedder implementation
    // (and the offline stub, which has no instruction training and would only
    // be hashing extra bytes) keeps its current behaviour for free.
    [[nodiscard]] virtual std::vector<float> embed_query(std::string_view text) const {
        return embed(text);
    }

    // ── Token-level embeddings, for LATE INTERACTION reranking (research) ────
    // Returns one L2-normalized vector per NON-MASKED token of the last hidden
    // state, instead of pooling them into one. Empty vector when the backend
    // cannot provide them (the offline stub has no tokens).
    //
    // WHY THIS EXISTS. embed() computes exactly these vectors and then AVERAGES
    // THEM AWAY. Measured 2026-07-29 on 11,794 real paragraphs: the gold record's
    // rank distribution is bimodal — 12 of 16 queries put it at rank <= 11, then
    // a hard gap, then 57 / 63 / 73 / 269. recall@100 is 0.938, so for 15 of 16
    // the answer IS in the top 0.85% of the corpus and is merely ordered badly.
    // A plausible mechanism for the tail is that one distinctive token match is
    // drowned by the mean over ~200 tokens. Late interaction (MaxSim; Khattab &
    // Zaharia, "ColBERT", SIGIR 2020) tests that directly, using the model
    // already on disk and no new weights.
    //
    // NOT A RETRIEVAL PATH. This is O(query_tokens * doc_tokens) per pair and
    // needs one inference per candidate document, so it is a RERANKER over a
    // small pool or nothing. It is deliberately absent from IEmbedder's
    // identity/fingerprint contract: it stores nothing and regenerates nothing.
    [[nodiscard]] virtual std::vector<std::vector<float>> embed_tokens(
        std::string_view /*text*/) const {
        return {};
    }

    [[nodiscard]] virtual std::size_t        dim() const noexcept = 0;
    [[nodiscard]] virtual std::string_view   backend_id() const noexcept = 0;
    // True iff a live, on-device learned model backs this embedder (vs the
    // deterministic offline stub). Drives the --map [REAL]/[STUB] label.
    [[nodiscard]] virtual bool               is_real() const noexcept = 0;

    // P3.4: the RUNTIME inference-identity digest (docs/P3_4_DESIGN.md §2) —
    // SHA-256 over a canonical length-prefixed layout of {backend_id, dim,
    // model-artifact digest, runtime version, RESOLVED runtime ISA dispatch,
    // thread config, PIPELINE REV, POOLING}. Two embedders with equal digests
    // are claimed to produce bit-identical embed() output for identical text;
    // the claim is only as strong as the cross-node reproduction KAT (design §7
    // G2) — measured on (x86, ARM) as bit-exact within a platform, 0/200 across.
    // Regenerable records store this digest; a reader whose digest differs
    // refuses to regenerate (RegenerationLost, identity-differs) rather than
    // attempt a reproduction the SHA would have to reject on already-dropped
    // bytes.
    //
    // R5/H4: the artifact digest hashes model.onnx + tokenizer.json, but the
    // POOLING and NORMALIZATION that turn model outputs into the final vector
    // run in NB's own C++ (embedder.cpp) — the artifact bytes do NOT capture
    // them. A pooling change (mean->CLS) or any embed-pipeline code change would
    // otherwise leave the digest unchanged and let a husk regenerated under the
    // new pipeline verify against a stale identity and serve a silently-wrong
    // vector. So the identity folds in an explicit pooling tag and a
    // pipeline-rev bumped whenever that C++ changes. See compose_embed_fingerprint.
    [[nodiscard]] virtual std::array<std::uint8_t, 32> fingerprint_digest()
        const noexcept = 0;
};

// Bump whenever the embed PIPELINE code changes in a way that alters embed()
// output bytes under the SAME model artifacts — the tokenizer C++ impl, the
// pooling, the normalization, any pre/post-processing. The model.onnx and
// tokenizer.json hashes do NOT capture this code, so without this a husk
// regenerated under a changed pipeline would verify against a stale identity.
inline constexpr std::string_view kEmbedPipelineRev = "1";

// Pooling / readout identity tags folded into the fingerprint (R5/H4).
inline constexpr std::string_view kPoolingMeanL2      = "mean-l2";  // ONNX bge path

// The bge-small-en-v1.5 query-side instruction prefix, verbatim from BAAI's
// model card. Applied by embed_query() on the ONNX backend only, and only when
// the product enables it (BrainConfig::query_instruction_prefix).
//
// The trailing space is part of the string and matters: the tokenizer would
// otherwise weld the instruction's last token onto the query's first.
inline constexpr std::string_view kBgeQueryInstruction =
    "Represent this sentence for searching relevant passages: ";

// The SINGLE source of truth for the embedder inference-identity digest —
// schema_version 2 (R5/H4: pipeline_rev + pooling folded in). Pure and total
// (no I/O), so it is unit-testable without a model or ONNX: every argument must
// change the output, which is exactly the completeness property regen safety
// rests on. Both backends build their digest through this function.
[[nodiscard]] std::array<std::uint8_t, 32> compose_embed_fingerprint(
    std::string_view backend_id, std::uint32_t dim,
    const std::array<std::uint8_t, 32>& artifact_digest,
    std::string_view runtime_version, std::string_view isa_tag,
    std::uint32_t intra_op_threads, std::string_view pipeline_rev,
    std::string_view pooling) noexcept;

// Returns a live OnnxEmbedder when built with NB_WITH_ONNX and the model resolves
// from $NB_EMBED_MODEL_DIR/$NB_EMBED_MODEL; otherwise nullptr (caller falls back).
[[nodiscard]] std::unique_ptr<IEmbedder> make_onnx_embedder(std::size_t fallback_dim);

}  // namespace nb::brain

#endif  // NB_BRAIN_EMBEDDER_HPP
