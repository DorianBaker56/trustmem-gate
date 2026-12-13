// SPDX-License-Identifier: Apache-2.0
//
// wordpiece_tokenizer.hpp — D18: the WordPiece tokenizer for the real embedder.
//
// Loads a Hugging Face tokenizer.json (WordPiece model, as shipped with
// bge-small-en-v1.5) and produces BERT-style encodings: [CLS] + wordpieces +
// [SEP], with attention mask, truncated to a max length. Deterministic,
// header-only, no dependencies beyond the vendored nlohmann JSON.
//
// Scope honesty: this implements lowercasing, whitespace + punctuation basic
// tokenization, and greedy longest-match WordPiece with "##" continuations —
// the full path for English/ASCII text, which is what NB's corpus is until
// the S2 half of Decision 18. NOT implemented (documented, not hidden):
// unicode accent-stripping and CJK character spacing. Non-ASCII bytes are
// treated as opaque word characters; unknown words map to [UNK], which is the
// SAFE failure mode (a slightly worse embedding, never a crash or a lie).

#ifndef NB_BRAIN_WORDPIECE_TOKENIZER_HPP
#define NB_BRAIN_WORDPIECE_TOKENIZER_HPP

#include <cctype>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <vendor/nlohmann/json.hpp>

namespace nb::brain {

class WordPieceTokenizer {
public:
    struct Encoding {
        std::vector<std::int64_t> ids;
        std::vector<std::int64_t> mask;  // 1 for every real token (no padding)
    };

    void load(const std::string& tokenizer_json_path) {
        std::ifstream in(tokenizer_json_path);
        if (!in.good()) {
            throw std::runtime_error("wordpiece: cannot open " +
                                     tokenizer_json_path);
        }
        nlohmann::json j;
        in >> j;

        const auto& model = j.at("model");
        if (model.at("type").get<std::string>() != "WordPiece") {
            throw std::runtime_error("wordpiece: tokenizer.json model.type != WordPiece");
        }
        continuing_prefix_ = model.value("continuing_subword_prefix", "##");
        max_chars_per_word_ =
            model.value("max_input_chars_per_word", std::size_t{100});

        for (const auto& [tok, id] : model.at("vocab").items()) {
            vocab_.emplace(tok, id.get<std::int64_t>());
        }

        // Lowercasing follows the tokenizer's own normalizer config (bge-small
        // ships lowercase:true); default true for BERT-family vocabs.
        if (j.contains("normalizer") && j["normalizer"].is_object()) {
            lowercase_ = j["normalizer"].value("lowercase", true);
        }

        cls_id_ = require_special_("[CLS]");
        sep_id_ = require_special_("[SEP]");
        unk_id_ = require_special_("[UNK]");
    }

    [[nodiscard]] bool loaded() const noexcept { return !vocab_.empty(); }
    [[nodiscard]] std::size_t vocab_size() const noexcept { return vocab_.size(); }

    // encode — [CLS] + wordpieces + [SEP], truncated so the total length never
    // exceeds max_len (the [SEP] is always kept as the final token).
    [[nodiscard]] Encoding encode(std::string_view text,
                                  std::size_t      max_len = 512) const {
        Encoding enc;
        enc.ids.push_back(cls_id_);

        for (const std::string& word : basic_tokenize_(text)) {
            const auto pieces = wordpiece_(word);
            for (std::int64_t id : pieces) {
                if (enc.ids.size() + 1 >= max_len) break;  // reserve [SEP] slot
                enc.ids.push_back(id);
            }
            if (enc.ids.size() + 1 >= max_len) break;
        }
        enc.ids.push_back(sep_id_);
        enc.mask.assign(enc.ids.size(), 1);
        return enc;
    }

private:
    [[nodiscard]] std::int64_t require_special_(const std::string& tok) const {
        auto it = vocab_.find(tok);
        if (it == vocab_.end()) {
            throw std::runtime_error("wordpiece: vocab missing " + tok);
        }
        return it->second;
    }

    // Basic tokenization: lowercase (per config), split on whitespace, and
    // split punctuation into standalone tokens (BERT BasicTokenizer behavior).
    [[nodiscard]] std::vector<std::string> basic_tokenize_(
        std::string_view text) const {
        std::vector<std::string> words;
        std::string cur;
        auto flush = [&] {
            if (!cur.empty()) {
                words.push_back(cur);
                cur.clear();
            }
        };
        for (unsigned char c : text) {
            if (std::isspace(c)) {
                flush();
            } else if (std::ispunct(c)) {
                flush();
                words.emplace_back(1, static_cast<char>(c));
            } else {
                cur.push_back(lowercase_
                                  ? static_cast<char>(std::tolower(c))
                                  : static_cast<char>(c));
            }
        }
        flush();
        return words;
    }

    // Greedy longest-match WordPiece over one word.
    [[nodiscard]] std::vector<std::int64_t> wordpiece_(
        const std::string& word) const {
        if (word.size() > max_chars_per_word_) return {unk_id_};

        std::vector<std::int64_t> out;
        std::size_t start = 0;
        while (start < word.size()) {
            std::size_t end = word.size();
            std::int64_t found = -1;
            while (end > start) {
                std::string piece = word.substr(start, end - start);
                if (start > 0) piece = continuing_prefix_ + piece;
                auto it = vocab_.find(piece);
                if (it != vocab_.end()) {
                    found = it->second;
                    break;
                }
                --end;
            }
            if (found < 0) return {unk_id_};  // whole word -> [UNK] (BERT rule)
            out.push_back(found);
            start = end;
        }
        return out;
    }

    std::unordered_map<std::string, std::int64_t> vocab_;
    std::string  continuing_prefix_ = "##";
    std::size_t  max_chars_per_word_ = 100;
    bool         lowercase_ = true;
    std::int64_t cls_id_ = 0, sep_id_ = 0, unk_id_ = 0;
};

}  // namespace nb::brain

#endif  // NB_BRAIN_WORDPIECE_TOKENIZER_HPP
