// SPDX-License-Identifier: Apache-2.0
//
// sha256.hpp — minimal, portable SHA-256 (FIPS 180-4), header-only, std C++.
//
// P3.1 verify-before-regenerate needs a REAL cryptographic hash: the kernel
// hash is the trusted reference that regenerated content is checked against,
// and a non-cryptographic hash (FNV/xx) would let a drifted regeneration
// collide its way past the guard. P4's Merkle tree reuses this same digest.
// No OpenSSL dependency by design (the project vendors nothing it can write
// in 150 portable lines).

#ifndef NB_MEMORY_SHA256_HPP
#define NB_MEMORY_SHA256_HPP

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace nb::memory {

using Sha256Digest = std::array<std::uint8_t, 32>;

class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        h_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        buf_len_ = 0;
        total_   = 0;
    }

    void update(const void* data, std::size_t len) {
        const auto* p = static_cast<const std::uint8_t*>(data);
        total_ += len;
        while (len > 0) {
            const std::size_t take = std::min(len, std::size_t{64} - buf_len_);
            std::memcpy(buf_.data() + buf_len_, p, take);
            buf_len_ += take;
            p += take;
            len -= take;
            if (buf_len_ == 64) {
                compress_(buf_.data());
                buf_len_ = 0;
            }
        }
    }
    void update(std::string_view s) { update(s.data(), s.size()); }

    [[nodiscard]] Sha256Digest finish() {
        const std::uint64_t bit_len = total_ * 8;
        const std::uint8_t  pad    = 0x80;
        update(&pad, 1);
        const std::uint8_t zero = 0x00;
        while (buf_len_ != 56) update(&zero, 1);
        std::uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) {
            len_be[i] = static_cast<std::uint8_t>(bit_len >> (56 - 8 * i));
        }
        // Bypass total_ accounting for the length block itself.
        std::memcpy(buf_.data() + buf_len_, len_be, 8);
        compress_(buf_.data());
        buf_len_ = 0;

        Sha256Digest out{};
        for (int i = 0; i < 8; ++i) {
            out[static_cast<std::size_t>(i) * 4 + 0] =
                static_cast<std::uint8_t>(h_[static_cast<std::size_t>(i)] >> 24);
            out[static_cast<std::size_t>(i) * 4 + 1] =
                static_cast<std::uint8_t>(h_[static_cast<std::size_t>(i)] >> 16);
            out[static_cast<std::size_t>(i) * 4 + 2] =
                static_cast<std::uint8_t>(h_[static_cast<std::size_t>(i)] >> 8);
            out[static_cast<std::size_t>(i) * 4 + 3] =
                static_cast<std::uint8_t>(h_[static_cast<std::size_t>(i)]);
        }
        return out;
    }

    [[nodiscard]] static std::string hex(const Sha256Digest& d) {
        static const char* k = "0123456789abcdef";
        std::string s;
        s.reserve(64);
        for (std::uint8_t b : d) {
            s.push_back(k[b >> 4]);
            s.push_back(k[b & 0x0F]);
        }
        return s;
    }

private:
    static std::uint32_t rotr_(std::uint32_t x, int n) {
        return (x >> n) | (x << (32 - n));
    }

    void compress_(const std::uint8_t* block) {
        static constexpr std::uint32_t K[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
            0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
            0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
            0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
            0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
            0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
            0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
            0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
            0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};

        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<std::uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 =
                rotr_(w[i - 15], 7) ^ rotr_(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 =
                rotr_(w[i - 2], 17) ^ rotr_(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        auto a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        auto e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr_(e, 6) ^ rotr_(e, 11) ^ rotr_(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t t1 = h + S1 + ch + K[i] + w[i];
            const std::uint32_t S0 = rotr_(a, 2) ^ rotr_(a, 13) ^ rotr_(a, 22);
            const std::uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = S0 + mj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    std::array<std::uint32_t, 8> h_{};
    std::array<std::uint8_t, 64> buf_{};
    std::size_t   buf_len_ = 0;
    std::uint64_t total_   = 0;
};

}  // namespace nb::memory

#endif  // NB_MEMORY_SHA256_HPP
