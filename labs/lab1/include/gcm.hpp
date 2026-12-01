#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>

#include "belt.hpp"
#include "galois.hpp"

namespace kmzi {

// GCM поверх БелТ. IV обычно 12 байт, тег 16 байт.

struct GcmResult {
    std::vector<std::uint8_t> ciphertext;
    Block128 tag{};
};

class BeltGcm {
public:
    explicit BeltGcm(const Belt& cipher);

    GcmResult encrypt(const std::uint8_t* iv, std::size_t iv_len,
                      const std::uint8_t* aad, std::size_t aad_len,
                      const std::uint8_t* plaintext, std::size_t pt_len) const;

    bool decrypt(const std::uint8_t* iv, std::size_t iv_len,
                 const std::uint8_t* aad, std::size_t aad_len,
                 const std::uint8_t* ciphertext, std::size_t ct_len,
                 const Block128& tag,
                 std::vector<std::uint8_t>& plaintext) const;

private:
    const Belt& cipher_;

    Block128 compute_H() const;
    Block128 compute_J0(const Block128& H, const std::uint8_t* iv, std::size_t iv_len) const;
    Block128 ghash(const Block128& H,
                   const std::uint8_t* aad, std::size_t aad_len,
                   const std::uint8_t* data, std::size_t data_len) const;
    void ctr_crypt(const Block128& j0,
                   const std::uint8_t* in, std::size_t len,
                   std::uint8_t* out) const;
    static void inc32(Block128& block);
};

}  // namespace kmzi
