#pragma once

#include <cstdint>
#include <cstddef>

namespace kmzi {

constexpr std::size_t SHA3_512_DIGEST = 64;

void sha3_512(const std::uint8_t* data, std::size_t len, std::uint8_t out[SHA3_512_DIGEST]);

}  // namespace kmzi
