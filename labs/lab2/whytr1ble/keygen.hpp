#pragma once
#include "arithmetic.hpp"

namespace lab {
inline constexpr Word public_e = 65537;
inline constexpr unsigned mr_rounds = 64;

struct Key {
    Full n, d;
    Half p, q, dp, dq, q_inv;
};

void random_bytes(void* data, std::size_t length);
bool probable_prime(const Half& n);
Key generate_key();
} // namespace lab
