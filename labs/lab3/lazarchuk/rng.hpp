// rng.hpp -- source of random bytes. Default: OS CSPRNG (getrandom).
// A deterministic generator exists ONLY for reproducible test output (--det flag).
#pragma once
#include <cstdint>
#include <cstddef>

void RandomBytes(uint8_t* buf, size_t n);
void RngSeedDeterministic(uint64_t seed);   // TEST ONLY, not cryptographically secure
