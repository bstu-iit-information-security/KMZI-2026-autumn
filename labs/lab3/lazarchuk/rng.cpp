#include "rng.hpp"
#include <sys/random.h>
#include <cstdlib>
#include <cstdio>

static bool     g_det   = false;
static uint64_t g_state = 0;

static uint64_t splitmix64() {
    uint64_t z = (g_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void RngSeedDeterministic(uint64_t seed) {
    g_det = true;
    g_state = seed;
}

void RandomBytes(uint8_t* buf, size_t n) {
    if (g_det) {
        for (size_t i = 0; i < n; i += 8) {
            uint64_t v = splitmix64();
            for (size_t j = 0; j < 8 && i + j < n; j++) buf[i + j] = (uint8_t)(v >> (8 * j));
        }
        return;
    }
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(buf + got, n - got, 0);
        if (r < 0) {
            std::fprintf(stderr, "getrandom failed\n");
            std::abort();
        }
        got += (size_t)r;
    }
}
