#pragma once
#include <cstddef>
#include <cstdint>

namespace rng {
// Криптографически стойкие случайные байты из ядра ОС (getrandom).
void random_bytes(uint8_t* buf, size_t n);
}
