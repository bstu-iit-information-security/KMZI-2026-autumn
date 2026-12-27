#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace lab {

// ГОСТ Р 34.11-2012, 256 бит. Вход и выход — байты в порядке потока.
// Если размер равен нулю, data может быть nullptr.
std::array<std::uint8_t, 32> streebog256(const std::uint8_t* data, std::size_t size);

} // namespace lab
