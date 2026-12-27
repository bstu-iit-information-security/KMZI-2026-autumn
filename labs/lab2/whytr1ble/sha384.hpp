#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace lab {

// При length == 0 допускается data == nullptr.
std::array<std::uint8_t, 48> sha384(const std::uint8_t* data, std::size_t length) noexcept;

} // namespace lab
