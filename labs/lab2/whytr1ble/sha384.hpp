#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace lab {


std::array<std::uint8_t, 48> sha384(const std::uint8_t* data, std::size_t length) noexcept;

}
