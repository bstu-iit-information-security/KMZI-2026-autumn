#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace lab {



std::array<std::uint8_t, 32> streebog256(const std::uint8_t* data, std::size_t size);

}
