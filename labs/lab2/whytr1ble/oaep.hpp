#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace lab {

using Block = std::array<std::uint8_t, 256>;
using Seed = std::array<std::uint8_t, 48>;
inline constexpr std::size_t max_message = 158;

struct Decoded {
    std::array<std::uint8_t, max_message> bytes{};
    std::size_t size{};
    bool ok{};
};

// Профиль RSA-2048/SHA-384. Обе длины не больше 207 байт.
// Вызывающая сторона выделяет буфер out минимум на length байт.
bool mgf1(const std::uint8_t* data, std::size_t size,
          std::uint8_t* out, std::size_t length) noexcept;

// Метка L пустая. При каждом шифровании нужен новый случайный seed.
bool oaep_encode(const std::uint8_t* message, std::size_t size,
                 const Seed& seed, Block& out) noexcept;

// Любая ошибка формата даёт ok=false, size=0 и нулевой массив.
Decoded oaep_decode(const Block& in) noexcept;

} // namespace lab
