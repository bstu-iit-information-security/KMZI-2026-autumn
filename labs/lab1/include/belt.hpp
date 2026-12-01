#pragma once

#include <array>
#include <cstdint>
#include <cstddef>

namespace kmzi {

// БелТ (СТБ 34.101.31), блок 128 бит, ключ 256 бит.

class Belt {
public:
    static constexpr std::size_t block_size = 16;
    static constexpr std::size_t key_size = 32;

    void set_key(const std::uint8_t key[key_size]);
    void encrypt_block(const std::uint8_t in[block_size], std::uint8_t out[block_size]) const;
    void decrypt_block(const std::uint8_t in[block_size], std::uint8_t out[block_size]) const;

    static const std::array<std::uint8_t, 256>& h_table();
    // H(x XOR m_in) XOR m_out, полный проход по таблице
    static std::uint8_t masked_h(std::uint8_t x, std::uint8_t m_in, std::uint8_t m_out);

    std::uint8_t mask_in() const { return mask_in_; }
    std::uint8_t mask_out() const { return mask_out_; }

private:
    std::array<std::uint32_t, 8> key_{};
    std::uint8_t mask_in_ = 0;
    std::uint8_t mask_out_ = 0;

    std::uint32_t G_r(std::uint32_t u, int r) const;
    std::uint32_t round_key(int one_based_index) const;
};

}  // namespace kmzi
