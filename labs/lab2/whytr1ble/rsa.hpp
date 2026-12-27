#pragma once
#include "keygen.hpp"
#include "oaep.hpp"

namespace lab {

class Rsa {
    Key key_;
    Montgomery<32> mod_n_;
    Montgomery<16> mod_p_, mod_q_;

public:
    explicit Rsa(const Key& key);
    bool encrypt(const std::uint8_t* message, std::size_t length, Block& out) const;
    Decoded decrypt(const Block& ciphertext) const noexcept;


    Full raw_encrypt(const Full& m) const noexcept;
    Full raw_crt(const Full& c) const noexcept;
    Full direct_for_test(const Full& c) const noexcept;
};
}
