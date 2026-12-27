#include "rsa.hpp"

namespace lab {
Rsa::Rsa(const Key& key)
    : key_(key), mod_n_(key.n), mod_p_(key.p), mod_q_(key.q) {}

Full Rsa::raw_encrypt(const Full& m) const noexcept {
    static_assert(public_e == 65537);
    return mod_n_.ladder<17>(m, Full{public_e});
}

Full Rsa::direct_for_test(const Full& c) const noexcept {
    return mod_n_.ladder(c, key_.d);
}

Full Rsa::raw_crt(const Full& c) const noexcept {
    const auto m1 = mod_p_.ladder(remainder(c, key_.p), key_.dp);
    const auto m2 = mod_q_.ladder(remainder(c, key_.q), key_.dq);

    // Гарнер. Так как q < p, разность лежит строго между -p и p.
    Half diff{}, lifted{};
    const Word borrow = sub(m1, m2, diff);
    add(diff, key_.p, lifted);
    const auto h = mod_p_.times(key_.q_inv, select_words(diff, lifted, borrow));
    auto result = product(h, key_.q);
    Full low{};
    for (std::size_t i = 0; i < m2.size(); ++i) low[i] = m2[i];
    add(result, low, result);
    return result;
}

bool Rsa::encrypt(const std::uint8_t* message, std::size_t length, Block& out) const {
    Seed seed{};
    random_bytes(seed.data(), seed.size());
    Block em{};
    if (!oaep_encode(message, length, seed, em)) {
        out.fill(0);
        return false;
    }
    // EM[0] = 0, поэтому целое строго меньше 2048-битного N.
    out = to_bytes(raw_encrypt(from_bytes<32>(em)));
    return true;
}

Decoded Rsa::decrypt(const Block& ciphertext) const noexcept {
    const auto c = from_bytes<32>(ciphertext);
    Full unused{};
    const Word in_range = sub(c, key_.n, unused);
    const auto safe_c = select_words(Full{}, c, in_range);
    const auto m = raw_crt(safe_c);
    auto decoded = oaep_decode(to_bytes(m));
    const Word valid = in_range & Word(decoded.ok);
    const Word mask = Word(0) - valid;
    for (auto& b : decoded.bytes) b &= std::uint8_t(mask);
    decoded.size &= std::size_t(mask);
    decoded.ok = valid != 0;
    return decoded;
}
} // namespace lab
