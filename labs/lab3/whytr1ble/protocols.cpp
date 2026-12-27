#include "protocols.hpp"
#include <stdexcept>

namespace lab {
Affine public_key(const UInt& d) {
    if (!scalar_ok(d)) throw std::invalid_argument("Неверный диапазон скаляра");
    return affine(secure_multiply(d, generator()));
}

Affine ecdh(const UInt& d, const Affine& peer) {
    if (!valid_public(peer)) throw std::invalid_argument("Открытый ключ отклонён");
    if (!scalar_ok(d)) throw std::invalid_argument("Неверный диапазон скаляра");
    return affine(secure_multiply(d, project(peer)));
}

UInt normalize(const UInt& alpha) {
    const UInt e = order.reduce(alpha);
    return choose(e, UInt{1}, zero(e));
}

UInt representative(const Digest& digest) {
    // Байты потока Стрибог-256 интерпретируются от младшего к старшему.
    UInt alpha{};
    for (unsigned i = 0; i < digest.size(); ++i)
        alpha[i / 4] |= Word(digest[i]) << (8 * (i % 4));
    return normalize(alpha);
}

Signature detail::candidate(const UInt& d, const UInt& e, const UInt& k) {
    const Affine c = affine(secure_multiply(k, generator()));
    const UInt r = order.reduce(c.x);
    const UInt rd = order.mul(order.encode(r), order.encode(d));
    const UInt ke = order.mul(order.encode(k), order.encode(e));
    return {r, order.decode(order.add(rd, ke))};
}

Signature sign(const Secret& key, const UInt& e) {
    if (!scalar_ok(e)) throw std::invalid_argument("Ожидается 0 < e < q");
    Signature out{};
    Word found = 0;
    // Резервная попытка выполняется всегда. Нулевые r и s запрещены.
    for (unsigned i = 0; i < 2; ++i) {
        Secret nonce;
        const Signature sig = detail::candidate(key.value(), e, nonce.value());
        const Word take = scalar_ok(sig.r) & scalar_ok(sig.s) & (found ^ 1u);
        out.r = choose(out.r, sig.r, take);
        out.s = choose(out.s, sig.s, take);
        found |= take;
    }
    if (!found) throw std::runtime_error("Обе попытки подписи отклонены");
    return out;
}

bool verify(const Affine& pub, const UInt& e, const Signature& sig) {
    if (!scalar_ok(sig.r) || !scalar_ok(sig.s) || !scalar_ok(e) || !valid_public(pub))
        return false;
    const UInt v = order.inverse(order.encode(e));
    const UInt z1 = order.decode(order.mul(order.encode(sig.s), v));
    const UInt rv = order.mul(order.encode(sig.r), v);
    const UInt z2 = order.decode(order.sub(UInt{}, rv));
    const Point c = add(multiply(z1, generator()), multiply(z2, project(pub)));
    return !zero(c.z) && equal(order.reduce(affine(c).x), sig.r);
}
} // namespace lab
