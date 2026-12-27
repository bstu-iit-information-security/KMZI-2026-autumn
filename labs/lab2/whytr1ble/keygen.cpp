#include "keygen.hpp"

#include <cerrno>
#include <sys/random.h>
#include <utility>

namespace lab {
void random_bytes(void* data, std::size_t length) {
    auto* out = static_cast<unsigned char*>(data);
    while (length != 0) {
        const auto count = ::getrandom(out, length, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("getrandom недоступен");
        out += count;
        length -= std::size_t(count);
    }
}

namespace {
Word small_mod(const Half& n, Word m) {
    Word r = 0;
    for (std::size_t i = n.size(); i-- > 0;)
        r = Word(((Double(r) << 64) | n[i]) % m);
    return r;
}

// Равномерная выборка из [2, n - 2] без смещения от операции %.
Half witness(const Half& minus_one) {
    const auto bits = bit_length(minus_one);
    const auto words = (bits + 63) / 64;
    const Word top_mask = ~Word(0) >> (64 * words - bits);
    Half x{}, temp{};
    do {
        random_bytes(x.data(), words * sizeof(Word));
        x[words - 1] &= top_mask;
    } while (x == Half{} || x == Half{1} || !sub(x, minus_one, temp));
    return x;
}

Half make_prime() {
    Half x{};
    for (;;) {
        random_bytes(x.data(), sizeof(Word) * x.size());
        x.front() |= 1;
        x.back() |= Word(3) << 62; // два старших бита гарантируют 2048 бит у N
        if (small_mod(x, public_e) != 1 && probable_prime(x)) return x;
    }
}
} // namespace

bool probable_prime(const Half& n) {
    if (n == Half{} || n == Half{1}) return false;
    // Отсев малых делителей. Проверять также нечётные составные допустимо.
    if (!(n[0] & 1)) return n == Half{2};
    for (Word i = 3; i <= 1023; i += 2)
        if (!small_mod(n, i)) return n == Half{i};

    Half nm1{};
    sub(n, Half{1}, nm1);
    Half odd = nm1;
    unsigned s = 0;
    while (!(odd[0] & 1)) {
        shift_right(odd);
        ++s;
    }
    const Montgomery<16> mod(n);
    for (unsigned round = 0; round < mr_rounds; ++round) {
        Half x = mod.ladder(witness(nm1), odd);
        if (x == Half{1} || x == nm1) continue;
        bool passed = false;
        for (unsigned j = 1; j < s; ++j) {
            x = mod.times(x, x);
            if (x == nm1) {
                passed = true;
                break;
            }
        }
        if (!passed) return false;
    }
    return true;
}

Key generate_key() {
    Key key{};
    key.p = make_prime();
    do { key.q = make_prime(); } while (key.p == key.q);
    Half pm1{}, qm1{};
    if (sub(key.p, key.q, pm1)) std::swap(key.p, key.q);
    sub(key.p, Half{1}, pm1);
    sub(key.q, Half{1}, qm1);
    key.n = product(key.p, key.q);
    const auto phi = product(pm1, qm1);
    key.d = inverse(Full{public_e}, phi);
    key.dp = remainder(key.d, pm1);
    key.dq = remainder(key.d, qm1);
    key.q_inv = inverse(key.q, key.p);
    return key;
}
} // namespace lab
