#pragma once

#include "ec.hpp"

#include <cstddef>
#include <cstdint>

struct EcKeyPair {
    U256 d;
    PointAff q;
};

// Подпись СТБ 34.101.45: S = S0 || S1, |S0| = l = 128 бит,
// |S1| = 2l = 256 бит, общая длина 3l = 384 бита (48 байт).
struct StbSignature {
    U256 s0;  // < 2^128
    U256 s1;  // < q
};

// Модуль 2: протокол ECDH и электронная цифровая подпись СТБ 34.101.45.
// В учебной реализации хэш-функция belt-hash заменена на SHA-256
// (документированная замена при сохранении длины 2l = 256 бит).
class StbSign {
public:
    static constexpr std::size_t kHashLen = 32;
    static constexpr std::size_t kS0Len = 16;
    static constexpr std::size_t kS1Len = 32;
    static constexpr std::size_t kSignatureLen = 48;

    static U256 hash_scalar(const Mod& fn, const uint8_t hash[kHashLen]);

    static bool generate_key(const Curve& curve, EcKeyPair& key);
    static bool public_key(const Curve& curve, const U256& d, PointAff& q);

    static bool ecdh_shared(const Curve& curve, const U256& d, const PointAff& peer,
                            U256& shared_x);

    static bool sign_with_k(const Curve& curve, const U256& d, const uint8_t hash[kHashLen],
                            const U256& k, StbSignature& sig);
    static bool sign(const Curve& curve, const U256& d, const uint8_t hash[kHashLen],
                     StbSignature& sig);
    static bool verify(const Curve& curve, const PointAff& q, const uint8_t hash[kHashLen],
                       const StbSignature& sig);

    // S0 = <SHA-256(OID(h) || <R>_2l || H)>_l.
    static U256 compute_s0(const Curve& curve, const U256& rx, const uint8_t hash[kHashLen]);

    static void serialize(const StbSignature& sig, uint8_t out[kSignatureLen]);
    static bool deserialize(const uint8_t in[kSignatureLen], StbSignature& sig);
};
