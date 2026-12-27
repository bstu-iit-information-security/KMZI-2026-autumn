#pragma once
#include "protection.hpp"
#include "streebog.hpp"

namespace lab {
using Digest = std::array<std::uint8_t, 32>;
struct Signature { UInt r, s; };

Affine public_key(const UInt& d);
Affine ecdh(const UInt& d, const Affine& peer);
UInt representative(const Digest& digest);
UInt normalize(const UInt& alpha);
Signature sign(const Secret& key, const UInt& e);
bool verify(const Affine& pub, const UInt& e, const Signature& sig);

namespace detail {


Signature candidate(const UInt& d, const UInt& e, const UInt& k);
}
}
