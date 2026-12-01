#include "gcm.hpp"

#include "ct_utils.hpp"

#include <cstring>

namespace kmzi {
namespace {

void store_be64(std::uint8_t* p, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<std::uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

Block128 zero_block() {
    Block128 z{};
    z.fill(0);
    return z;
}

}  // namespace

BeltGcm::BeltGcm(const Belt& cipher) : cipher_(cipher) {}

Block128 BeltGcm::compute_H() const {
    Block128 zero = zero_block();
    Block128 H{};
    cipher_.encrypt_block(zero.data(), H.data());
    return H;
}

void BeltGcm::inc32(Block128& block) {
    for (int i = 15; i >= 12; --i) {
        block[static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>(block[static_cast<std::size_t>(i)] + 1);
        if (block[static_cast<std::size_t>(i)] != 0) {
            break;
        }
    }
}

Block128 BeltGcm::compute_J0(const Block128& H, const std::uint8_t* iv, std::size_t iv_len) const {
    if (iv_len == 12) {
        Block128 j0{};
        std::memcpy(j0.data(), iv, 12);
        j0[12] = 0;
        j0[13] = 0;
        j0[14] = 0;
        j0[15] = 1;
        return j0;
    }

    Block128 y = zero_block();
    std::size_t off = 0;
    while (off + 16 <= iv_len) {
        Block128 x{};
        std::memcpy(x.data(), iv + off, 16);
        y = GaloisField128::multiply(GaloisField128::add(y, x), H);
        off += 16;
    }
    if (off < iv_len) {
        Block128 x = zero_block();
        std::memcpy(x.data(), iv + off, iv_len - off);
        y = GaloisField128::multiply(GaloisField128::add(y, x), H);
    }
    Block128 lenb = zero_block();
    store_be64(lenb.data() + 8, static_cast<std::uint64_t>(iv_len) * 8);
    y = GaloisField128::multiply(GaloisField128::add(y, lenb), H);
    return y;
}

Block128 BeltGcm::ghash(const Block128& H,
                        const std::uint8_t* aad, std::size_t aad_len,
                        const std::uint8_t* data, std::size_t data_len) const {
    Block128 y = zero_block();

    auto absorb = [&](const std::uint8_t* p, std::size_t n) {
        std::size_t off = 0;
        while (off + 16 <= n) {
            Block128 x{};
            std::memcpy(x.data(), p + off, 16);
            y = GaloisField128::multiply(GaloisField128::add(y, x), H);
            off += 16;
        }
        if (off < n) {
            Block128 x = zero_block();
            std::memcpy(x.data(), p + off, n - off);
            y = GaloisField128::multiply(GaloisField128::add(y, x), H);
        }
    };

    absorb(aad, aad_len);
    absorb(data, data_len);

    Block128 lenb = zero_block();
    store_be64(lenb.data(), static_cast<std::uint64_t>(aad_len) * 8);
    store_be64(lenb.data() + 8, static_cast<std::uint64_t>(data_len) * 8);
    y = GaloisField128::multiply(GaloisField128::add(y, lenb), H);
    return y;
}

void BeltGcm::ctr_crypt(const Block128& j0,
                        const std::uint8_t* in, std::size_t len,
                        std::uint8_t* out) const {
    Block128 cb = j0;
    inc32(cb);
    std::size_t off = 0;
    while (off < len) {
        Block128 keystream{};
        cipher_.encrypt_block(cb.data(), keystream.data());
        const std::size_t n = (len - off < 16) ? (len - off) : 16;
        for (std::size_t i = 0; i < n; ++i) {
            out[off + i] = static_cast<std::uint8_t>(in[off + i] ^ keystream[i]);
        }
        off += n;
        inc32(cb);
    }
}

GcmResult BeltGcm::encrypt(const std::uint8_t* iv, std::size_t iv_len,
                           const std::uint8_t* aad, std::size_t aad_len,
                           const std::uint8_t* plaintext, std::size_t pt_len) const {
    const Block128 H = compute_H();
    const Block128 j0 = compute_J0(H, iv, iv_len);

    GcmResult res;
    res.ciphertext.resize(pt_len);
    if (pt_len > 0) {
        ctr_crypt(j0, plaintext, pt_len, res.ciphertext.data());
    }

    const Block128 s = ghash(H, aad, aad_len, res.ciphertext.data(), pt_len);
    Block128 ek0{};
    cipher_.encrypt_block(j0.data(), ek0.data());
    res.tag = GaloisField128::add(s, ek0);
    return res;
}

bool BeltGcm::decrypt(const std::uint8_t* iv, std::size_t iv_len,
                      const std::uint8_t* aad, std::size_t aad_len,
                      const std::uint8_t* ciphertext, std::size_t ct_len,
                      const Block128& tag,
                      std::vector<std::uint8_t>& plaintext) const {
    const Block128 H = compute_H();
    const Block128 j0 = compute_J0(H, iv, iv_len);

    const Block128 s = ghash(H, aad, aad_len, ciphertext, ct_len);
    Block128 ek0{};
    cipher_.encrypt_block(j0.data(), ek0.data());
    const Block128 expected = GaloisField128::add(s, ek0);

    const bool ok = ct::memeq(expected.data(), tag.data(), 16);

    plaintext.assign(ct_len, 0);
    if (ct_len > 0) {
        ctr_crypt(j0, ciphertext, ct_len, plaintext.data());
    }

    // при плохом теге не отдаём plaintext
    if (!ok) {
        plaintext.assign(ct_len, 0);
    }
    return ok;
}

}  // namespace kmzi
