#include "oaep.hpp"

#include "ct_utils.hpp"
#include "sha3.hpp"

#include <cstring>
#include <fstream>

namespace kmzi {
namespace {

// статические буферы OAEP (без new/malloc), вариант 10
struct OaepBuffers {
    std::uint8_t lhash[OAEP_HLEN];
    std::uint8_t seed[OAEP_HLEN];
    std::uint8_t db[OAEP_K - OAEP_HLEN - 1];
    std::uint8_t db_mask[OAEP_K - OAEP_HLEN - 1];
    std::uint8_t seed_mask[OAEP_HLEN];
    std::uint8_t em[OAEP_K];
    std::uint8_t mgf_in[OAEP_K + 4];
    std::uint8_t mgf_hash[OAEP_HLEN];
    std::uint8_t msg_tmp[OAEP_MAX_M];
};

OaepBuffers& bufs() {
    static thread_local OaepBuffers b{};
    return b;
}

bool random_bytes(std::uint8_t* out, std::size_t n) {
    std::ifstream ur("/dev/urandom", std::ios::binary);
    if (!ur) {
        return false;
    }
    ur.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(n));
    return static_cast<std::size_t>(ur.gcount()) == n;
}

void mgf1(const std::uint8_t* seed, std::size_t seed_len,
          std::uint8_t* out, std::size_t out_len, OaepBuffers& b) {
    std::size_t offset = 0;
    std::uint32_t counter = 0;
    while (offset < out_len) {
        std::memcpy(b.mgf_in, seed, seed_len);
        b.mgf_in[seed_len + 0] = static_cast<std::uint8_t>((counter >> 24) & 0xFF);
        b.mgf_in[seed_len + 1] = static_cast<std::uint8_t>((counter >> 16) & 0xFF);
        b.mgf_in[seed_len + 2] = static_cast<std::uint8_t>((counter >> 8) & 0xFF);
        b.mgf_in[seed_len + 3] = static_cast<std::uint8_t>(counter & 0xFF);
        sha3_512(b.mgf_in, seed_len + 4, b.mgf_hash);

        const std::size_t take =
            (out_len - offset < OAEP_HLEN) ? (out_len - offset) : OAEP_HLEN;
        std::memcpy(out + offset, b.mgf_hash, take);
        offset += take;
        ++counter;
    }
}

}  // namespace

bool oaep_encode(const std::uint8_t* msg, std::size_t msg_len,
                 std::uint8_t em_out[OAEP_K],
                 const std::uint8_t* label, std::size_t label_len) {
    if (msg_len > OAEP_MAX_M) {
        return false;
    }
    OaepBuffers& b = bufs();

    sha3_512(label ? label : reinterpret_cast<const std::uint8_t*>(""),
             label ? label_len : 0, b.lhash);

    constexpr std::size_t db_len = OAEP_K - OAEP_HLEN - 1;
    std::memset(b.db, 0, db_len);
    std::memcpy(b.db, b.lhash, OAEP_HLEN);
    const std::size_t ps_len = db_len - OAEP_HLEN - 1 - msg_len;
    b.db[OAEP_HLEN + ps_len] = 0x01;
    if (msg_len > 0) {
        std::memcpy(b.db + OAEP_HLEN + ps_len + 1, msg, msg_len);
    }

    if (!random_bytes(b.seed, OAEP_HLEN)) {
        return false;
    }

    mgf1(b.seed, OAEP_HLEN, b.db_mask, db_len, b);
    for (std::size_t i = 0; i < db_len; ++i) {
        b.db[i] = static_cast<std::uint8_t>(b.db[i] ^ b.db_mask[i]);
    }

    mgf1(b.db, db_len, b.seed_mask, OAEP_HLEN, b);
    for (std::size_t i = 0; i < OAEP_HLEN; ++i) {
        b.seed[i] = static_cast<std::uint8_t>(b.seed[i] ^ b.seed_mask[i]);
    }

    b.em[0] = 0x00;
    std::memcpy(b.em + 1, b.seed, OAEP_HLEN);
    std::memcpy(b.em + 1 + OAEP_HLEN, b.db, db_len);
    std::memcpy(em_out, b.em, OAEP_K);

    ct::secure_zero(b.seed, OAEP_HLEN);
    ct::secure_zero(b.db, db_len);
    return true;
}

bool oaep_decode(const std::uint8_t em_in[OAEP_K],
                 std::uint8_t* msg_out, std::size_t* out_len,
                 std::size_t msg_cap,
                 const std::uint8_t* label, std::size_t label_len) {
    OaepBuffers& b = bufs();
    constexpr std::size_t db_len = OAEP_K - OAEP_HLEN - 1;

    std::memcpy(b.em, em_in, OAEP_K);
    sha3_512(label ? label : reinterpret_cast<const std::uint8_t*>(""),
             label ? label_len : 0, b.lhash);

    std::uint8_t bad = b.em[0];

    std::memcpy(b.seed, b.em + 1, OAEP_HLEN);
    std::memcpy(b.db, b.em + 1 + OAEP_HLEN, db_len);

    mgf1(b.db, db_len, b.seed_mask, OAEP_HLEN, b);
    for (std::size_t i = 0; i < OAEP_HLEN; ++i) {
        b.seed[i] = static_cast<std::uint8_t>(b.seed[i] ^ b.seed_mask[i]);
    }

    mgf1(b.seed, OAEP_HLEN, b.db_mask, db_len, b);
    for (std::size_t i = 0; i < db_len; ++i) {
        b.db[i] = static_cast<std::uint8_t>(b.db[i] ^ b.db_mask[i]);
    }

    bad = static_cast<std::uint8_t>(bad | ct::memneq_acc(b.db, b.lhash, OAEP_HLEN));

    std::uint8_t looking = 0xFF;
    std::uint8_t found = 0x00;
    std::size_t one_pos = 0;
    std::uint8_t ps_bad = 0;

    for (std::size_t i = OAEP_HLEN; i < db_len; ++i) {
        const std::uint8_t is_zero = ct::eq_mask(b.db[i], 0x00);
        const std::uint8_t is_one = ct::eq_mask(b.db[i], 0x01);
        const std::uint8_t neither =
            static_cast<std::uint8_t>(~static_cast<std::uint8_t>(is_zero | is_one));
        ps_bad = static_cast<std::uint8_t>(ps_bad | (looking & neither));

        const std::uint8_t take = static_cast<std::uint8_t>(looking & is_one);
        if (take) {
            one_pos = i;
            found = 0xFF;
            looking = 0x00;
        }
    }

    bad = static_cast<std::uint8_t>(bad | ps_bad | static_cast<std::uint8_t>(~found));

    const std::size_t m_start = one_pos + 1;
    const std::size_t m_len = (m_start <= db_len) ? (db_len - m_start) : 0;

    std::memset(b.msg_tmp, 0, OAEP_MAX_M);
    if (m_len <= OAEP_MAX_M && m_start <= db_len) {
        std::memcpy(b.msg_tmp, b.db + m_start, m_len);
    } else {
        bad = 0xFF;
    }

    const bool ok = (bad == 0) && (m_len <= msg_cap) && (msg_out != nullptr) &&
                    (out_len != nullptr);
    if (ok) {
        std::memcpy(msg_out, b.msg_tmp, m_len);
        *out_len = m_len;
    } else if (out_len) {
        *out_len = 0;
    }

    ct::secure_zero(b.seed, OAEP_HLEN);
    ct::secure_zero(b.db, db_len);
    ct::secure_zero(b.msg_tmp, OAEP_MAX_M);
    return ok;
}

}  // namespace kmzi
