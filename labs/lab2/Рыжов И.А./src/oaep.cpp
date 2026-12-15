#include "oaep.hpp"

#include "sha384.hpp"

#include <windows.h>
#include <wincrypt.h>

#include <cstring>

namespace {

uint32_t ct_mask32(uint32_t bit) {
    return 0u - (bit & 1u);
}

void mgf1(const uint8_t* seed, std::size_t seed_len, uint8_t* out, std::size_t out_len) {
    uint32_t counter = 0;
    std::size_t done = 0;
    while (done < out_len) {
        const uint8_t block[4] = {
            static_cast<uint8_t>(counter >> 24),
            static_cast<uint8_t>(counter >> 16),
            static_cast<uint8_t>(counter >> 8),
            static_cast<uint8_t>(counter),
        };
        Sha384 hash;
        hash.update(seed, seed_len);
        hash.update(block, 4);
        uint8_t digest[Sha384::kDigestLen];
        hash.final(digest);
        std::size_t take = Sha384::kDigestLen;
        if (take > out_len - done) {
            take = out_len - done;
        }
        std::memcpy(out + done, digest, take);
        done += take;
        ++counter;
    }
}

bool fill_db(const uint8_t* message, std::size_t message_len, const uint8_t* label, std::size_t label_len,
             uint8_t db[Oaep::kDbLen]) {
    if (message_len > static_cast<std::size_t>(Oaep::kMaxMessage)) {
        return false;
    }
    if ((message == nullptr && message_len != 0) || (label == nullptr && label_len != 0)) {
        return false;
    }
    Sha384::hash(label, label_len, db);
    const std::size_t zeros = static_cast<std::size_t>(Oaep::kMaxMessage) - message_len;
    std::memset(db + Oaep::kHashLen, 0, zeros);
    db[Oaep::kHashLen + zeros] = 0x01;
    if (message_len > 0) {
        std::memcpy(db + Oaep::kHashLen + zeros + 1, message, message_len);
    }
    return true;
}

}  // namespace

bool Oaep::encode_with_seed(const uint8_t* message, std::size_t message_len, const uint8_t* label,
                            std::size_t label_len, const uint8_t seed[kHashLen], uint8_t em[kModulusBytes]) {
    uint8_t db[kDbLen];
    if (!fill_db(message, message_len, label, label_len, db)) {
        return false;
    }
    uint8_t db_mask[kDbLen];
    mgf1(seed, kHashLen, db_mask, kDbLen);
    for (int i = 0; i < kDbLen; ++i) {
        db[i] = static_cast<uint8_t>(db[i] ^ db_mask[i]);
    }
    uint8_t seed_mask[kHashLen];
    mgf1(db, kDbLen, seed_mask, kHashLen);
    em[0] = 0x00;
    for (int i = 0; i < kHashLen; ++i) {
        em[1 + i] = static_cast<uint8_t>(seed[i] ^ seed_mask[i]);
    }
    std::memcpy(em + 1 + kHashLen, db, kDbLen);
    return true;
}

bool Oaep::encode(const uint8_t* message, std::size_t message_len, const uint8_t* label, std::size_t label_len,
                  uint8_t em[kModulusBytes]) {
    uint8_t seed[kHashLen];
    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextA(&provider, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return false;
    }
    const BOOL random_ok = CryptGenRandom(provider, kHashLen, seed);
    CryptReleaseContext(provider, 0);
    if (random_ok != TRUE) {
        return false;
    }
    return encode_with_seed(message, message_len, label, label_len, seed, em);
}

bool Oaep::decode(const uint8_t em[kModulusBytes], const uint8_t* label, std::size_t label_len,
                  uint8_t message[kMaxMessage], std::size_t& message_len) {
    // Метка — открытый параметр, поэтому проверка указателя не является
    // утечкой секрета. Все дальнейшие проверки выполняются без early exit.
    if (label == nullptr && label_len != 0) {
        std::memset(message, 0, kMaxMessage);
        message_len = 0;
        return false;
    }

    uint8_t lhash[kHashLen];
    Sha384::hash(label, label_len, lhash);

    const uint8_t* masked_seed = em + 1;
    const uint8_t* masked_db = em + 1 + kHashLen;

    uint8_t seed[kHashLen];
    uint8_t seed_mask[kHashLen];
    mgf1(masked_db, kDbLen, seed_mask, kHashLen);
    for (int i = 0; i < kHashLen; ++i) {
        seed[i] = static_cast<uint8_t>(masked_seed[i] ^ seed_mask[i]);
    }

    uint8_t db[kDbLen];
    uint8_t db_mask[kDbLen];
    mgf1(seed, kHashLen, db_mask, kDbLen);
    for (int i = 0; i < kDbLen; ++i) {
        db[i] = static_cast<uint8_t>(masked_db[i] ^ db_mask[i]);
    }

    // Аккумулятор ошибки: 0 — всё корректно, 1 — структура EM отвергнута.
    uint32_t bad = static_cast<uint32_t>(em[0] != 0x00);
    uint32_t hash_diff = 0;
    for (int i = 0; i < kHashLen; ++i) {
        hash_diff |= static_cast<uint32_t>(db[i] ^ lhash[i]);
    }
    bad |= static_cast<uint32_t>(hash_diff != 0);

    // Безусловный поиск первого ненулевого байта после lHash.
    // Он обязан быть 0x01, все предыдущие байты — нулевыми.
    uint32_t found = 0;
    uint32_t separator = 0;
    for (int i = kHashLen; i < kDbLen; ++i) {
        const uint32_t is_zero = static_cast<uint32_t>(db[i] == 0x00);
        const uint32_t is_one = static_cast<uint32_t>(db[i] == 0x01);
        const uint32_t take = 1u - found;
        bad |= take & (1u - (is_zero | is_one));
        const uint32_t hit = take & (1u - is_zero);
        separator = (separator & ~ct_mask32(hit)) | (static_cast<uint32_t>(i) & ct_mask32(hit));
        found |= hit;
    }
    bad |= 1u - found;

    const uint32_t ok = 1u - (bad & 1u);
    uint32_t length = static_cast<uint32_t>(kDbLen) - separator - 1u;
    length &= ct_mask32(ok);

    // Извлечение сообщения без индексации по секретному separator:
    // для каждого выходного байта просматривается весь DB, нужная позиция
    // выбирается маской. Это исключает cache-timing утечку позиции 0x01.
    for (int i = 0; i < kMaxMessage; ++i) {
        const uint32_t target = separator + 1u + static_cast<uint32_t>(i);
        uint32_t value = 0;
        for (int pos = kHashLen; pos < kDbLen; ++pos) {
            value |= static_cast<uint32_t>(db[pos]) & ct_mask32(static_cast<uint32_t>(pos) == target ? 1u : 0u);
        }
        const uint32_t in_range =
            static_cast<uint32_t>(static_cast<uint32_t>(i) - length) >> 31;  // 1, если i < length
        message[i] = static_cast<uint8_t>(value & ct_mask32(ok & in_range));
    }

    message_len = static_cast<std::size_t>(length);
    return ok != 0;
}
